import json
from unittest.mock import patch

import pytest

import actions
import context_budget
import loop
import prompts
from ollama_client import ChatResult
from retrieve import RetrievedDoc

OBSERVATION = {
    "source": "ss -tunapH",
    "capture": {"kind": "live_local", "boot_id": "test-boot"},
    "connections": [{"pid": 7788, "start_time": "77880"}, {"pid": 612, "start_time": "6120"}],
}


@pytest.fixture(autouse=True)
def verified_test_identities(monkeypatch):
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: {612: "6120", 7788: "77880", 999: "123"}.get(pid))


class ScriptedClient:
    """呼ばれるたびに事前に用意したjudgment(JUDGMENT_SCHEMA形状)を順番に返す。"""

    def __init__(self, script):
        self._script = list(script)
        self.calls = 0

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        self.calls += 1
        parsed = self._script.pop(0)
        return ChatResult(
            parsed=parsed,
            raw_content="<scripted>",
            model="qwen3.5:4b",
            total_duration_ns=0,
            load_duration_ns=0,
            prompt_eval_count=0,
            prompt_eval_duration_ns=0,
            eval_count=0,
            eval_duration_ns=0,
        )


def _judgment(action="none", pid=None, hypotheses=None):
    return {
        "hypotheses": hypotheses or [],
        "recommended_actions": [],
        "next_action": {
            "action": action,
            "args": {"pid": pid, "log_source": None, "service_name": None},
            "reason": "test",
        },
    }


def _fake_inspect(pid, **_ignored):
    return {"status": "ok", "pid": pid}


def _judgment_for(action, reason="test", **args):
    full_args = {"pid": None, "log_source": None, "service_name": None}
    full_args.update(args)
    return {
        "hypotheses": [],
        "recommended_actions": [],
        "next_action": {"action": action, "args": full_args, "reason": reason},
    }


def test_loop_stops_on_duplicate_proposal():
    script = [_judgment("inspect_process", 7788), _judgment("inspect_process", 7788)]
    client = ScriptedClient(script)

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "rejected"
    assert len(result.steps) == 2
    assert "executed" in result.steps[0]
    assert "validation_error" in result.steps[1]
    assert result.observation["tool_results"] == [
        {"step": 1, "action": "inspect_process", "args": {"pid": 7788, "expected_start_time": "77880", "expected_boot_id": "test-boot"}, "result": {"status": "ok", "pid": 7788}}
    ]


def test_loop_stops_on_no_action_after_distinct_investigations():
    script = [
        _judgment("inspect_process", 7788),
        _judgment("inspect_process", 612),
        _judgment("none"),
    ]
    client = ScriptedClient(script)

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "no_action"
    assert len(result.steps) == 3
    assert len(result.observation["tool_results"]) == 2
    assert client.calls == 3


def test_loop_stops_at_max_steps():
    script = [_judgment("inspect_process", 7788), _judgment("inspect_process", 612)]
    client = ScriptedClient(script)

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=client, max_steps=1)

    assert result.stop_reason == "max_steps"
    assert len(result.steps) == 1
    assert client.calls == 1


def test_loop_stops_immediately_on_timeout():
    client = ScriptedClient([_judgment("none")])

    result = loop.run_loop(OBSERVATION, client=client, timeout_sec=-1)

    assert result.stop_reason == "timeout"
    assert result.steps == []
    assert client.calls == 0


def test_loop_stops_when_risk_requires_approval(monkeypatch):
    monkeypatch.setitem(actions.RISK, "inspect_process", "confirm_required")

    client = ScriptedClient([_judgment("inspect_process", 7788)])

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "approval_required"
    assert result.steps[-1]["pending_action"] == {
        "action": "inspect_process",
        "args": {"pid": 7788, "expected_start_time": "77880", "expected_boot_id": "test-boot"},
        "reason": "test",
    }
    assert result.observation["tool_results"] == []


def test_loop_executes_list_processes_and_read_logs_in_sequence():
    script = [
        _judgment_for("list_processes"),
        _judgment_for("read_logs", log_source="recent"),
        _judgment_for("none"),
    ]
    client = ScriptedClient(script)
    fake_handlers = {
        "list_processes": lambda **_: {"status": "ok", "count": 0, "processes": []},
        "read_logs": lambda source, **_: {"status": "ok", "source": source, "line_count": 0, "lines": []},
    }

    with patch.dict(loop.TOOL_HANDLERS, fake_handlers), patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "no_action"
    assert len(result.steps) == 3
    assert result.observation["tool_results"][0]["action"] == "list_processes"
    assert result.observation["tool_results"][0]["args"] == {}
    assert result.observation["tool_results"][1]["action"] == "read_logs"
    assert result.observation["tool_results"][1]["args"] == {"source": "recent"}


def test_loop_executes_list_services_then_inspect_service_in_sequence():
    script = [
        _judgment_for("list_services"),
        _judgment_for("inspect_service", service_name="loki-killswitch.service"),
        _judgment_for("none"),
    ]
    client = ScriptedClient(script)
    fake_handlers = {
        "list_services": lambda **_: {
            "status": "ok",
            "total_count": 100,
            "notable_count": 1,
            "notable": [{"unit": "loki-killswitch.service", "active": "failed", "sub": "auto-restart"}],
        },
        "inspect_service": lambda service_name, **_: {
            "status": "ok",
            "service_name": service_name,
            "properties": {"SubState": "auto-restart", "NRestarts": "174786"},
        },
    }

    with patch.dict(loop.TOOL_HANDLERS, fake_handlers), patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "no_action"
    assert len(result.steps) == 3
    assert result.observation["tool_results"][0]["action"] == "list_services"
    assert result.observation["tool_results"][1]["action"] == "inspect_service"
    assert result.observation["tool_results"][1]["args"] == {"service_name": "loki-killswitch.service"}
    assert result.observation["tool_results"][1]["result"]["properties"]["NRestarts"] == "174786"


def test_loop_injects_retrieved_reference_into_observation():
    judgment = _judgment(
        action="none",
        hypotheses=[{"statement": "Metasploit 4444", "confidence": "medium", "reason": "test"}],
    )
    client = ScriptedClient([judgment])
    fake_docs = [
        RetrievedDoc(path="RoomA/translations/meterpreter.md", corpus="thm", score=1.5, snippet="4444を使う")
    ]

    with patch("loop.retrieve", return_value=fake_docs) as mock_retrieve:
        result = loop.run_loop(OBSERVATION, client=client)

    mock_retrieve.assert_called_once()
    assert "4444" in mock_retrieve.call_args.args[0] or "Metasploit" in mock_retrieve.call_args.args[0]
    assert result.observation["reference"] == [
        {"path": "RoomA/translations/meterpreter.md", "corpus": "thm", "snippet": "4444を使う"}
    ]
    assert result.steps[0]["retrieved"] == [{"path": "RoomA/translations/meterpreter.md", "score": 1.5}]


def test_loop_skips_retrieval_when_no_hypotheses():
    client = ScriptedClient([_judgment(action="none")])

    with patch("loop.retrieve") as mock_retrieve:
        result = loop.run_loop(OBSERVATION, client=client)

    mock_retrieve.assert_not_called()
    assert result.observation["reference"] == []


def _budget_for_results(n, per_result_tokens=80):
    """システムプロンプト+初期観測+ツール結果n件ぶんがちょうど収まるプロンプト予算(トークン)。"""
    base = {**OBSERVATION, "tool_results": [], "reference": []}
    return (
        context_budget.system_prompt_tokens(prompts.JUDGMENT_SYSTEM_PROMPT)
        + context_budget.estimate_tokens(json.dumps(base, ensure_ascii=False))
        + per_result_tokens * n
        + 10
    )


def test_loop_trims_oldest_tool_results_when_over_budget(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    script = [_judgment("inspect_process", 7788), _judgment("inspect_process", 612), _judgment("none")]

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}), patch("loop.retrieve", return_value=[]):
        full = loop.run_loop(OBSERVATION, client=ScriptedClient(script), max_steps=3, timeout_sec=600)
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(1))
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}), patch("loop.retrieve", return_value=[]):
        trimmed = loop.run_loop(OBSERVATION, client=ScriptedClient(script), max_steps=3, timeout_sec=600)

    # 予算が足りてもモデルに見せる量だけが変わり、記録(observation/evidence)は常に完全。
    assert len(full.steps[2]["judgment"]["observation"]["tool_results"]) == 2
    assert full.steps[2]["judgment"]["input_coverage"]["trimmed"] is False
    assert len(trimmed.observation["tool_results"]) == 2
    assert [r["step"] for r in trimmed.steps[2]["judgment"]["observation"]["tool_results"]] == [2]  # 最新は残る
    assert trimmed.steps[2]["judgment"]["input_coverage"]["tool_results_dropped"] == [1]
    assert {"tool-1", "tool-2"} <= set(trimmed.evidence)


def test_loop_rejects_duplicate_after_context_trim(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(1))
    client = ScriptedClient([
        _judgment("inspect_process", 7788), _judgment("inspect_process", 612), _judgment("inspect_process", 7788),
    ])
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}), patch(
        "loop.retrieve", return_value=[]
    ):
        result = loop.run_loop(OBSERVATION, client=client)
    # 3回目のjudgmentにはtool-1(7788)がもう見えていないが、検証用の履歴で重複を拒否できる。
    assert result.steps[2]["judgment"]["input_coverage"]["tool_results_dropped"] == [1]
    assert result.stop_reason == "rejected"
    assert sum("executed" in step for step in result.steps) == 2


def test_loop_preserves_service_target_after_context_trim(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(1, per_result_tokens=120))
    client = ScriptedClient([
        _judgment_for("list_services"),
        _judgment("inspect_process", 7788),
        _judgment_for("inspect_service", service_name="example.service"),
        _judgment_for("none"),
    ])
    handlers = {
        "list_services": lambda **_: {"status": "ok", "notable": [{"unit": "example.service"}]},
        "inspect_process": _fake_inspect,
        "inspect_service": lambda service_name, **_: {"status": "ok"},
    }
    with patch.dict(loop.TOOL_HANDLERS, handlers), patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(OBSERVATION, client=client)
    # inspect_serviceを提案した時点で、list_servicesの結果は見えていない(削られている)。
    assert result.steps[2]["judgment"]["input_coverage"]["tool_results_dropped"] == [1]
    assert result.stop_reason == "no_action"
    assert result.steps[2]["executed"]["action"] == "inspect_service"


def test_loop_does_not_mutate_input_or_previous_judgments(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    observation = {"capture": {"kind": "live_local", "boot_id": "test-boot"}, "connections": [{"pid": 7788, "start_time": "77880"}], "tool_results": []}
    client = ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")])
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}), patch(
        "loop.retrieve", return_value=[]
    ):
        result = loop.run_loop(observation, client=client)
    assert observation == {"capture": {"kind": "live_local", "boot_id": "test-boot"}, "connections": [{"pid": 7788, "start_time": "77880"}], "tool_results": []}
    assert result.steps[0]["judgment"]["observation"]["tool_results"] == []
    assert len(result.steps[1]["judgment"]["observation"]["tool_results"]) == 1


def test_loop_inspects_listed_process_after_context_trim(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(1, per_result_tokens=120))
    script = [
        _judgment_for("list_processes"),
        _judgment_for("read_logs", log_source="recent"),
        _judgment("inspect_process", 999),
        _judgment("none"),
    ]
    calls = []

    def inspect(pid, expected_start_time, expected_boot_id, **_):
        calls.append((pid, expected_start_time, expected_boot_id))
        return {"status": "ok", "pid": pid}

    handlers = {
        "list_processes": lambda **_: {"status": "ok", "boot_id": "test-boot", "processes": [{"pid": 999, "start_time": "123"}]},
        "read_logs": lambda source, **_: {"status": "ok", "source": source, "line_count": 0, "lines": []},
        "inspect_process": inspect,
    }
    with patch.dict(loop.TOOL_HANDLERS, handlers), patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(OBSERVATION, client=ScriptedClient(script))
    assert result.steps[2]["judgment"]["input_coverage"]["tool_results_dropped"] == [1]  # 一覧はもう見えない
    assert result.stop_reason == "no_action"
    assert calls == [(999, "123", "test-boot")]


def test_last_tool_result_is_explicitly_unanalyzed(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=ScriptedClient([
            _judgment("inspect_process", 7788)
        ]), max_steps=1)
    assert result.final_judgment["evaluated_evidence_ids"] == ["initial"]
    assert result.unanalyzed_evidence_ids == ["tool-1"]
    assert result.evidence["tool-1"]["result"] == {"status": "ok", "pid": 7788}


def test_trimmed_evidence_is_not_marked_as_evaluated(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    supplied = [
        {"step": i, "action": "read_logs", "args": {"source": "recent"}, "result": {"status": "ok", "lines": ["x" * 60]}}
        for i in (1, 2, 3)
    ]
    observation = {**OBSERVATION, "tool_results": supplied}
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(1, per_result_tokens=100))
    result = loop.run_loop(observation, client=ScriptedClient([_judgment("none")]))
    # モデルの入力に入らなかった(削られた)証拠は評価済みにしない。最新だけが入る。
    assert result.final_judgment["evaluated_evidence_ids"] == ["initial", "input-tool-3"]
    assert result.unanalyzed_evidence_ids == ["input-tool-1", "input-tool-2"]
    assert {"input-tool-1", "input-tool-2"} <= set(result.evidence)


def test_successful_next_judgment_covers_tool_result(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=ScriptedClient([
            _judgment("inspect_process", 7788), _judgment("none")
        ]))
    assert result.final_judgment["evaluated_evidence_ids"] == ["initial", "tool-1"]
    assert result.steps[0]["judgment"]["evaluated_evidence_ids"] == ["initial"]
    assert result.unanalyzed_evidence_ids == []


def test_model_failure_keeps_pending_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    client = ScriptedClient([_judgment("inspect_process", 7788)])
    original_chat = client.chat

    def chat(*args, **kwargs):
        if client.calls:
            raise loop.OllamaClientError("offline")
        return original_chat(*args, **kwargs)

    client.chat = chat
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=client)
    assert result.stop_reason == "error"
    assert result.unanalyzed_evidence_ids == ["tool-1"]
    assert result.final_judgment["evaluated_evidence_ids"] == ["initial"]


def test_no_judgment_leaves_initial_and_supplied_results_pending(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    observation = {**OBSERVATION, "tool_results": [{"result": {"status": "error"}}]}
    result = loop.run_loop(observation, client=ScriptedClient([]), max_steps=0)
    assert result.final_judgment is None
    assert result.unanalyzed_evidence_ids == ["initial", "input-tool-1"]
    assert result.evidence["input-tool-1"] == observation["tool_results"][0]


def test_cli_outputs_pending_evidence_and_warning(monkeypatch, tmp_path, capsys):
    import json
    import main

    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=ScriptedClient([
            _judgment("inspect_process", 7788)
        ]), max_steps=1)
    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)
    monkeypatch.setattr(main, "run_loop", lambda *args, **kwargs: result)
    assert main._run_loop(False) == 0
    captured = capsys.readouterr()
    output = json.loads(captured.out)
    assert output["unanalyzed_evidence_ids"] == ["tool-1"]
    assert output["evidence"]["tool-1"]["result"]["pid"] == 7788
    assert "未分析の証拠: tool-1" in captured.err


# --- R0-4: 共通期限と要求時間 ---

class Clock:
    def __init__(self, now=1000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture
def clock(monkeypatch):
    fake = Clock()
    monkeypatch.setattr(loop, "_clock", fake)
    return fake


class TimedClient(ScriptedClient):
    """chat()に渡された残時間を記録し、judge1回あたりの所要時間(偽の時計)を進める。"""

    def __init__(self, script, clock, seconds_per_call=0.0):
        super().__init__(script)
        self.clock = clock
        self.seconds_per_call = seconds_per_call
        self.timeouts = []

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        self.timeouts.append(timeout)
        self.clock.now += self.seconds_per_call
        return super().chat(system_prompt, user_prompt, format=format)


def test_model_call_receives_the_remaining_time(clock, monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    client = TimedClient([_judgment("none")], clock)

    loop.run_loop(OBSERVATION, client=client, timeout_sec=120)

    assert client.timeouts == [120]


def test_model_call_is_not_started_without_the_required_time(clock, monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("loop.config.MODEL_CALL_MIN_SEC", 30.0)
    client = TimedClient([_judgment("none")], clock)

    result = loop.run_loop(OBSERVATION, client=client, timeout_sec=29)

    assert client.calls == 0
    assert result.stop_reason == "timeout"
    assert result.skipped_operation == {"operation": "judge", "remaining_sec": 29, "required_sec": 30.0}
    assert result.unanalyzed_evidence_ids == ["initial"]


def test_tool_is_not_started_when_the_model_call_used_the_remaining_time(clock, monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("loop.config.MODEL_CALL_MIN_SEC", 30.0)
    monkeypatch.setattr("loop.config.TOOL_CALL_MIN_SEC", 5.0)
    client = TimedClient([_judgment("inspect_process", 7788)], clock, seconds_per_call=58.0)
    called = []

    def handler(pid, **kwargs):
        called.append(pid)
        return {"status": "ok"}

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": handler}):
        result = loop.run_loop(OBSERVATION, client=client, timeout_sec=60)

    assert called == []
    assert result.stop_reason == "timeout"
    assert result.skipped_operation["operation"] == "inspect_process"
    assert result.skipped_operation["remaining_sec"] == 2.0
    assert result.final_judgment is not None  # 取得済みの判断は捨てない
    assert result.steps[-1]["skipped_action"]["action"] == "inspect_process"
    assert "executed" not in result.steps[-1]


def test_handler_receives_the_absolute_deadline(clock, monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    client = TimedClient([_judgment("inspect_process", 7788), _judgment("none")], clock)
    seen = []

    def handler(pid, deadline=None, **kwargs):
        seen.append(deadline)
        return {"status": "ok"}

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": handler}):
        loop.run_loop(OBSERVATION, client=client, timeout_sec=300)

    assert seen == [1300.0]


# --- R0-4: 例外を部分結果の契約に収束させる ---

def _loop_log_records(tmp_path):
    path = tmp_path / "loop_runs.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def test_tool_exception_returns_partial_result_and_is_not_swallowed(monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    client = ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")])

    def boom(pid, **_):
        raise RuntimeError("disk on fire " + "x" * 1000)

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": boom}):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "error"
    assert client.calls == 1
    error = result.steps[-1]["tool_error"]
    assert error["type"] == "RuntimeError" and error["message"].startswith("disk on fire")
    assert len(error["message"]) <= 300
    assert "executed" not in result.steps[-1]  # 成功扱いにしない
    assert result.evidence["tool-1"]["result"]["status"] == "tool_error"
    assert "tool-1" in result.unanalyzed_evidence_ids
    assert result.final_judgment is not None
    assert [r["stop_reason"] for r in _loop_log_records(tmp_path)] == ["error"]


def test_unexpected_model_side_exception_returns_partial_result(monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))

    class ExplodingClient:
        def chat(self, *args, **kwargs):
            raise ValueError("surprise")

    result = loop.run_loop(OBSERVATION, client=ExplodingClient())

    assert result.stop_reason == "error"
    assert result.steps[-1]["error"].startswith("unexpected_error: ValueError")
    assert result.unanalyzed_evidence_ids == ["initial"]
    assert [r["stop_reason"] for r in _loop_log_records(tmp_path)] == ["error"]


def test_retrieval_failure_is_recorded_and_does_not_stop_the_run(monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    client = ScriptedClient([_judgment("none", hypotheses=[{"statement": "x", "confidence": "low", "reason": "test"}])])

    with patch("loop.retrieve", side_effect=OSError("corpus unreadable")):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "no_action"
    assert "OSError" in result.steps[0]["retrieval_error"]
    assert result.observation["reference"] == []


# --- R0-4: 中断(Ctrl+C) ---

def test_interrupt_during_the_model_call_returns_the_partial_result(monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))

    class InterruptedClient:
        def chat(self, *args, **kwargs):
            raise KeyboardInterrupt

    result = loop.run_loop(OBSERVATION, client=InterruptedClient())

    assert result.stop_reason == "interrupted"
    assert result.steps == [{"step": 1, "interrupted": {"operation": "judge"}}]
    assert result.unanalyzed_evidence_ids == ["initial"]
    assert [r["stop_reason"] for r in _loop_log_records(tmp_path)] == ["interrupted"]


def test_interrupt_during_a_tool_records_it_as_neither_executed_nor_absent(monkeypatch, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    client = ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")])

    def interrupted(pid, **_):
        raise KeyboardInterrupt

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": interrupted}):
        result = loop.run_loop(OBSERVATION, client=client)

    assert result.stop_reason == "interrupted"
    assert client.calls == 1
    last = result.steps[-1]
    assert last["interrupted"] == {"operation": "inspect_process", "args": {"pid": 7788, "expected_start_time": "77880", "expected_boot_id": "test-boot"}}
    assert "executed" not in last  # 完了した操作として扱わない
    assert "tool-1" not in result.evidence  # 結果は得られていない
    assert last["judgment"] is not None and result.final_judgment is not None  # 取得済みの判断は残す
    assert [r["stop_reason"] for r in _loop_log_records(tmp_path)] == ["interrupted"]


def test_cli_exits_130_on_interrupt_and_reports_skipped_operation(monkeypatch, tmp_path, capsys):
    import json
    import main

    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = loop.LoopResult(observation=OBSERVATION, stop_reason="interrupted")
    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)
    monkeypatch.setattr(main, "run_loop", lambda *args, **kwargs: result)
    assert main._run_loop(False) == 130

    result = loop.LoopResult(
        observation=OBSERVATION,
        stop_reason="timeout",
        skipped_operation={"operation": "judge", "remaining_sec": 12.0, "required_sec": 30.0},
    )
    monkeypatch.setattr(main, "run_loop", lambda *args, **kwargs: result)
    capsys.readouterr()
    assert main._run_loop(False) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["skipped_operation"]["operation"] == "judge"
    assert "judge" in captured.err and "残り" in captured.err


# --- R0-5: 送る前にプロンプトを予算内へ収める(Ollamaの黙った切り詰めを防ぐ) ---

class RecordingClient(ScriptedClient):
    def __init__(self, script):
        super().__init__(script)
        self.prompts = []

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        self.prompts.append((system_prompt, user_prompt))
        return super().chat(system_prompt, user_prompt, format=format)


def test_every_prompt_sent_fits_the_budget(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    budget = _budget_for_results(1)
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", budget)
    big = {**OBSERVATION, "connections": OBSERVATION["connections"] + [{"pid": 2000 + i, "start_time": str(i)} for i in range(200)]}
    client = RecordingClient([_judgment("none")])
    loop.run_loop(big, client=client)
    system, user = client.prompts[0]
    assert context_budget.system_prompt_tokens(system) + context_budget.estimate_tokens(user) <= budget


def test_partial_input_is_reported_and_never_silent(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(1))
    big = {**OBSERVATION, "connections": OBSERVATION["connections"] + [{"pid": 2000 + i, "start_time": str(i)} for i in range(200)]}
    result = loop.run_loop(big, client=ScriptedClient([_judgment("none")]))
    coverage = result.final_judgment["input_coverage"]
    assert coverage["trimmed"] is True and coverage["connections_dropped"] > 0
    assert result.partial_evidence_ids == ["initial"]  # 初期観測は一部しかモデルに渡っていない
    assert len(result.evidence["initial"]["connections"]) == 202  # 記録は完全


def test_complete_input_has_no_partial_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = loop.run_loop(OBSERVATION, client=ScriptedClient([_judgment("none")]))
    assert result.partial_evidence_ids == []
    assert result.final_judgment["input_coverage"]["trimmed"] is False


def test_loop_stops_without_calling_the_model_when_nothing_fits(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", 10)  # システムプロンプトすら入らない
    client = ScriptedClient([_judgment("none")])
    result = loop.run_loop(OBSERVATION, client=client)
    assert client.calls == 0
    assert result.stop_reason == "context_overflow"
    assert result.steps[-1]["error"].startswith("context_overflow:")
    assert result.unanalyzed_evidence_ids == ["initial"]
    assert [r["stop_reason"] for r in _loop_log_records(tmp_path)] == ["context_overflow"]


def test_overflow_after_a_tool_result_keeps_the_result_unanalyzed(monkeypatch, tmp_path):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", _budget_for_results(0) + 5)  # 初回は収まるが、ツール結果1件は収まらない
    client = ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")])
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}):
        result = loop.run_loop(OBSERVATION, client=client)
    assert client.calls == 1
    assert result.stop_reason == "context_overflow"
    assert result.unanalyzed_evidence_ids == ["tool-1"]
    assert result.final_judgment["evaluated_evidence_ids"] == ["initial"]
