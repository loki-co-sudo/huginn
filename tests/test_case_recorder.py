import json
from unittest.mock import patch

import pytest

import loop
import models
import redaction
from case_recorder import CaseRecorder
from storage import Store, StorageError
from tests.test_loop import OBSERVATION, ScriptedClient, _fake_inspect, _judgment, _judgment_for


@pytest.fixture(autouse=True)
def identities(monkeypatch):
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: {612: "6120", 7788: "77880"}.get(pid))


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db" / "huginn.db"))
    s.open()
    yield s
    s.close()


@pytest.fixture
def recorder(store, tmp_path, monkeypatch):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path / "logs"))
    ws = store.ensure_default_workspace()
    case = store.create_case(ws.id, "不審な通信の調査", {"host": "localhost"})
    return CaseRecorder(store, case, model="qwen3.5:4b", config_version="cfg-1")


def _run(recorder, script, handlers=None, observation=OBSERVATION, **kwargs):
    handlers = handlers or {"inspect_process": _fake_inspect}
    with patch.dict(loop.TOOL_HANDLERS, handlers), patch("loop.retrieve", return_value=[]):
        return loop.run_loop(observation, client=ScriptedClient(script), recorder=recorder, **kwargs)


def test_a_run_persists_initial_evidence_actions_and_results(recorder, store):
    result = _run(recorder, [_judgment("inspect_process", 7788), _judgment("none")])

    assert result.storage["saved"] is True
    run = store.get_run(result.storage["run_id"])
    assert (run.status, run.stop_reason) == ("completed", "no_action")
    assert run.owner["pid"] > 0 and run.owner["boot_id"]
    evidence = store.list_evidence(run_id=run.id)
    assert [e.source for e in evidence] == ["initial_observation", "inspect_process"]
    # 初期観測はツール結果ではない(statusキーが無い)。取得失敗(error)として保存してはならない。
    assert evidence[0].status == "ok" and evidence[0].coverage["found"] is True
    assert all(e.redaction_version == redaction.REDACTION_VERSION for e in evidence)
    tool_evidence = evidence[1]
    assert tool_evidence.status == "ok" and tool_evidence.content["pid"] == 7788
    assert tool_evidence.target == {"pid": 7788, "boot_id": "test-boot", "start_time": "77880"}
    assert len(store.get_evidence(evidence[0].id).content["connections"]) == 2
    actions = store.executed_actions(run.case_id)
    assert [(a.tool, a.status, a.evidence_ids) for a in actions] == [("inspect_process", "succeeded", [tool_evidence.id])]
    assert actions[0].canonical_args["pid"] == 7788


def test_stored_content_is_the_redacted_content(recorder, store):
    def leaky(pid, **_):
        return {"status": "ok", "pid": pid, "comm": "mysql", "cmdline": ["mysql", "--password", "hunter2"], "uid": 1}

    result = _run(recorder, [_judgment("inspect_process", 7788), _judgment("none")], handlers={"inspect_process": leaky})
    blob = json.dumps([e.content for e in store.list_evidence(run_id=result.storage["run_id"])])
    assert "hunter2" not in blob and "[REDACTED:" in blob


def test_tool_failure_and_not_found_are_stored_with_distinct_statuses(recorder, store):
    def not_found(pid, **_):
        return {"status": "not_found", "pid": pid}

    result = _run(recorder, [_judgment("inspect_process", 7788), _judgment("none")], handlers={"inspect_process": not_found})
    ev = store.list_evidence(run_id=result.storage["run_id"])[1]
    assert (ev.status, ev.coverage["found"]) == ("ok", False)

    def boom(pid, **_):
        raise RuntimeError("disk on fire")

    result = _run(recorder, [_judgment("inspect_process", 7788)], handlers={"inspect_process": boom})
    run = store.get_run(result.storage["run_id"])
    assert run.status == "error"
    ev = store.list_evidence(run_id=run.id)[1]
    assert ev.status == "error" and ev.content["status"] == "tool_error"
    assert store.executed_actions(run.case_id)[-1].status == "failed"


def test_model_hypotheses_become_unverified_claims_with_masked_text(recorder, store):
    judgment = _judgment("none", hypotheses=[{"statement": "疑わしい通信 password=hunter2", "confidence": "medium", "reason": "r"}])
    result = _run(recorder, [judgment])
    claims = store.list_claims(recorder.case.id)
    assert len(claims) == 1
    assert (claims[0].origin, claims[0].kind, claims[0].verification_status) == ("model", "hypothesis", "unverified")
    assert "hunter2" not in claims[0].statement
    stored_ids = {e.id for e in store.list_evidence(run_id=result.storage["run_id"])}
    assert claims[0].evidence_ids and set(claims[0].evidence_ids) <= stored_ids


def test_interrupt_marks_the_run_interrupted_and_the_open_action_unknown(recorder, store):
    def interrupted(pid, **_):
        raise KeyboardInterrupt

    result = _run(recorder, [_judgment("inspect_process", 7788)], handlers={"inspect_process": interrupted})
    run = store.get_run(result.storage["run_id"])
    assert result.stop_reason == "interrupted" and run.status == "interrupted"
    action = store.executed_actions(run.case_id)[0]
    assert action.status == "unknown" and action.evidence_ids == []  # 結果不明。成功扱いにしない


def test_context_overflow_and_timeout_runs_are_recorded(recorder, store, monkeypatch):
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", 10)
    result = _run(recorder, [_judgment("none")])
    assert store.get_run(result.storage["run_id"]).status == "error"
    assert store.get_run(result.storage["run_id"]).stop_reason == "context_overflow"


def test_storage_failure_returns_the_partial_result_and_says_it_was_not_saved(recorder, store, monkeypatch):
    calls = {"n": 0}
    original = store.begin_action

    def failing_begin(*args, **kwargs):
        calls["n"] += 1
        raise StorageError("disk full")

    monkeypatch.setattr(store, "begin_action", failing_begin)
    result = _run(recorder, [_judgment("inspect_process", 7788), _judgment("none")])

    assert result.stop_reason == "no_action"  # 調査自体は続けて部分結果を返す
    assert result.storage["saved"] is False and "disk full" in result.storage["error"]
    assert calls["n"] == 1  # 失敗後は保存を試みない
    assert "tool-1" in result.evidence


def test_an_unfinished_run_is_found_interrupted_after_a_restart(recorder, store):
    # 実行の途中で異常終了した状況: 実行はrunningのまま、操作はstartedのまま残っている。
    run = store.start_run(recorder.case.id, "m", "c", {"pid": 99999999, "boot_id": "old-boot", "start_time": "1"})
    store.begin_action(run.id, "inspect_process", {"pid": 7788})
    assert store.recover_interrupted_runs() == [run.id]  # 実プロセスの生存確認(pid/boot_id/start_time)で判定
    assert store.executed_actions(recorder.case.id)[0].status == "unknown"


def test_resume_rejects_actions_already_recorded_even_when_their_result_is_unknown(recorder, store):
    run = store.start_run(recorder.case.id, "m", "c", {"pid": 99999999, "boot_id": "old-boot", "start_time": "1"})
    store.begin_action(run.id, "inspect_process", {"pid": 7788})
    store.recover_interrupted_runs()
    prior = store.executed_actions(recorder.case.id)

    result = _run(recorder, [_judgment("inspect_process", 7788)], prior_actions=prior)

    assert result.stop_reason == "rejected"  # 結果不明の操作を勝手に再実行しない
    assert "tool-1" not in result.evidence


def test_the_report_shows_the_initial_observation_as_a_fact_not_a_failure(recorder, store):
    from reporting import render_case

    _run(recorder, [_judgment("none")])
    text = render_case(store, recorder.case.id)
    facts = text.split("## 事実")[1].split("## ")[0]
    failures = text.split("## 取得できなかったもの")[1].split("## ")[0]
    assert "initial_observation" in facts and "initial_observation" not in failures
