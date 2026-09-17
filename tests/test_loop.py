from unittest.mock import patch

import actions
import loop
from ollama_client import ChatResult

OBSERVATION = {
    "source": "ss -tunapH",
    "connections": [{"pid": 7788}, {"pid": 612}],
}


class ScriptedClient:
    """呼ばれるたびに事前に用意したjudgment(JUDGMENT_SCHEMA形状)を順番に返す。"""

    def __init__(self, script):
        self._script = list(script)
        self.calls = 0

    def chat(self, system_prompt, user_prompt, format="json"):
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


def _judgment(action="none", pid=None):
    return {
        "hypotheses": [],
        "recommended_actions": [],
        "next_action": {"action": action, "args": {"pid": pid}, "reason": "test"},
    }


def _fake_inspect(pid):
    return {"status": "ok", "pid": pid}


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
        {"step": 1, "action": "inspect_process", "args": {"pid": 7788}, "result": {"status": "ok", "pid": 7788}}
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
        "pid": 7788,
        "reason": "test",
    }
    assert result.observation["tool_results"] == []
