import pytest

from analysis import AnalysisValidationError, analyze, judge
from ollama_client import ChatResult


class FakeClient:
    def __init__(self, parsed):
        self._parsed = parsed
        self.calls = []

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        self.calls.append({"system_prompt": system_prompt, "user_prompt": user_prompt, "format": format})
        raw = "<fake raw content>"
        return ChatResult(
            parsed=self._parsed,
            raw_content=raw,
            model="qwen3.5:4b",
            total_duration_ns=0,
            load_duration_ns=0,
            prompt_eval_count=0,
            prompt_eval_duration_ns=0,
            eval_count=0,
            eval_duration_ns=0,
        )


VALID_RESPONSE = {
    "observations": ["sshdが0.0.0.0:22でLISTENしている"],
    "hypotheses": [
        {
            "statement": "外部からのSSHアクセスが許可されている",
            "confidence": "medium",
            "reason": "0.0.0.0はすべてのインターフェースを意味するため",
        }
    ],
    "recommended_actions": ["sshd_configのListenAddressを確認する"],
}


def test_analyze_valid_response_passes_through():
    client = FakeClient(VALID_RESPONSE)
    result = analyze("dummy observation text", client=client)

    assert result == VALID_RESPONSE
    assert client.calls[0]["user_prompt"] == "dummy observation text"


def test_analyze_passes_schema_as_format():
    client = FakeClient(VALID_RESPONSE)
    analyze("dummy observation text", client=client)

    sent_format = client.calls[0]["format"]
    assert sent_format["type"] == "object"
    assert set(sent_format["required"]) == {"observations", "hypotheses", "recommended_actions"}


def test_analyze_missing_required_key_raises():
    broken = {"observations": [], "hypotheses": []}  # recommended_actions missing
    client = FakeClient(broken)

    with pytest.raises(AnalysisValidationError):
        analyze("dummy observation text", client=client)


def test_analyze_invalid_confidence_enum_raises():
    broken = {
        "observations": [],
        "hypotheses": [
            {"statement": "x", "confidence": "very high", "reason": "y"}
        ],
        "recommended_actions": [],
    }
    client = FakeClient(broken)

    with pytest.raises(AnalysisValidationError):
        analyze("dummy observation text", client=client)


VALID_JUDGMENT_RESPONSE = {
    "hypotheses": VALID_RESPONSE["hypotheses"],
    "recommended_actions": VALID_RESPONSE["recommended_actions"],
    "next_action": {
        "action": "inspect_process",
        "args": {"pid": 7788, "log_source": None, "service_name": None},
        "reason": "外部への不審な接続元プロセスを確認したい",
    },
}


def test_judge_passes_through_observation_and_next_action():
    observation = {"source": "ss -tunapH", "connections": [{"pid": 7788}]}
    client = FakeClient(VALID_JUDGMENT_RESPONSE)

    result = judge(observation, client=client)

    assert result["observation"] == observation
    assert result["hypotheses"] == VALID_JUDGMENT_RESPONSE["hypotheses"]
    assert result["recommended_actions"] == VALID_JUDGMENT_RESPONSE["recommended_actions"]
    assert result["next_action"] == VALID_JUDGMENT_RESPONSE["next_action"]


def test_judge_missing_next_action_raises():
    broken = {"hypotheses": [], "recommended_actions": []}  # next_action missing
    client = FakeClient(broken)

    with pytest.raises(AnalysisValidationError):
        judge({"connections": []}, client=client)


def test_judge_keeps_snapshot_after_caller_mutation():
    observation = {"connections": [{"pid": 7788}]}
    result = judge(observation, client=FakeClient(VALID_JUDGMENT_RESPONSE))
    observation["connections"][0]["pid"] = 999
    assert result["observation"]["connections"] == [{"pid": 7788}]
