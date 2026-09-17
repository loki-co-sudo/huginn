import pytest

from analysis import AnalysisValidationError, analyze
from ollama_client import ChatResult


class FakeClient:
    def __init__(self, parsed):
        self._parsed = parsed
        self.calls = []

    def chat(self, system_prompt, user_prompt, format="json"):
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
