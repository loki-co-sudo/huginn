import json
from unittest.mock import patch

import pytest
import requests

from ollama_client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaJSONError,
    OllamaProtocolError,
    OllamaTimeoutError,
)


def _client(tmp_path):
    return OllamaClient(
        base_url="http://localhost:11434",
        model="qwen3.5:4b",
        timeout=5,
        num_ctx=4096,
        log_dir=str(tmp_path),
    )


def _fake_response(status_code=200, content='{"ok": true}'):
    class FakeResponse:
        def __init__(self):
            self.status_code = status_code
            self.text = content

        def json(self):
            return {
                "model": "qwen3.5:4b",
                "message": {"role": "assistant", "content": content},
                "total_duration": 123,
                "load_duration": 10,
                "prompt_eval_count": 20,
                "prompt_eval_duration": 30,
                "eval_count": 5,
                "eval_duration": 456,
            }

    return FakeResponse()


def test_chat_success_parses_json(tmp_path):
    client = _client(tmp_path)
    with patch("ollama_client.requests.post", return_value=_fake_response()) as mock_post:
        result = client.chat("system", "user")

    assert result.parsed == {"ok": True}
    assert result.eval_count == 5
    mock_post.assert_called_once()
    sent = mock_post.call_args.kwargs["json"]
    assert sent["stream"] is False
    assert sent["think"] is False
    assert sent["format"] == "json"
    log_file = tmp_path / "ollama_client.jsonl"
    assert log_file.exists()
    record = json.loads(log_file.read_text().strip().splitlines()[-1])
    assert record["parsed_ok"] is True


def test_chat_connection_error(tmp_path):
    client = _client(tmp_path)
    with patch(
        "ollama_client.requests.post",
        side_effect=requests.exceptions.ConnectionError("refused"),
    ):
        with pytest.raises(OllamaConnectionError):
            client.chat("system", "user")


def test_chat_timeout(tmp_path):
    client = _client(tmp_path)
    with patch(
        "ollama_client.requests.post",
        side_effect=requests.exceptions.Timeout("slow"),
    ):
        with pytest.raises(OllamaTimeoutError):
            client.chat("system", "user")


def test_chat_http_error(tmp_path):
    client = _client(tmp_path)
    with patch(
        "ollama_client.requests.post",
        return_value=_fake_response(status_code=404, content="model not found"),
    ):
        with pytest.raises(OllamaHTTPError) as exc_info:
            client.chat("system", "user")
    assert exc_info.value.status_code == 404


def test_chat_invalid_json_content(tmp_path):
    client = _client(tmp_path)
    with patch(
        "ollama_client.requests.post",
        return_value=_fake_response(content="not json at all"),
    ):
        with pytest.raises(OllamaJSONError):
            client.chat("system", "user")


def _raw_response(body, status_code=200):
    class RawResponse:
        def __init__(self):
            self.status_code = status_code
            self.text = str(body)

        def json(self):
            if isinstance(body, Exception):
                raise body
            return body

    return RawResponse()


def test_chat_midstream_disconnect_is_a_client_error(tmp_path):
    # Ollamaが応答の途中で落ちると、requestsはTimeout/ConnectionError以外の例外を出す。
    client = _client(tmp_path)
    for exc in (
        requests.exceptions.ChunkedEncodingError("peer closed"),
        requests.exceptions.ContentDecodingError("bad body"),
    ):
        with patch("ollama_client.requests.post", side_effect=exc):
            with pytest.raises(OllamaConnectionError):
                client.chat("system", "user")
    record = json.loads((tmp_path / "ollama_client.jsonl").read_text().strip().splitlines()[-1])
    assert record["error"].startswith("connection_error")


@pytest.mark.parametrize(
    "body",
    [
        ValueError("not json"),
        ["not", "a", "dict"],
        {"message": "not a dict"},
        {"message": {"role": "assistant", "content": None}},
        {"message": {"role": "assistant"}},
    ],
)
def test_chat_malformed_body_is_a_protocol_error(tmp_path, body):
    client = _client(tmp_path)
    with patch("ollama_client.requests.post", return_value=_raw_response(body)):
        with pytest.raises(OllamaProtocolError):
            client.chat("system", "user")
    record = json.loads((tmp_path / "ollama_client.jsonl").read_text().strip().splitlines()[-1])
    assert record["error"].startswith("protocol_error")
    assert record["parsed_ok"] is False


def test_chat_per_call_timeout_is_clamped_to_the_client_timeout(tmp_path):
    client = _client(tmp_path)  # timeout=5
    with patch("ollama_client.requests.post", return_value=_fake_response()) as mock_post:
        client.chat("system", "user", timeout=2.5)
        assert mock_post.call_args.kwargs["timeout"] == 2.5
        client.chat("system", "user", timeout=999)
        assert mock_post.call_args.kwargs["timeout"] == 5
        client.chat("system", "user")
        assert mock_post.call_args.kwargs["timeout"] == 5


def test_chat_rejects_a_non_positive_timeout_without_calling_ollama(tmp_path):
    client = _client(tmp_path)
    with patch("ollama_client.requests.post") as mock_post:
        with pytest.raises(OllamaTimeoutError):
            client.chat("system", "user", timeout=0)
    mock_post.assert_not_called()


# --- R0-5: 送信時の最後の砦。Ollamaに黙って切り詰められる長さのプロンプトは送らない ---

def test_an_over_budget_prompt_is_never_sent(tmp_path):
    from ollama_client import OllamaPromptTooLongError

    client = _client(tmp_path)  # num_ctx=4096 -> 予算1843トークン
    with patch("ollama_client.requests.post") as mock_post:
        with pytest.raises(OllamaPromptTooLongError) as exc_info:
            client.chat("system", "x" * 20000)
    mock_post.assert_not_called()
    assert exc_info.value.required_tokens > exc_info.value.budget_tokens == 1843
    record = json.loads((tmp_path / "ollama_client.jsonl").read_text().strip().splitlines()[-1])
    assert record["error"].startswith("prompt_too_long")


def test_the_prompt_budget_follows_the_clients_own_num_ctx(tmp_path):
    from ollama_client import OllamaClient

    small = OllamaClient(base_url="http://x", model="m", timeout=5, num_ctx=4096, log_dir=str(tmp_path))
    large = OllamaClient(base_url="http://x", model="m", timeout=5, num_ctx=8192, log_dir=str(tmp_path))
    prompt = "x" * 4000  # 約2200トークン: 4096では収まらず、8192では収まる
    with patch("ollama_client.requests.post", return_value=_fake_response()):
        large.chat("system", prompt)
        with pytest.raises(Exception):
            small.chat("system", prompt)


def test_generation_options_are_sent_only_when_set(tmp_path, monkeypatch):
    monkeypatch.setattr("config.TEMPERATURE", None)
    monkeypatch.setattr("config.SEED", None)
    with patch("ollama_client.requests.post", return_value=_fake_response()) as mock_post:
        _client(tmp_path).chat("system", "user")
    sent = mock_post.call_args.kwargs["json"]
    assert sent["options"] == {"num_ctx": 4096}  # 未指定ならモデル既定値のまま(従来と同じ要求)
    assert "keep_alive" not in sent

    monkeypatch.setattr("config.TEMPERATURE", 0.0)
    monkeypatch.setattr("config.SEED", 42)
    monkeypatch.setattr("config.KEEP_ALIVE", "30m")
    with patch("ollama_client.requests.post", return_value=_fake_response()) as mock_post:
        _client(tmp_path).chat("system", "user")
    sent = mock_post.call_args.kwargs["json"]
    assert sent["options"] == {"num_ctx": 4096, "temperature": 0.0, "seed": 42}
    assert sent["keep_alive"] == "30m"

    explicit = OllamaClient(num_ctx=4096, log_dir=str(tmp_path), options={"temperature": 0.3})
    with patch("ollama_client.requests.post", return_value=_fake_response()) as mock_post:
        explicit.chat("system", "user")
    assert mock_post.call_args.kwargs["json"]["options"] == {"num_ctx": 4096, "temperature": 0.3}


def test_last_metrics_reports_tokens_and_durations_and_resets_on_failure(tmp_path):
    client = _client(tmp_path)
    with patch("ollama_client.requests.post", return_value=_fake_response()):
        client.chat("system", "user")
    metrics = client.last_metrics
    assert metrics["prompt_tokens"] == 20 and metrics["output_tokens"] == 5
    assert set(metrics) >= {"prompt_eval_sec", "eval_sec", "load_sec", "total_sec", "estimated_prompt_tokens"}
    record = json.loads((tmp_path / "ollama_client.jsonl").read_text().strip().splitlines()[-1])
    assert record["estimate_low"] is False and record["options"]["num_ctx"] == 4096

    with patch("ollama_client.requests.post", side_effect=requests.exceptions.ConnectionError("down")):
        with pytest.raises(OllamaConnectionError):
            client.chat("system", "user")
    assert client.last_metrics is None


def test_log_flags_an_estimate_below_the_measured_prompt_size(tmp_path):
    response = _fake_response()
    original = response.json

    def bigger():
        body = original()
        body["prompt_eval_count"] = 5000
        return body

    response.json = bigger
    with patch("ollama_client.requests.post", return_value=response):
        _client(tmp_path).chat("system", "user")
    record = json.loads((tmp_path / "ollama_client.jsonl").read_text().strip().splitlines()[-1])
    assert record["estimate_low"] is True


def test_defaults_are_temperature_zero_with_a_seed_and_can_be_handed_back_to_the_model(tmp_path, monkeypatch):
    import importlib

    import config

    try:
        monkeypatch.delenv("HUGINN_TEMPERATURE", raising=False)
        monkeypatch.delenv("HUGINN_SEED", raising=False)
        importlib.reload(config)
        assert config.generation_options() == {"temperature": 0.0, "seed": 42}
        monkeypatch.setenv("HUGINN_TEMPERATURE", "model")
        monkeypatch.setenv("HUGINN_SEED", "")
        importlib.reload(config)
        assert config.generation_options() == {}
    finally:
        monkeypatch.undo()
        importlib.reload(config)
