import json
from unittest.mock import patch

import pytest
import requests

from ollama_client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaHTTPError,
    OllamaJSONError,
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
