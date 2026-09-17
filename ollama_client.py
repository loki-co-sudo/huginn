"""Ollama /api/chat への問い合わせと構造化ログ記録のみを担当する(HUGINN_CONCEPT.md 4.2)。"""

import json
import os
import time
from dataclasses import dataclass
from typing import Any

import requests

import config


class OllamaClientError(Exception):
    """OllamaClient関連エラーの基底クラス。"""


class OllamaConnectionError(OllamaClientError):
    """Ollamaサーバーに接続できなかった。"""


class OllamaTimeoutError(OllamaClientError):
    """応答がタイムアウトした。"""


class OllamaHTTPError(OllamaClientError):
    """OllamaがHTTPエラーを返した(モデル未検出など)。"""

    def __init__(self, status_code, body):
        self.status_code = status_code
        self.body = body
        super().__init__(f"Ollama returned HTTP {status_code}: {body}")


class OllamaJSONError(OllamaClientError):
    """message.contentがJSONとしてパースできなかった。"""

    def __init__(self, raw_content):
        self.raw_content = raw_content
        super().__init__(f"Model response was not valid JSON: {raw_content!r}")


@dataclass
class ChatResult:
    parsed: Any
    raw_content: str
    model: str
    total_duration_ns: int
    load_duration_ns: int
    prompt_eval_count: int
    prompt_eval_duration_ns: int
    eval_count: int
    eval_duration_ns: int


class OllamaClient:
    """Ollama /api/chat への問い合わせと構造化ログ記録を担当する。"""

    def __init__(self, base_url=None, model=None, timeout=None, num_ctx=None, log_dir=None):
        self.base_url = base_url or config.OLLAMA_URL
        self.model = model or config.MODEL
        self.timeout = timeout or config.REQUEST_TIMEOUT
        self.num_ctx = num_ctx or config.NUM_CTX
        self.log_dir = log_dir or config.LOG_DIR

    def chat(self, system_prompt: str, user_prompt: str, format: Any = "json") -> ChatResult:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "think": False,
            "format": format,
            "options": {"num_ctx": self.num_ctx},
        }

        try:
            response = requests.post(
                f"{self.base_url}/api/chat", json=payload, timeout=self.timeout
            )
        except requests.exceptions.Timeout as exc:
            self._log(payload, error=f"timeout: {exc}")
            raise OllamaTimeoutError(str(exc)) from exc
        except requests.exceptions.ConnectionError as exc:
            self._log(payload, error=f"connection_error: {exc}")
            raise OllamaConnectionError(str(exc)) from exc

        if response.status_code != 200:
            self._log(payload, error=f"http_{response.status_code}", raw_response=response.text)
            raise OllamaHTTPError(response.status_code, response.text)

        body = response.json()
        raw_content = body.get("message", {}).get("content", "")

        try:
            parsed = json.loads(raw_content)
        except json.JSONDecodeError as exc:
            self._log(payload, error="json_decode_error", raw_response=raw_content)
            raise OllamaJSONError(raw_content) from exc

        result = ChatResult(
            parsed=parsed,
            raw_content=raw_content,
            model=body.get("model", self.model),
            total_duration_ns=body.get("total_duration", 0),
            load_duration_ns=body.get("load_duration", 0),
            prompt_eval_count=body.get("prompt_eval_count", 0),
            prompt_eval_duration_ns=body.get("prompt_eval_duration", 0),
            eval_count=body.get("eval_count", 0),
            eval_duration_ns=body.get("eval_duration", 0),
        )
        self._log(payload, raw_response=raw_content, result=result)
        return result

    def _log(self, payload, raw_response=None, error=None, result=None):
        os.makedirs(self.log_dir, exist_ok=True)
        record = {
            "timestamp": time.time(),
            "model": self.model,
            "request": payload,
            "raw_response": raw_response,
            "error": error,
            "parsed_ok": result is not None,
        }
        if result is not None:
            record["total_duration_ns"] = result.total_duration_ns
            record["load_duration_ns"] = result.load_duration_ns
            record["prompt_eval_count"] = result.prompt_eval_count
            record["prompt_eval_duration_ns"] = result.prompt_eval_duration_ns
            record["eval_count"] = result.eval_count
            record["eval_duration_ns"] = result.eval_duration_ns

        log_path = os.path.join(self.log_dir, "ollama_client.jsonl")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
