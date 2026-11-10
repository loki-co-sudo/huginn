"""Ollama /api/chat への問い合わせと構造化ログ記録のみを担当する(HUGINN_CONCEPT.md 4.2)。"""

import json
import os
import time
from dataclasses import dataclass
from typing import Any

import requests

import config
import context_budget
from redaction import redact_text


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


class OllamaPromptTooLongError(OllamaClientError):
    """プロンプトがOllamaの入力上限を超える。そのまま送ると黙って切り詰められるため、送らない。"""

    def __init__(self, required_tokens, budget_tokens):
        self.required_tokens = required_tokens
        self.budget_tokens = budget_tokens
        super().__init__(
            f"prompt needs about {required_tokens} tokens but at most {budget_tokens} fit in num_ctx; "
            "fit the observation first (context_budget.fit_observation) or raise HUGINN_NUM_CTX"
        )


class OllamaProtocolError(OllamaClientError):
    """HTTP 200だがボディがOllamaの応答形式(JSONオブジェクト+message.content文字列)ではなかった。"""

    def __init__(self, reason, raw_body=None):
        self.reason = reason
        self.raw_body = raw_body
        super().__init__(f"Unexpected Ollama response body: {reason}")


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

    def __init__(self, base_url=None, model=None, timeout=None, num_ctx=None, log_dir=None,
                 options=None, keep_alive=None):
        self.base_url = base_url or config.OLLAMA_URL
        self.model = model or config.MODEL
        self.timeout = timeout or config.REQUEST_TIMEOUT
        self.num_ctx = num_ctx or config.NUM_CTX
        self.log_dir = log_dir or config.LOG_DIR
        # 明示された生成設定だけを要求に含める。空ならモデル既定値(従来と同じ要求)。
        self.options = dict(config.generation_options() if options is None else options)
        self.keep_alive = config.KEEP_ALIVE if keep_alive is None else keep_alive
        # 直近の成功した呼び出しの計測値(入力・出力のトークン数と所要時間)。失敗した呼び出しではNone。
        self.last_metrics = None

    def chat(
        self, system_prompt: str, user_prompt: str, format: Any = "json", timeout: float = None
    ) -> ChatResult:
        """timeoutは今回の要求だけに使う上限(秒)。クライアント既定値を超えては使わない。
        呼び出し側が調査全体の残時間を渡す用途で、0以下なら要求を送らずOllamaTimeoutErrorにする。"""
        request_timeout = self.timeout if timeout is None else min(timeout, self.timeout)
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "think": False,
            "format": format,
            "options": {"num_ctx": self.num_ctx, **self.options},
        }
        if self.keep_alive:
            payload["keep_alive"] = self.keep_alive
        self.last_metrics = None

        # 最後の砦: Ollamaは入力が上限を超えると先頭4トークンだけ残して黙って切り詰める。送る前に止める。
        required = context_budget.system_prompt_tokens(system_prompt) + context_budget.estimate_tokens(user_prompt)
        budget = context_budget.prompt_token_budget(self.num_ctx)
        if required > budget:
            self._log(payload, error=f"prompt_too_long: needs about {required} tokens, at most {budget} fit")
            raise OllamaPromptTooLongError(required, budget)

        if request_timeout <= 0:
            self._log(payload, error="timeout: no time left for the request")
            raise OllamaTimeoutError("no time left for the request")

        try:
            response = requests.post(
                f"{self.base_url}/api/chat", json=payload, timeout=request_timeout
            )
        except requests.exceptions.Timeout as exc:
            self._log(payload, error=f"timeout: {exc}")
            raise OllamaTimeoutError(str(exc)) from exc
        except requests.exceptions.RequestException as exc:
            # ConnectionErrorのほか、応答の途中でOllamaが落ちたときのChunkedEncodingError等も含む。
            self._log(payload, error=f"connection_error: {exc}")
            raise OllamaConnectionError(str(exc)) from exc

        if response.status_code != 200:
            self._log(payload, error=f"http_{response.status_code}", raw_response=response.text)
            raise OllamaHTTPError(response.status_code, response.text)

        try:
            body = response.json()
        except ValueError as exc:
            self._log(payload, error="protocol_error: body is not JSON", raw_response=response.text)
            raise OllamaProtocolError("body is not JSON", response.text) from exc
        message = body.get("message") if isinstance(body, dict) else None
        raw_content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(raw_content, str):
            reason = "message.content is missing or not a string"
            self._log(payload, error=f"protocol_error: {reason}", raw_response=str(body)[:2000])
            raise OllamaProtocolError(reason, str(body)[:2000])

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
        self.last_metrics = {
            "prompt_tokens": result.prompt_eval_count,
            "output_tokens": result.eval_count,
            "estimated_prompt_tokens": required,
            "prompt_eval_sec": round(result.prompt_eval_duration_ns / 1e9, 2),
            "eval_sec": round(result.eval_duration_ns / 1e9, 2),
            "load_sec": round(result.load_duration_ns / 1e9, 2),
            "total_sec": round(result.total_duration_ns / 1e9, 2),
        }
        self._log(payload, raw_response=raw_content, result=result, estimated_tokens=required)
        return result

    def _log(self, payload, raw_response=None, error=None, result=None, estimated_tokens=None):
        os.makedirs(self.log_dir, exist_ok=True)
        record = {
            "timestamp": time.time(),
            "model": self.model,
            "error": error,
            "parsed_ok": result is not None,
            "prompt_chars": sum(len(m.get("content", "")) for m in payload["messages"]),
            "response_chars": len(raw_response or ""),
        }
        if config.LOG_FULL_REQUESTS:
            # 全文は秘密情報を含み得るため、有効でもマスクしてから書く。
            masked = dict(payload)
            masked["messages"] = [
                {**m, "content": redact_text(m.get("content", ""))} for m in payload["messages"]
            ]
            record["request"] = masked
            record["raw_response"] = redact_text(raw_response) if raw_response is not None else None
        if result is not None:
            record["total_duration_ns"] = result.total_duration_ns
            record["load_duration_ns"] = result.load_duration_ns
            record["prompt_eval_count"] = result.prompt_eval_count
            record["prompt_eval_duration_ns"] = result.prompt_eval_duration_ns
            record["eval_count"] = result.eval_count
            record["eval_duration_ns"] = result.eval_duration_ns
            record["options"] = payload["options"]
            if estimated_tokens is not None:
                record["estimated_prompt_tokens"] = estimated_tokens
                # 概算は実測以上になるはず。下回ったら予算管理が切り詰めを見逃す恐れがあるので記録に残す。
                record["estimate_low"] = bool(result.prompt_eval_count and result.prompt_eval_count > estimated_tokens)

        log_path = os.path.join(self.log_dir, "ollama_client.jsonl")
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
