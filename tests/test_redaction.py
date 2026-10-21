import copy
import json
from unittest.mock import patch

import pytest

import redaction
from redaction import REDACTION_VERSION, redact_text, redact_tool_result

PRIVATE_KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----"


@pytest.mark.parametrize(
    "text,secret",
    [
        ("login password=hunter2 ok", "hunter2"),
        ("PASSWORD: hunter2", "hunter2"),
        ("db_passwd = 's3cr3t value'", "s3cr3t value"),
        ("curl -H 'Authorization: Bearer abc.def-123_xyz' https://example.test", "abc.def-123_xyz"),
        ("api_key=AIzaSyA-1234567890abcdef", "AIzaSyA-1234567890abcdef"),
        ("token=ghp_" + "a" * 36, "ghp_" + "a" * 36),
        ("key AKIAABCDEFGHIJKLMNOP leaked", "AKIAABCDEFGHIJKLMNOP"),
        ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk here", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        ("clone https://user:pa55w0rd@git.example.test/repo.git", "pa55w0rd"),
        ("secret blob " + PRIVATE_KEY + " end", "b3BlbnNzaC1rZXktdjEAAAAA"),
    ],
)
def test_secrets_in_free_text_are_masked(text, secret):
    out = redact_text(text)
    assert secret not in out
    assert "[REDACTED:" in out


@pytest.mark.parametrize(
    "text",
    [
        "sshd: loki [priv]",
        "Started Session 4 of User loki.",
        "kernel: password prompt skipped",  # 語だけでは伏せない(値の代入形式のみ)
        "listening on 0.0.0.0:8765",
        "",
    ],
)
def test_ordinary_text_is_left_alone(text):
    assert redact_text(text) == text


def test_redaction_is_idempotent():
    text = "password=hunter2 and Authorization: Bearer abc123xyz"
    once = redact_text(text)
    assert redact_text(once) == once


def test_cmdline_argv_options_hide_the_following_value():
    result = {"status": "ok", "pid": 7788, "comm": "mysql", "cmdline": ["mysql", "-u", "root", "--password", "hunter2", "--host=db"], "uid": 1000}
    out, count = redact_tool_result(result)
    assert out["cmdline"] == ["mysql", "-u", "root", "--password", "[REDACTED:secret]", "--host=db"]
    assert count >= 1


def test_identifiers_are_never_touched():
    result = {
        "status": "ok",
        "pid": 7788,
        "boot_id": "5f6e7d8c-1111-2222-3333-444455556666",
        "start_time": "77880",
        "service_name": "ssh.service",
        "processes": [{"pid": 1, "comm": "systemd", "uid": 0, "start_time": "1"}],
        "notable": [{"unit": "token-refresh.service", "load": "loaded", "active": "failed", "sub": "failed", "description": "refresh password=oops"}],
    }
    out, _ = redact_tool_result(result)
    assert out["pid"] == 7788 and out["boot_id"] == result["boot_id"] and out["start_time"] == "77880"
    assert out["service_name"] == "ssh.service"
    assert out["processes"] == result["processes"]
    assert out["notable"][0]["unit"] == "token-refresh.service"  # unit名は識別子
    assert "oops" not in out["notable"][0]["description"]  # 説明文は伏せる


def test_log_lines_stderr_and_execstart_are_redacted_without_mutating_the_input():
    result = {
        "status": "ok",
        "lines": ["a ok", "b password=hunter2"],
        "stderr": "failed token=ghp_" + "b" * 36,
        "properties": {"ExecStart": "{ path=/usr/bin/x ; argv[]=/usr/bin/x --api-key=KEY123456 }", "MainPID": "42"},
    }
    snapshot = copy.deepcopy(result)
    out, count = redact_tool_result(result)
    assert result == snapshot
    blob = json.dumps(out)
    for secret in ("hunter2", "ghp_" + "b" * 36, "KEY123456"):
        assert secret not in blob
    assert out["properties"]["MainPID"] == "42" and out["lines"][0] == "a ok"
    assert count == 3


def test_non_dict_results_pass_through():
    assert redact_tool_result("text") == ("text", 0)
    assert REDACTION_VERSION == "redact-1"


# --- ログ: tool_calls と ollama_client ---

def test_tool_call_log_masks_free_text(tmp_path, monkeypatch):
    import actions

    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    actions._log_tool_call("inspect_process", {"pid": 1}, {"status": "ok", "pid": 1, "cmdline": ["x", "--token", "tok123456"]})
    text = (tmp_path / "tool_calls.jsonl").read_text()
    assert "tok123456" not in text and "[REDACTED:" in text


def _chat_once(tmp_path, monkeypatch, full):
    from ollama_client import OllamaClient

    monkeypatch.setattr("config.LOG_FULL_REQUESTS", full)

    class Resp:
        status_code = 200
        text = ""

        def json(self):
            return {"model": "m", "message": {"role": "assistant", "content": '{"note": "password=hunter2"}'}}

    client = OllamaClient(base_url="http://x", model="m", timeout=5, num_ctx=4096, log_dir=str(tmp_path))
    with patch("ollama_client.requests.post", return_value=Resp()):
        client.chat("system prompt", "user says password=hunter2 and token=ghp_" + "c" * 36)
    return json.loads((tmp_path / "ollama_client.jsonl").read_text().strip().splitlines()[-1])


def test_full_request_logging_is_off_by_default(tmp_path, monkeypatch):
    record = _chat_once(tmp_path, monkeypatch, full=False)
    text = json.dumps(record)
    assert "hunter2" not in text and "ghp_" not in text
    assert "request" not in record and "raw_response" not in record
    assert record["parsed_ok"] is True and record["prompt_chars"] > 0 and record["response_chars"] > 0


def test_full_request_logging_when_enabled_is_still_masked(tmp_path, monkeypatch):
    record = _chat_once(tmp_path, monkeypatch, full=True)
    text = json.dumps(record)
    assert "hunter2" not in text and "ghp_" not in text
    assert record["request"]["messages"][0]["content"] == "system prompt"
    assert "[REDACTED:" in text


# --- ループ: 取り込み時に一度だけ伏せ、台帳に使う識別子は残す ---

def test_loop_masks_tool_results_once_before_the_model_and_evidence(tmp_path, monkeypatch):
    import loop
    from tests.test_loop import OBSERVATION, ScriptedClient, _judgment

    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: {612: "6120", 7788: "77880"}.get(pid))
    client = ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")])
    seen_by_model = []
    original_chat = client.chat

    def spy(system_prompt, user_prompt, **kwargs):
        seen_by_model.append(user_prompt)
        return original_chat(system_prompt, user_prompt, **kwargs)

    client.chat = spy

    def handler(pid, **_):
        return {"status": "ok", "pid": pid, "comm": "mysql", "cmdline": ["mysql", "--password", "hunter2"], "uid": 1}

    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": handler}):
        result = loop.run_loop(OBSERVATION, client=client)

    assert "hunter2" not in seen_by_model[-1]
    assert "hunter2" not in json.dumps(result.evidence)
    assert result.evidence["tool-1"]["result"]["pid"] == 7788
    assert result.evidence["tool-1"]["result"]["cmdline"][-1] == "[REDACTED:secret]"


# --- 利用者提供のJSON(取り込み): キーの許可リストに頼らず、全ての文字列をパターンで伏せる ---

def test_untrusted_json_is_masked_under_unknown_keys_too():
    data = {
        "source": "ss -tunapH",
        "connections": [{"pid": 7788, "start_time": "77880", "weird_field": "run --password hunter2", "note": "Authorization: Bearer abc.def-123_xyz"}],
        "boot_id": "5f6e7d8c-1111-2222-3333-444455556666",
        "nested": {"deep": ["token=ghp_" + "d" * 36]},
    }
    out, count = redaction.redact_untrusted(data)
    blob = json.dumps(out)
    for secret in ("hunter2", "abc.def-123_xyz", "ghp_" + "d" * 36):
        assert secret not in blob
    assert count == 3
    assert out["connections"][0]["pid"] == 7788 and out["connections"][0]["start_time"] == "77880"
    assert out["boot_id"] == data["boot_id"]  # 識別子は変わらない


def test_untrusted_masking_does_not_mutate_the_input_and_passes_scalars():
    data = {"a": ["password=x"]}
    snapshot = copy.deepcopy(data)
    redaction.redact_untrusted(data)
    assert data == snapshot
    assert redaction.redact_untrusted(5) == (5, 0)


def test_space_separated_cli_options_in_free_text_are_masked():
    out = redact_text("exec: mysql -u root --password hunter2 --host=db")
    assert "hunter2" not in out and "--host=db" in out and "-u root" in out
    assert redact_text("curl --token abc123456 --silent") == "curl --token [REDACTED:secret] --silent"
    assert redact_text("tool --password --verbose") == "tool --password --verbose"  # 値ではなく別のオプション
    assert redact_text(redact_text("x --password hunter2")) == redact_text("x --password hunter2")
