import json
import os
import subprocess
from unittest.mock import MagicMock, patch

import pytest

from actions import (
    ActionValidationError,
    NoAction,
    inspect_process,
    inspect_process_sudo,
    list_processes,
    read_logs,
    validate_next_action,
)

OBSERVATION = {
    "source": "ss -tunapH",
    "connections": [
        {"pid": 612, "process_name": "sshd"},
        {"pid": 7788, "process_name": "python3"},
        {"pid": None, "process_name": None},
    ],
}


def test_validate_next_action_none_returns_no_action():
    next_action = {"action": "none", "args": {"pid": None}, "reason": "特に不審な点はない"}
    assert isinstance(validate_next_action(next_action, OBSERVATION), NoAction)


def test_validate_next_action_known_pid_is_accepted():
    next_action = {
        "action": "inspect_process",
        "args": {"pid": 7788},
        "reason": "不審な外部接続のプロセスを確認したい",
    }
    result = validate_next_action(next_action, OBSERVATION)
    assert result == {
        "action": "inspect_process",
        "args": {"pid": 7788},
        "reason": "不審な外部接続のプロセスを確認したい",
    }


def test_validate_next_action_list_processes_is_accepted():
    next_action = {"action": "list_processes", "args": {"pid": None}, "reason": "接続に紐づかないプロセスも見たい"}
    result = validate_next_action(next_action, OBSERVATION)
    assert result == {"action": "list_processes", "args": {}, "reason": "接続に紐づかないプロセスも見たい"}


def test_validate_next_action_rejects_duplicate_list_processes():
    observation = dict(OBSERVATION)
    observation["tool_results"] = [{"step": 1, "action": "list_processes", "args": {}, "result": {}}]
    next_action = {"action": "list_processes", "args": {"pid": None}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, observation)


def test_validate_next_action_read_logs_known_source_is_accepted():
    next_action = {"action": "read_logs", "args": {"log_source": "recent"}, "reason": "最近の様子を見たい"}
    result = validate_next_action(next_action, OBSERVATION)
    assert result == {"action": "read_logs", "args": {"source": "recent"}, "reason": "最近の様子を見たい"}


def test_validate_next_action_rejects_unknown_log_source():
    next_action = {"action": "read_logs", "args": {"log_source": "/etc/shadow"}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, OBSERVATION)


def test_validate_next_action_rejects_pid_not_in_observation():
    next_action = {"action": "inspect_process", "args": {"pid": 99999}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, OBSERVATION)


def test_validate_next_action_rejects_non_integer_pid():
    next_action = {"action": "inspect_process", "args": {"pid": "7788"}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, OBSERVATION)


def test_validate_next_action_rejects_unlisted_action_defense_in_depth():
    # schemaのenumを迂回してControllerへ直接不正な値が来た場合でも拒否する(§4.2)。
    next_action = {"action": "drop_table", "args": {"pid": None}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, OBSERVATION)


def test_inspect_process_self_pid_succeeds(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = inspect_process(os.getpid())
    assert result["status"] == "ok"
    assert result["pid"] == os.getpid()
    assert isinstance(result["cmdline"], list)


def test_inspect_process_not_found(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = inspect_process(999999999)
    assert result == {"status": "not_found", "pid": 999999999}


def test_inspect_process_permission_denied(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    real_open = open

    def fake_open(path, *args, **kwargs):
        if str(path).startswith("/proc/1/"):
            raise PermissionError
        return real_open(path, *args, **kwargs)

    with patch("actions.os.path.isdir", return_value=True), patch(
        "builtins.open", side_effect=fake_open
    ):
        result = inspect_process(1)
    assert result == {"status": "permission_denied", "pid": 1}


def test_inspect_process_logs_tool_call(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    inspect_process(os.getpid())

    log_path = tmp_path / "tool_calls.jsonl"
    assert log_path.exists()
    assert "inspect_process" in log_path.read_text()


def test_list_processes_includes_self_pid(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = list_processes()
    assert result["status"] == "ok"
    pids = {p["pid"] for p in result["processes"]}
    assert os.getpid() in pids


def test_list_processes_logs_summary_not_full_list(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    list_processes()

    log_path = tmp_path / "tool_calls.jsonl"
    record = json.loads(log_path.read_text().strip().splitlines()[-1])
    assert record["action"] == "list_processes"
    assert "processes" not in record["result"]
    assert "count" in record["result"]


def test_read_logs_recent_succeeds_on_this_machine(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = read_logs("recent")
    assert result["status"] in ("ok", "permission_denied")
    if result["status"] == "ok":
        assert isinstance(result["lines"], list)


def test_read_logs_rejects_unknown_source(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = read_logs("/etc/shadow")
    assert result == {"status": "invalid_source", "source": "/etc/shadow"}


def test_read_logs_uses_journalctl_without_shell(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    fake = MagicMock(returncode=0, stdout="line1\nline2\n", stderr="")

    with patch("actions.subprocess.run", return_value=fake) as mock_run:
        result = read_logs("errors")

    args, kwargs = mock_run.call_args
    assert args[0][0] == "journalctl"
    assert "-p" in args[0] and "err" in args[0]
    assert "shell" not in kwargs
    assert result["status"] == "ok"
    assert result["line_count"] == 2


def test_inspect_process_sudo_invokes_sudo_exactly_once(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    fake = MagicMock(returncode=0, stdout=json.dumps({"status": "ok", "pid": 42}), stderr="")

    with patch("actions.subprocess.run", return_value=fake) as mock_run:
        result = inspect_process_sudo(42)

    assert mock_run.call_count == 1
    argv = mock_run.call_args.args[0]
    assert argv[0] == "sudo"
    assert argv[-1] == "42"
    assert "_proc_reader.py" in argv[-2]
    assert result == {"status": "ok", "pid": 42}


def test_inspect_process_sudo_failure_returns_structured_status(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    fake = MagicMock(returncode=1, stdout="", stderr="sudo: a password is required")

    with patch("actions.subprocess.run", return_value=fake):
        result = inspect_process_sudo(42)

    assert result["status"] == "sudo_failed"
    assert result["pid"] == 42


def test_inspect_process_sudo_timeout_returns_structured_status(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))

    with patch("actions.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="sudo", timeout=30)):
        result = inspect_process_sudo(42)

    assert result == {"status": "timeout", "pid": 42}


def test_proc_reader_script_runs_standalone_on_self_pid():
    import sys

    from actions import _PROC_READER

    completed = subprocess.run(
        [sys.executable, _PROC_READER, str(os.getpid())],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert completed.returncode == 0
    parsed = json.loads(completed.stdout)
    assert parsed["status"] == "ok"
    assert parsed["pid"] == os.getpid()
