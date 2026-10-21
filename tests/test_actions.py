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
    inspect_service,
    list_processes,
    list_services,
    read_logs,
    validate_next_action,
)
from process_identity import read_start_time as real_read_start_time

OBSERVATION = {
    "source": "ss -tunapH",
    "capture": {"kind": "live_local", "boot_id": "test-boot"},
    "connections": [
        {"pid": 612, "process_name": "sshd", "start_time": "6120"},
        {"pid": 7788, "process_name": "python3", "start_time": "77880"},
        {"pid": None, "process_name": None},
    ],
}


@pytest.fixture(autouse=True)
def verified_test_identities(monkeypatch):
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr(
        "actions.read_start_time",
        lambda pid: {612: "6120", 7788: "77880"}.get(pid, real_read_start_time(pid)),
    )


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
        "args": {"pid": 7788, "expected_start_time": "77880", "expected_boot_id": "test-boot"},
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


def test_validate_next_action_list_services_is_accepted():
    next_action = {"action": "list_services", "args": {}, "reason": "サービスの健全性を確認したい"}
    result = validate_next_action(next_action, OBSERVATION)
    assert result == {"action": "list_services", "args": {}, "reason": "サービスの健全性を確認したい"}


def test_validate_next_action_rejects_duplicate_list_services():
    observation = dict(OBSERVATION)
    observation["tool_results"] = [{"step": 1, "action": "list_services", "args": {}, "result": {}}]
    next_action = {"action": "list_services", "args": {}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, observation)


def test_validate_next_action_inspect_service_known_unit_is_accepted():
    observation = dict(OBSERVATION)
    observation["tool_results"] = [
        {
            "step": 1,
            "action": "list_services",
            "args": {},
            "result": {"notable": [{"unit": "loki-killswitch.service"}]},
        }
    ]
    next_action = {
        "action": "inspect_service",
        "args": {"service_name": "loki-killswitch.service"},
        "reason": "クラッシュループしてないか確認したい",
    }
    result = validate_next_action(next_action, observation)
    assert result == {
        "action": "inspect_service",
        "args": {"service_name": "loki-killswitch.service"},
        "reason": "クラッシュループしてないか確認したい",
    }


def test_validate_next_action_rejects_unlisted_service_name():
    # list_servicesの結果に出てきてないサービス名は拒否する(pidの実在チェックと同じ理由)。
    next_action = {
        "action": "inspect_service",
        "args": {"service_name": "invented-fake.service"},
        "reason": "x",
    }
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, OBSERVATION)


def test_validate_next_action_rejects_malformed_service_name():
    observation = dict(OBSERVATION)
    observation["tool_results"] = [
        {"step": 1, "action": "list_services", "args": {}, "result": {"notable": [{"unit": "; rm -rf /"}]}}
    ]
    next_action = {"action": "inspect_service", "args": {"service_name": "; rm -rf /"}, "reason": "x"}
    with pytest.raises(ActionValidationError):
        validate_next_action(next_action, observation)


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


def test_list_services_on_this_machine_succeeds(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = list_services()
    assert result["status"] == "ok"
    assert isinstance(result["notable"], list)
    assert result["total_count"] >= result["notable_count"]


def test_list_services_parses_fake_systemctl_output_without_shell(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    fake_output = (
        "loki-killswitch.service                              loaded    activating auto-restart Loki KillSwitch\n"
        "sshd.service                                          loaded    active     running    OpenSSH server\n"
    )
    fake = MagicMock(returncode=0, stdout=fake_output, stderr="")

    with patch("actions.subprocess.run", return_value=fake) as mock_run:
        result = list_services()

    args, kwargs = mock_run.call_args
    assert args[0][0] == "systemctl"
    assert "shell" not in kwargs
    assert result["total_count"] == 2
    assert result["notable_count"] == 1
    assert result["notable"][0]["unit"] == "loki-killswitch.service"
    assert result["notable"][0]["sub"] == "auto-restart"


def test_inspect_service_rejects_malformed_name(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    result = inspect_service("; rm -rf /")
    assert result == {"status": "invalid_service_name", "service_name": "; rm -rf /"}


def test_inspect_service_reports_not_found_for_unknown_unit(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    fake = MagicMock(returncode=0, stdout="LoadState=not-found\nActiveState=inactive\n", stderr="")

    with patch("actions.subprocess.run", return_value=fake):
        result = inspect_service("nonexistent-fake.service")

    assert result == {"status": "not_found", "service_name": "nonexistent-fake.service"}


def test_inspect_service_extracts_relevant_properties_without_shell(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    fake_output = (
        "LoadState=loaded\n"
        "ActiveState=activating\n"
        "SubState=auto-restart\n"
        "MainPID=0\n"
        "NRestarts=174786\n"
        "ExecStart={ path=/usr/local/bin/loki-killswitch ; argv[]=... }\n"
        "SomeIrrelevantProperty=noise\n"
    )
    fake = MagicMock(returncode=0, stdout=fake_output, stderr="")

    with patch("actions.subprocess.run", return_value=fake) as mock_run:
        result = inspect_service("loki-killswitch.service")

    args, kwargs = mock_run.call_args
    assert args[0] == ["systemctl", "show", "loki-killswitch.service", "--no-pager"]
    assert "shell" not in kwargs
    assert result["status"] == "ok"
    assert result["properties"]["SubState"] == "auto-restart"
    assert result["properties"]["NRestarts"] == "174786"
    assert "SomeIrrelevantProperty" not in result["properties"]


def test_inspect_service_records_a_stable_main_process_identity(tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: "123" if pid == 42 else None)
    initial = MagicMock(returncode=0, stdout="LoadState=loaded\nMainPID=42\n", stderr="")
    confirmed = MagicMock(returncode=0, stdout="MainPID=42\n", stderr="")

    with patch("actions.subprocess.run", side_effect=[initial, confirmed]) as mock_run:
        result = inspect_service("example.service")

    assert result["main_process"] == {"pid": 42, "start_time": "123", "boot_id": "test-boot"}
    assert mock_run.call_args_list[1].args[0][-1] == "--property=MainPID"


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


# --- R0-4: 調査全体の期限(絶対時刻)を各サブプロセスの残時間に反映する ---

def _clock_at(monkeypatch, now):
    state = {"now": now}
    monkeypatch.setattr("actions._clock", lambda: state["now"])
    return state


def _ok_completed(stdout=""):
    fake = MagicMock()
    fake.returncode = 0
    fake.stdout = stdout
    fake.stderr = ""
    return fake


def test_subprocess_timeout_is_clamped_to_the_remaining_deadline(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    _clock_at(monkeypatch, 100.0)
    with patch("actions.subprocess.run", return_value=_ok_completed("a\n")) as mock_run:
        read_logs("recent", deadline=107.5)
        assert mock_run.call_args.kwargs["timeout"] == 7.5
        read_logs("recent", deadline=1000.0)
        assert mock_run.call_args.kwargs["timeout"] == 15
        read_logs("recent")
        assert mock_run.call_args.kwargs["timeout"] == 15


@pytest.mark.parametrize(
    "call",
    [
        lambda d: read_logs("recent", deadline=d),
        lambda d: list_services(deadline=d),
        lambda d: inspect_service("ssh.service", deadline=d),
    ],
)
def test_no_subprocess_starts_after_the_deadline(monkeypatch, tmp_path, call):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    _clock_at(monkeypatch, 100.0)
    with patch("actions.subprocess.run") as mock_run:
        result = call(100.0)
    mock_run.assert_not_called()
    assert result["status"] == "timeout"


def test_inspect_service_second_call_shares_the_same_deadline(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    state = _clock_at(monkeypatch, 100.0)
    shown = _ok_completed("LoadState=loaded\nActiveState=active\nMainPID=612\nId=ssh.service\n")
    timeouts = []

    def fake_run(cmd, **kwargs):
        timeouts.append(kwargs["timeout"])
        state["now"] += 4.0  # 各呼び出しが4秒使う
        return shown if len(timeouts) == 1 else _ok_completed("MainPID=612\n")

    with patch("actions.subprocess.run", side_effect=fake_run):
        inspect_service("ssh.service", deadline=106.0)

    assert timeouts == [6.0, 2.0]  # 2回目は残り2秒しか使えない(各15秒ではない)


# --- R0-4: コマンド不在と出力量の上限 ---

@pytest.mark.parametrize(
    "call,command",
    [
        (lambda: read_logs("recent"), "journalctl"),
        (lambda: list_services(), "systemctl"),
        (lambda: inspect_service("ssh.service"), "systemctl"),
    ],
)
def test_missing_command_is_reported_as_a_tool_status(monkeypatch, tmp_path, call, command):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    with patch("actions.subprocess.run", side_effect=FileNotFoundError(2, "No such file", command)):
        result = call()
    assert result["status"] == "command_not_found"
    assert result["command"] == command
    record = json.loads((tmp_path / "tool_calls.jsonl").read_text().strip().splitlines()[-1])
    assert record["result"]["status"] == "command_not_found"


def test_missing_command_during_mainpid_confirmation_does_not_crash(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    shown = _ok_completed("LoadState=loaded\nActiveState=active\nMainPID=42\nId=ssh.service\n")
    monkeypatch.setattr("actions.read_start_time", lambda pid: "123")
    with patch("actions.subprocess.run", side_effect=[shown, FileNotFoundError(2, "gone", "systemctl")]):
        result = inspect_service("ssh.service")
    assert result["status"] == "ok"
    assert "main_process" not in result  # 再確認できなかったPIDは調査対象にしない


def test_read_logs_output_is_capped_and_marked_truncated(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("actions.config.TOOL_OUTPUT_MAX_CHARS", 1000)
    monkeypatch.setattr("actions.config.TOOL_OUTPUT_MAX_LINE_CHARS", 100)
    stdout = "\n".join(f"line{i:02d} " + "x" * 500 for i in range(50)) + "\n"
    with patch("actions.subprocess.run", return_value=_ok_completed(stdout)):
        result = read_logs("recent")
    assert result["line_count"] == 50  # 取得できた総数は変えない
    assert result["truncated"] is True
    assert result["omitted_count"] == 50 - len(result["lines"])
    assert all(len(line) <= 100 for line in result["lines"])
    assert sum(len(line) for line in result["lines"]) <= 1000
    assert result["lines"][-1].startswith("line49")  # 新しい行を残す


def test_read_logs_within_the_cap_is_not_marked_truncated(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    with patch("actions.subprocess.run", return_value=_ok_completed("a\nb\n")):
        result = read_logs("recent")
    assert result == {"status": "ok", "source": "recent", "line_count": 2, "lines": ["a", "b"]}


def test_list_processes_is_capped_newest_first(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("actions.config.TOOL_OUTPUT_MAX_ITEMS", 3)
    result = list_processes()
    assert result["status"] == "ok"
    assert result["count"] > 3  # 実際の総数
    assert len(result["processes"]) == 3
    assert result["truncated"] is True
    assert result["omitted_count"] == result["count"] - 3
    started = [int(p["start_time"]) for p in result["processes"]]
    assert started == sorted(started, reverse=True)


def test_list_services_notable_is_capped(monkeypatch, tmp_path):
    monkeypatch.setattr("actions.config.LOG_DIR", str(tmp_path))
    monkeypatch.setattr("actions.config.TOOL_OUTPUT_MAX_ITEMS", 3)
    stdout = "".join(f"svc{i}.service loaded failed failed Svc {i}\n" for i in range(10))
    with patch("actions.subprocess.run", return_value=_ok_completed(stdout)):
        result = list_services()
    assert result["total_count"] == 10 and result["notable_count"] == 10
    assert len(result["notable"]) == 3
    assert result["truncated"] is True
    assert result["omitted_count"] == 7
