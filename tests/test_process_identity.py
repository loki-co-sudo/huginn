import os
from unittest.mock import patch

import pytest

from actions import ActionValidationError, inspect_process, validate_next_action
from process_identity import read_start_time


def observation(pid=42, start="100", status="ok"):
    return {"connections": [], "tool_results": [{
        "action": "list_processes", "args": {},
        "result": {"status": status, "processes": [{"pid": pid, "start_time": start}]},
    }]}


def proposal(pid=42):
    return {"action": "inspect_process", "args": {"pid": pid}, "reason": "test"}


def test_stat_parser_handles_parentheses_and_spaces():
    stat = "42 (a ) tricky name) " + " ".join(["S"] + ["0"] * 18 + ["12345", "0"])
    with patch("process_identity.Path.read_text", return_value=stat):
        assert read_start_time(42) == "12345"


def test_live_identity_is_stable():
    value = read_start_time(os.getpid())
    assert value is not None
    assert value == read_start_time(os.getpid())


@pytest.mark.parametrize("value", [True, 0, -1, "42"])
def test_invalid_pid_rejected(value):
    with pytest.raises(ActionValidationError):
        validate_next_action(proposal(value), observation(value))


def test_listed_pid_can_be_inspected():
    with patch("actions.read_start_time", return_value="100"):
        result = validate_next_action(proposal(), observation())
    assert result["args"] == {"pid": 42, "expected_start_time": "100"}


@pytest.mark.parametrize("current", [None, "101"])
def test_disappeared_or_reused_pid_rejected(current):
    with patch("actions.read_start_time", return_value=current):
        with pytest.raises(ActionValidationError):
            validate_next_action(proposal(), observation())


@pytest.mark.parametrize("start,status", [(None, "ok"), ("100", "error")])
def test_unverified_listing_does_not_authorize(start, status):
    with pytest.raises(ActionValidationError):
        validate_next_action(proposal(), observation(start=start, status=status))


def test_identity_argument_does_not_bypass_duplicate_check():
    obs = observation()
    obs["tool_results"].append({"action": "inspect_process", "args": {"pid": 42, "expected_start_time": "100"}})
    with pytest.raises(ActionValidationError, match="already executed"):
        validate_next_action(proposal(), obs)


@pytest.mark.parametrize("identities", [["other"], ["100", "other"]])
def test_inspection_discards_changed_target(identities, tmp_path, monkeypatch):
    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    with patch("actions.read_start_time", side_effect=identities):
        result = inspect_process(os.getpid(), expected_start_time="100")
    assert result == {"status": "target_changed", "pid": os.getpid()}
    assert "cmdline" not in (tmp_path / "tool_calls.jsonl").read_text()


def test_live_listing_to_inspection(tmp_path, monkeypatch):
    from actions import list_processes

    monkeypatch.setattr("config.LOG_DIR", str(tmp_path))
    listing = list_processes()
    obs = {"connections": [], "tool_results": [{"action": "list_processes", "args": {}, "result": listing}]}
    validated = validate_next_action(proposal(os.getpid()), obs)
    result = inspect_process(**validated["args"])
    assert result["status"] == "ok"
    assert result["pid"] == os.getpid()
