"""Agent Controller(Phase 4): allowlistされたツールの検証と実行のみを担当し、LLMの出力は信用しない(HUGINN_CONCEPT.md 4.2/§8)。"""

import json
import os
import subprocess
import sys
import time

import config
from schema import ALLOWED_ACTION_NAMES

_PROC_READER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_proc_reader.py")

# Phase 5: risk=="read_only_local"のみループが自動実行してよい(§8の承認方針)。
# それ以外は将来のツール追加時にここへ書く --- ループはこれを見て停止する。
RISK = {"inspect_process": "read_only_local"}


class ActionValidationError(Exception):
    """next_actionがallowlist・引数のどちらかで検証に失敗した。"""


class NoAction:
    """追加調査は不要、と判断された状態を表す(next_action.action == 'none')。"""

    def __repr__(self):
        return "NoAction()"


def validate_next_action(next_action: dict, observation: dict):
    """next_actionをobservationのpid集合と突き合わせて検証する。schemaのenum/型はここでも独立に再チェックする(§4.2)。"""
    action = next_action.get("action")
    if action not in ALLOWED_ACTION_NAMES:
        raise ActionValidationError(f"'{action}' is not an allowlisted action")

    if action == "none":
        return NoAction()

    if action == "inspect_process":
        pid = (next_action.get("args") or {}).get("pid")
        if not isinstance(pid, int):
            raise ActionValidationError(f"inspect_process requires an integer pid, got {pid!r}")

        known_pids = {c.get("pid") for c in observation.get("connections", [])}
        if pid not in known_pids:
            raise ActionValidationError(
                f"pid {pid} does not appear in the given observation; refusing to inspect an unverified pid"
            )

        already_done = {
            (r.get("action"), (r.get("args") or {}).get("pid")) for r in observation.get("tool_results", [])
        }
        if (action, pid) in already_done:
            raise ActionValidationError(f"inspect_process(pid={pid}) was already executed in this loop")

        return {"action": "inspect_process", "pid": pid, "reason": next_action.get("reason", "")}

    raise ActionValidationError(f"no handler registered for allowlisted action '{action}'")


def inspect_process(pid: int) -> dict:
    """/procを直接読む読み取り専用の調査。sudoは使わず、権限不足は事実として返す(§13)。"""
    proc_dir = f"/proc/{pid}"
    if not os.path.isdir(proc_dir):
        result = {"status": "not_found", "pid": pid}
        _log_tool_call("inspect_process", {"pid": pid}, result)
        return result

    try:
        with open(f"{proc_dir}/comm", encoding="utf-8") as f:
            comm = f.read().strip()
        with open(f"{proc_dir}/cmdline", "rb") as f:
            cmdline = [part.decode("utf-8", errors="replace") for part in f.read().split(b"\x00") if part]
        uid = None
        with open(f"{proc_dir}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("Uid:"):
                    uid = int(line.split()[1])
                    break
        try:
            exe = os.readlink(f"{proc_dir}/exe")
        except (PermissionError, OSError):
            exe = None
    except PermissionError:
        result = {"status": "permission_denied", "pid": pid}
        _log_tool_call("inspect_process", {"pid": pid}, result)
        return result
    except FileNotFoundError:
        # /proc/<pid>はあったが、調査の間にプロセスが終了した可能性がある。
        result = {"status": "not_found", "pid": pid}
        _log_tool_call("inspect_process", {"pid": pid}, result)
        return result

    result = {
        "status": "ok",
        "pid": pid,
        "comm": comm,
        "cmdline": cmdline,
        "uid": uid,
        "exe": exe,
    }
    _log_tool_call("inspect_process", {"pid": pid}, result)
    return result


def inspect_process_sudo(pid: int) -> dict:
    """人間の明示的な承認(main.pyの確認プロンプト+sudo自身の認証)を経てのみ呼ばれる昇格読み取り。next_actionのallowlistには含めず、LLMからは到達できない導線にする(2026-09-18、ひろ指示でPhase 4の「sudo絶対不可」から変更)。"""
    try:
        completed = subprocess.run(
            ["sudo", sys.executable, _PROC_READER, str(pid)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        result = {"status": "timeout", "pid": pid}
        _log_tool_call("inspect_process_sudo", {"pid": pid}, result)
        return result

    if completed.returncode != 0 or not completed.stdout.strip():
        result = {"status": "sudo_failed", "pid": pid, "stderr": completed.stderr.strip()[:500]}
        _log_tool_call("inspect_process_sudo", {"pid": pid}, result)
        return result

    try:
        result = json.loads(completed.stdout.strip())
    except json.JSONDecodeError:
        result = {"status": "invalid_reader_output", "pid": pid}

    _log_tool_call("inspect_process_sudo", {"pid": pid}, result)
    return result


def _log_tool_call(action: str, args: dict, result: dict):
    os.makedirs(config.LOG_DIR, exist_ok=True)
    record = {
        "timestamp": time.time(),
        "action": action,
        "args": args,
        "result": result,
    }
    log_path = os.path.join(config.LOG_DIR, "tool_calls.jsonl")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
