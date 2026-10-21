"""Agent Controller(Phase 4): allowlistされたツールの検証と実行のみを担当し、LLMの出力は信用しない(HUGINN_CONCEPT.md 4.2/§8)。"""

import json
import os
import re
import subprocess
import sys
import time

import config
from process_identity import build_target_ledger, read_boot_id, read_start_time
from redaction import redact_tool_result
from schema import ALLOWED_ACTION_NAMES, ALLOWED_LOG_SOURCES

_PROC_READER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_proc_reader.py")

# journalctlの引数。ここに無いsourceは受理しない(任意コマンド実行・任意path読み取りを防ぐ)。
_clock = time.monotonic


class _CommandNotFound(Exception):
    """外部コマンド(journalctl/systemctl)が存在しない。呼び出し側がstatusとして返す。"""

    def __init__(self, command):
        self.command = command
        super().__init__(command)


def _run(cmd, default_timeout, deadline=None):
    """調査全体の期限(time.monotonic基準の絶対時刻)を超えない範囲でsubprocessを実行する。
    期限が来ていれば起動せずTimeoutExpiredにするので、呼び出し側の既存のtimeout処理がそのまま使える。"""
    timeout = default_timeout
    if deadline is not None:
        remaining = deadline - _clock()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(cmd, 0)
        timeout = min(default_timeout, remaining)
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise _CommandNotFound(cmd[0]) from exc


_JOURNALCTL_ARGS = {
    "recent": ["-n", "50"],
    "errors": ["-n", "50", "-p", "err"],
    "kernel": ["-n", "50", "-k"],
}

# Phase 5/6.2/6.3: risk=="read_only_local"のみループが自動実行してよい(§8の承認方針)。
# いずれもこのマシン自身への読み取り専用操作。対象ホストを選ぶ種類のツール
# (run_nmap等)は別のrisk区分になる想定で、追加時はここに書く。
RISK = {
    "inspect_process": "read_only_local",
    "list_processes": "read_only_local",
    "read_logs": "read_only_local",
    "list_services": "read_only_local",
    "inspect_service": "read_only_local",
}

_SERVICE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9@_.\-]+\.service$")
# 「壊れているかもしれない」を示すsystemdのsub state。list_servicesはこれらを中心に返す。
_NOTABLE_SUB_STATES = {"auto-restart", "failed"}


class ActionValidationError(Exception):
    """next_actionがallowlist・引数のどちらかで検証に失敗した。"""


class NoAction:
    """追加調査は不要、と判断された状態を表す(next_action.action == 'none')。"""

    def __repr__(self):
        return "NoAction()"


def _already_executed(observation: dict, action: str, args: dict) -> bool:
    return any(
        r.get("action") == action
        and {k: v for k, v in (r.get("args") or {}).items() if k not in {"expected_start_time", "expected_boot_id"}} == args
        for r in observation.get("tool_results", [])
    )


def validate_next_action(next_action: dict, observation: dict):
    """next_actionを検証する。schemaのenum/型・pidの実在・重複実行はここでも独立に再チェックする(§4.2)。

    有効ならNoActionまたは{'action','args','reason'}(argsはハンドラへ**展開して渡す形)を返し、
    無効なら実行せずActionValidationErrorを送出する。
    """
    action = next_action.get("action")
    if action not in ALLOWED_ACTION_NAMES:
        raise ActionValidationError(f"'{action}' is not an allowlisted action")

    if action == "none":
        return NoAction()

    reason = next_action.get("reason", "")
    raw_args = next_action.get("args") or {}

    if action == "inspect_process":
        pid = raw_args.get("pid")
        if type(pid) is not int or pid <= 0:
            raise ActionValidationError(f"inspect_process requires an integer pid, got {pid!r}")

        ledger = build_target_ledger(observation)
        target = ledger.get(pid)
        if target is None:
            raise ActionValidationError(
                f"pid {pid} has no verified local identity in the target ledger; refusing to inspect it"
            )
        if target["conflicted"]:
            raise ActionValidationError(f"pid {pid} has conflicting identities in the target ledger")
        if read_boot_id() != target["boot_id"] or read_start_time(pid) != target["start_time"]:
            raise ActionValidationError(f"pid {pid} disappeared or changed since its observation")

        args = {"pid": pid}
        if _already_executed(observation, action, args):
            raise ActionValidationError(f"inspect_process(pid={pid}) was already executed in this loop")
        args["expected_start_time"] = target["start_time"]
        args["expected_boot_id"] = target["boot_id"]
        return {"action": action, "args": args, "reason": reason}

    if action == "list_processes":
        args = {}
        if _already_executed(observation, action, args):
            raise ActionValidationError("list_processes was already executed in this loop")
        return {"action": action, "args": args, "reason": reason}

    if action == "read_logs":
        source = raw_args.get("log_source")
        if source not in ALLOWED_LOG_SOURCES:
            raise ActionValidationError(f"'{source}' is not an allowlisted log source")

        args = {"source": source}
        if _already_executed(observation, action, args):
            raise ActionValidationError(f"read_logs(source={source}) was already executed in this loop")
        return {"action": action, "args": args, "reason": reason}

    if action == "list_services":
        args = {}
        if _already_executed(observation, action, args):
            raise ActionValidationError("list_services was already executed in this loop")
        return {"action": action, "args": args, "reason": reason}

    if action == "inspect_service":
        name = raw_args.get("service_name")
        if not isinstance(name, str) or not _SERVICE_NAME_PATTERN.match(name):
            raise ActionValidationError(f"inspect_service requires a valid *.service unit name, got {name!r}")

        known_units = set()
        for r in observation.get("tool_results", []):
            if r.get("action") == "list_services":
                for s in (r.get("result") or {}).get("notable", []):
                    known_units.add(s.get("unit"))
        if name not in known_units:
            raise ActionValidationError(
                f"service '{name}' does not appear in a prior list_services result; "
                "refusing to inspect an unverified service"
            )

        args = {"service_name": name}
        if _already_executed(observation, action, args):
            raise ActionValidationError(f"inspect_service(service_name={name}) was already executed in this loop")
        return {"action": action, "args": args, "reason": reason}

    raise ActionValidationError(f"no handler registered for allowlisted action '{action}'")


def inspect_process(
    pid: int, expected_start_time: str = None, expected_boot_id: str = None, deadline: float = None
) -> dict:
    """/procを直接読む読み取り専用の調査。sudoは使わず、権限不足は事実として返す(§13)。"""
    if expected_start_time is not None and (
        read_boot_id() != expected_boot_id or read_start_time(pid) != expected_start_time
    ):
        result = {"status": "target_changed", "pid": pid}
        _log_tool_call("inspect_process", {"pid": pid}, result)
        return result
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

    if expected_start_time is not None and (
        read_boot_id() != expected_boot_id or read_start_time(pid) != expected_start_time
    ):
        result = {"status": "target_changed", "pid": pid}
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


def list_processes(deadline: float = None) -> dict:
    """/procを列挙し稼働中プロセスの一覧を返す(読み取り専用、sudoは使わない)。

    接続を持たないプロセスも追加調査できるよう、PIDと起動時刻を返す。
    読み取り中に終了・置換されたプロセスは一覧に含めない。
    """
    boot_id = read_boot_id()
    if boot_id is None:
        result = {"status": "identity_unavailable", "count": 0, "processes": []}
        _log_tool_call("list_processes", {}, result)
        return result
    processes = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        proc_dir = f"/proc/{pid}"
        start_time = read_start_time(pid)
        if start_time is None:
            continue
        try:
            with open(f"{proc_dir}/comm", encoding="utf-8") as f:
                comm = f.read().strip()
            uid = None
            with open(f"{proc_dir}/status", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
        except (FileNotFoundError, PermissionError):
            # 列挙中にプロセスが終了した、または権限不足。全体は失敗させずスキップする。
            continue
        if read_start_time(pid) != start_time:
            continue
        processes.append({"pid": pid, "comm": comm, "uid": uid, "start_time": start_time})

    if read_boot_id() != boot_id:
        result = {"status": "identity_unavailable", "count": len(processes), "processes": processes}
        _log_tool_call("list_processes", {}, {"status": result["status"], "count": len(processes)})
        return result
    total = len(processes)
    result = {"status": "ok", "count": total, "processes": processes, "boot_id": boot_id}
    if total > config.TOOL_OUTPUT_MAX_ITEMS:
        # 全件ではモデルの文脈予算を超える。調査対象にしやすい新しい起動順で上限まで返し、
        # 一覧に載せなかったPIDは台帳にも入らない(見えていないPIDを調査対象にしない)。
        newest = sorted(processes, key=lambda p: int(p["start_time"]), reverse=True)
        result["processes"] = newest[: config.TOOL_OUTPUT_MAX_ITEMS]
        result["truncated"] = True
        result["omitted_count"] = total - config.TOOL_OUTPUT_MAX_ITEMS
        result["order"] = "newest_first"
    # 全件をログに書くとjsonlが肥大化するため、件数のみ記録する(processesの中身はresultとして呼び出し元へは渡る)。
    _log_tool_call("list_processes", {}, {"status": "ok", "count": len(processes)})
    return result


def _cap_lines(lines):
    """ログ行を1行あたりと合計の文字数で切り詰め、新しい行を残す。(切り詰め後の行, 省いた行数)を返す。"""
    lines = [line[: config.TOOL_OUTPUT_MAX_LINE_CHARS] for line in lines]
    kept = []
    total = 0
    for line in reversed(lines):
        if total + len(line) > config.TOOL_OUTPUT_MAX_CHARS:
            break
        kept.append(line)
        total += len(line)
    kept.reverse()
    return kept, len(lines) - len(kept)


def read_logs(source: str, deadline: float = None) -> dict:
    """journalctlから直近のログを読む(読み取り専用、sudoは使わない)。

    sourceは固定allowlist(_JOURNALCTL_ARGS)のみ受理し、任意pathの読み取りは行わない。
    """
    if source not in _JOURNALCTL_ARGS:
        result = {"status": "invalid_source", "source": source}
        _log_tool_call("read_logs", {"source": source}, result)
        return result

    cmd = ["journalctl", "--no-pager", "--output=short-iso"] + _JOURNALCTL_ARGS[source]
    try:
        completed = _run(cmd, 15, deadline)
    except subprocess.TimeoutExpired:
        result = {"status": "timeout", "source": source}
        _log_tool_call("read_logs", {"source": source}, result)
        return result
    except _CommandNotFound as exc:
        result = {"status": "command_not_found", "source": source, "command": exc.command}
        _log_tool_call("read_logs", {"source": source}, result)
        return result

    if completed.returncode != 0:
        # sudoは使わず、権限不足やjournalctl自体の失敗はそのまま事実として返す(§13)。
        result = {
            "status": "permission_denied",
            "source": source,
            "stderr": completed.stderr.strip()[:300],
        }
        _log_tool_call("read_logs", {"source": source}, result)
        return result

    all_lines = [line for line in completed.stdout.splitlines() if line]
    lines, omitted = _cap_lines(all_lines)
    result = {"status": "ok", "source": source, "line_count": len(all_lines), "lines": lines}
    if omitted or any(len(line) > config.TOOL_OUTPUT_MAX_LINE_CHARS for line in all_lines):
        # 行の欠落または1行の切り詰めがあった。総数(line_count)は取得できた行数のまま。
        result["truncated"] = True
        result["omitted_count"] = omitted
    _log_tool_call(
        "read_logs", {"source": source}, {"status": "ok", "source": source, "line_count": len(all_lines)}
    )
    return result


def list_services(deadline: float = None) -> dict:
    """systemdサービスユニットを列挙し、正常でない状態(failed/auto-restart等)のものを中心に返す
    (読み取り専用、sudoは使わない)。

    2026-09-19の実機インシデント(loki-killswitch/loki-protectionが数万回クラッシュループ
    していたのに気づかなかった)を踏まえて追加した。`ss`ベースの観測はネットワーク接続が
    無いプロセスの故障を検知できないため、サービスの健全性を独立した調査経路として持つ。
    """
    try:
        completed = _run(
            ["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"],
            15,
            deadline,
        )
    except subprocess.TimeoutExpired:
        result = {"status": "timeout"}
        _log_tool_call("list_services", {}, result)
        return result
    except _CommandNotFound as exc:
        result = {"status": "command_not_found", "command": exc.command}
        _log_tool_call("list_services", {}, result)
        return result

    if completed.returncode != 0:
        result = {"status": "error", "stderr": completed.stderr.strip()[:300]}
        _log_tool_call("list_services", {}, result)
        return result

    services = []
    for line in completed.stdout.splitlines():
        parts = line.split(None, 4)
        if len(parts) < 4:
            continue
        unit, load, active, sub = parts[:4]
        description = parts[4] if len(parts) > 4 else ""
        services.append({"unit": unit, "load": load, "active": active, "sub": sub, "description": description})

    notable = [s for s in services if s["active"] == "failed" or s["sub"] in _NOTABLE_SUB_STATES]

    result = {
        "status": "ok",
        "total_count": len(services),
        "notable_count": len(notable),
        "notable": notable[: config.TOOL_OUTPUT_MAX_ITEMS],
    }
    if len(notable) > config.TOOL_OUTPUT_MAX_ITEMS:
        result["truncated"] = True
        result["omitted_count"] = len(notable) - config.TOOL_OUTPUT_MAX_ITEMS
    _log_tool_call(
        "list_services", {}, {"status": "ok", "total_count": len(services), "notable_count": len(notable)}
    )
    return result


# systemctl showの全出力(数百行)をそのままLLMへ渡すとcontextを圧迫するため、
# 実際の調査(今回のインシデント)で使った項目だけに絞る。
_INSPECT_SERVICE_KEYS = [
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "MainPID",
    "NRestarts",
    "ExecMainStartTimestamp",
    "ExecStart",
    "CapabilityBoundingSet",
    "User",
    "Result",
]


def inspect_service(service_name: str, deadline: float = None) -> dict:
    """systemctl showで1つのサービスの詳細プロパティを読む(読み取り専用、sudoは使わない)。"""
    if not _SERVICE_NAME_PATTERN.match(service_name):
        result = {"status": "invalid_service_name", "service_name": service_name}
        _log_tool_call("inspect_service", {"service_name": service_name}, result)
        return result

    try:
        completed = _run(["systemctl", "show", service_name, "--no-pager"], 15, deadline)
    except subprocess.TimeoutExpired:
        result = {"status": "timeout", "service_name": service_name}
        _log_tool_call("inspect_service", {"service_name": service_name}, result)
        return result
    except _CommandNotFound as exc:
        result = {"status": "command_not_found", "service_name": service_name, "command": exc.command}
        _log_tool_call("inspect_service", {"service_name": service_name}, result)
        return result

    if completed.returncode != 0:
        result = {"status": "error", "service_name": service_name, "stderr": completed.stderr.strip()[:300]}
        _log_tool_call("inspect_service", {"service_name": service_name}, result)
        return result

    properties = {}
    for line in completed.stdout.splitlines():
        key, _, value = line.partition("=")
        if key:
            properties[key] = value

    # 存在しないunit名でもsystemctl showは終了コード0・LoadState=not-foundを返す。
    if not properties or properties.get("LoadState") == "not-found":
        result = {"status": "not_found", "service_name": service_name}
        _log_tool_call("inspect_service", {"service_name": service_name}, result)
        return result

    summary = {k: properties.get(k) for k in _INSPECT_SERVICE_KEYS if k in properties}

    # A service's MainPID is only an inspectable process target when the
    # service still names the same PID after its /proc identity was read.
    main_process = None
    try:
        main_pid = int(properties.get("MainPID", "0"))
    except ValueError:
        main_pid = 0
    boot_id = read_boot_id()
    start_time = read_start_time(main_pid)
    if main_pid > 0 and boot_id is not None and start_time is not None:
        try:
            confirmed = _run(
                ["systemctl", "show", service_name, "--no-pager", "--property=MainPID"], 15, deadline
            )
        except (subprocess.TimeoutExpired, _CommandNotFound):
            confirmed = None
        if (
            confirmed is not None
            and confirmed.returncode == 0
            and confirmed.stdout.strip() == f"MainPID={main_pid}"
            and read_boot_id() == boot_id
        ):
            main_process = {"pid": main_pid, "start_time": start_time, "boot_id": boot_id}

    result = {"status": "ok", "service_name": service_name, "properties": summary}
    if main_process is not None:
        result["main_process"] = main_process
    _log_tool_call("inspect_service", {"service_name": service_name}, result)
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
    result, _ = redact_tool_result(result)  # cmdline等の自由記述はログにも秘密を残さない
    record = {
        "timestamp": time.time(),
        "action": action,
        "args": args,
        "result": result,
    }
    log_path = os.path.join(config.LOG_DIR, "tool_calls.jsonl")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
