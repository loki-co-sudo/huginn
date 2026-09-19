"""Read Linux process start time without trusting a process name as identity."""

from pathlib import Path


def read_start_time(pid: int) -> str | None:
    if type(pid) is not int or pid <= 0:
        return None
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
        # comm is parenthesized and may itself contain spaces or parentheses.
        fields = text[text.rindex(")") + 1:].split()
        value = fields[19]  # field 22; fields starts at field 3 (state).
        return value if value.isdigit() else None
    except (OSError, ValueError, IndexError):
        return None


def read_boot_id() -> str | None:
    """Return the Linux boot identifier used with a process start time.

    A start-time tick is only meaningful within one boot.  The value is kept
    in the in-memory observation for R0; persistent target identities are an
    R1 concern.
    """
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return value or None
    except OSError:
        return None


def build_target_ledger(observation: dict) -> dict[int, dict]:
    """Build controller-owned inspectable process targets from trusted results.

    A PID alone never authorizes inspection.  Each entry must carry a boot ID
    and process start time from a successful local observation.  Fixture
    connections deliberately do not enter the ledger.
    """
    ledger: dict[int, dict] = {}

    def add(pid, start_time, boot_id, source):
        if type(pid) is not int or pid <= 0:
            return
        if not (isinstance(start_time, str) and start_time.isdigit() and isinstance(boot_id, str) and boot_id):
            return
        identity = (boot_id, start_time)
        entry = ledger.setdefault(pid, {"pid": pid, "identities": {}, "conflicted": False})
        entry["identities"].setdefault(identity, []).append(source)
        entry["conflicted"] = len(entry["identities"]) > 1

    capture = observation.get("capture") or {}
    if capture.get("kind") == "live_local":
        boot_id = capture.get("boot_id")
        for connection in observation.get("connections", []):
            add(connection.get("pid"), connection.get("start_time"), boot_id, "connection")

    for record in observation.get("tool_results", []):
        result = record.get("result") or {}
        if result.get("status") != "ok":
            continue
        if record.get("action") == "list_processes":
            boot_id = result.get("boot_id")
            for process in result.get("processes", []):
                add(process.get("pid"), process.get("start_time"), boot_id, "process_list")
        elif record.get("action") == "inspect_service":
            main_process = result.get("main_process") or {}
            add(
                main_process.get("pid"),
                main_process.get("start_time"),
                main_process.get("boot_id"),
                "service",
            )

    for entry in ledger.values():
        if not entry["conflicted"]:
            (boot_id, start_time), sources = next(iter(entry["identities"].items()))
            entry.update({"boot_id": boot_id, "start_time": start_time, "sources": sources})
        del entry["identities"]
    return ledger
