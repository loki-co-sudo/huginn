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
