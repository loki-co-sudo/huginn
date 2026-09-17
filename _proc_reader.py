"""単独で/proc/<pid>を読みJSON1行をstdoutへ出力する。sudoで昇格実行される想定のため、標準ライブラリのみに依存し、このファイル単体で完結させる(HUGINN_CONCEPT.md Phase 4)。"""

import json
import os
import sys


def read_process(pid: int) -> dict:
    proc_dir = f"/proc/{pid}"
    if not os.path.isdir(proc_dir):
        return {"status": "not_found", "pid": pid}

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
        except OSError:
            exe = None
    except PermissionError:
        return {"status": "permission_denied", "pid": pid}
    except FileNotFoundError:
        return {"status": "not_found", "pid": pid}

    return {
        "status": "ok",
        "pid": pid,
        "comm": comm,
        "cmdline": cmdline,
        "uid": uid,
        "exe": exe,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2 or not sys.argv[1].isdigit():
        print(json.dumps({"status": "invalid_args"}))
        raise SystemExit(1)
    print(json.dumps(read_process(int(sys.argv[1]))))
