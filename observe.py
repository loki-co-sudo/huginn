"""`ss -tunapH` の取得とパース(HUGINN_CONCEPT.md Phase 3)。observations抽出はここでPython側が行い、LLMには渡さない。"""

import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Optional

import config
from process_identity import read_boot_id, read_start_time

_ADDR_PORT_BRACKETED = re.compile(r"^\[([^\]]+)\](?:%[\w.\-]+)?:(\S+)$")
_PROCESS_ENTRY = re.compile(r'\("([^"]+)",pid=(\d+)')


@dataclass
class Connection:
    proto: str
    state: str
    local_addr: str
    local_port: str
    peer_addr: str
    peer_port: str
    process_name: Optional[str]
    pid: Optional[int]
    raw: str


def _split_addr_port(token: str):
    bracketed = _ADDR_PORT_BRACKETED.match(token)
    if bracketed:
        return bracketed.group(1), bracketed.group(2)
    addr_part, _, port = token.rpartition(":")
    addr = addr_part.split("%", 1)[0]
    return addr, port


def parse_ss_output(text: str) -> list[Connection]:
    """`ss -tunapH`(ヘッダ無し)のテキストをConnectionのlistへ変換する。"""
    connections = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue

        fields = line.split()
        if len(fields) < 6:
            print(f"[huginn] observe: skipping malformed ss line: {line!r}", file=sys.stderr)
            continue

        proto, state, _recvq, _sendq, local_token, peer_token = fields[:6]
        process_field = fields[6] if len(fields) > 6 else ""

        local_addr, local_port = _split_addr_port(local_token)
        peer_addr, peer_port = _split_addr_port(peer_token)

        process_match = _PROCESS_ENTRY.search(process_field)
        process_name = process_match.group(1) if process_match else None
        pid = int(process_match.group(2)) if process_match else None

        connections.append(
            Connection(
                proto=proto,
                state=state,
                local_addr=local_addr,
                local_port=local_port,
                peer_addr=peer_addr,
                peer_port=peer_port,
                process_name=process_name,
                pid=pid,
                raw=line,
            )
        )
    return connections


def collect_connections() -> list[Connection]:
    """実機で`ss -tunapH`を実行して取得する。argv形式でshell=Trueは使わない(HUGINN_CONCEPT.md §8)。"""
    result = subprocess.run(
        ["ss", "-tunapH"],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return parse_ss_output(result.stdout)


def build_observation(connections: list[Connection], *, live: bool = False) -> dict:
    """state filterと件数上限を適用し、LLMへ渡すObservationを組み立てる。"""
    filtered = [c for c in connections if c.state in config.OBSERVE_STATE_FILTER]
    included = filtered[: config.OBSERVE_CONNECTION_LIMIT]
    boot_id = read_boot_id() if live else None
    observed_connections = []
    for connection in included:
        item = asdict(connection)
        # A saved ss fixture is useful for analysis but must never authorize a
        # current /proc read.  Only a live collection gets a process identity.
        if live and connection.pid is not None:
            item["start_time"] = read_start_time(connection.pid)
        observed_connections.append(item)
    return {
        "source": "ss -tunapH",
        "capture": {"kind": "live_local" if live else "fixture", "boot_id": boot_id},
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "connection_count_total": len(connections),
        "connection_count_included": len(included),
        "connections": observed_connections,
    }
