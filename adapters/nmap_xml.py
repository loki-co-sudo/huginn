"""保存済みのNmap XML(-oX)の取り込み専用アダプター。実行機能は持たない(R5で別に追加)。

外部ファイルなので信頼しない: `<!ENTITY`と、`[`・`SYSTEM`・`PUBLIC`を含むDOCTYPEは拒否する(本物のNmapの
`<!DOCTYPE nmaprun>`と、file://を指すxml-stylesheet指示は受け付けるが、スタイルシートは決して辿らない)。
サイズ・要素数に上限を設け、途中で切れたXMLは正常完了として扱わない。サービス名はツールが報告した推定で、
`method`(table=ポート番号からの推定/probed=検出)と`conf`を残す。開いているポートだけで脆弱性とは判定しない。
スクリプト出力やバナーに秘密が含まれ得るため、抽出した内容は`redact_untrusted`でマスクする。
"""

import io
import re
import xml.etree.ElementTree as ET

import config
import redaction
from adapters.base import AdapterError, EvidenceDraft, ToolResult, ToolSpec

_SCRIPT_OUTPUT_MAX = 2000
_DANGEROUS_DOCTYPE = re.compile(r"\[|SYSTEM|PUBLIC", re.IGNORECASE)


class NmapXmlError(AdapterError):
    """Nmap XMLとして取り込めない。"""


def _int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class NmapXmlAdapter:
    spec = ToolSpec(
        name="nmap_xml",
        version="1",
        args_schema={"type": "object", "properties": {}, "additionalProperties": False},
        risk="import_only",
        limits={"max_elements": "config.NMAP_MAX_ELEMENTS", "max_bytes": "config.IMPORT_MAX_BYTES"},
    )

    def parse(self, data: bytes) -> ToolResult:
        text = self._decode(data)
        root = self._parse_tree(data)
        if root.tag != "nmaprun":
            raise NmapXmlError(f"not an Nmap XML document (root element is <{root.tag}>)")

        finished = root.find("runstats/finished")
        hosts_el = root.find("runstats/hosts")
        warnings = []
        complete = finished is not None
        if not complete:
            warnings.append("runstats/finished is missing: the scan may not have completed")
        exit_status = finished.get("exit") if finished is not None else None
        scan_failed = exit_status == "error"
        if scan_failed:
            warnings.append(f"the scan finished with an error: {finished.get('errormsg', '')}")

        incomplete_coverage = {"found": True, "truncated": not complete, "omitted_count": 0}
        evidence = []
        summary = {
            "scanner": root.get("scanner"),
            "scanner_version": root.get("version"),
            "args": root.get("args"),
            "start": _int(root.get("start")),
            "scaninfo": [dict(el.attrib) for el in root.findall("scaninfo")],
            "exit": exit_status,
            "errormsg": finished.get("errormsg") if finished is not None else None,
            "elapsed": finished.get("elapsed") if finished is not None else None,
            "hosts_up": _int(hosts_el.get("up")) if hosts_el is not None else None,
            "hosts_down": _int(hosts_el.get("down")) if hosts_el is not None else None,
            "hosts_total": _int(hosts_el.get("total")) if hosts_el is not None else None,
            "complete": complete,
            "provenance": "reported by nmap; service names are tool estimates, not confirmed findings",
        }
        evidence.append(self._draft("nmap_scan", "error" if scan_failed else "ok", summary, incomplete_coverage))
        for host in root.findall("host"):
            evidence.append(self._draft("nmap_host", "ok", self._host(host), dict(incomplete_coverage)))

        status = "ok" if complete and not scan_failed else "partial"
        return ToolResult(status=status, evidence=evidence, warnings=warnings,
                          truncation={"complete": complete})

    # --- 内部 ---

    @staticmethod
    def _decode(data: bytes) -> str:
        if not data or not data.strip():
            raise NmapXmlError("empty document")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise NmapXmlError(f"not valid UTF-8: {exc}") from exc
        if re.search(r"<!ENTITY", text, re.IGNORECASE):
            raise NmapXmlError("entity declarations are not accepted")
        doctype = re.search(r"<!DOCTYPE([^>]*)", text, re.IGNORECASE)
        if doctype and _DANGEROUS_DOCTYPE.search(doctype.group(1)):
            raise NmapXmlError("a DOCTYPE with an internal subset or an external identifier is not accepted")
        return text

    @staticmethod
    def _parse_tree(data: bytes):
        root = None
        count = 0
        try:
            for event, element in ET.iterparse(io.BytesIO(data), events=("start", "end")):
                if event == "start":
                    count += 1
                    if count > config.NMAP_MAX_ELEMENTS:
                        raise NmapXmlError(f"more than {config.NMAP_MAX_ELEMENTS} elements")
                    if root is None:
                        root = element
        except ET.ParseError as exc:
            raise NmapXmlError(f"not well-formed XML (cut off or damaged?): {exc}") from exc
        if root is None:
            raise NmapXmlError("no root element")
        return root

    @staticmethod
    def _draft(source, status, content, coverage) -> EvidenceDraft:
        masked, _ = redaction.redact_untrusted(content)
        return EvidenceDraft(source=source, status=status, content=masked, coverage=coverage)

    @staticmethod
    def _host(host) -> dict:
        addresses = [{"addr": a.get("addr"), "type": a.get("addrtype")} for a in host.findall("address")]
        primary = next((a["addr"] for a in addresses if a["type"] in ("ipv4", "ipv6")), None)
        status = host.find("status")
        ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            service = port.find("service")
            entry = {
                "protocol": port.get("protocol"),
                "port": _int(port.get("portid")),
                "state": state.get("state") if state is not None else None,
                "reason": state.get("reason") if state is not None else None,
                "service": None,
                "scripts": [
                    {"id": s.get("id"), "output": (s.get("output") or "")[:_SCRIPT_OUTPUT_MAX]}
                    for s in port.findall("script")
                ],
            }
            if service is not None:
                method = service.get("method")
                entry["service"] = {
                    "name": service.get("name"),
                    "product": service.get("product"),
                    "version": service.get("version"),
                    "extrainfo": service.get("extrainfo"),
                    "method": method,
                    "conf": _int(service.get("conf")),
                    "estimated": method == "table",  # ポート番号からの推定
                    "tunnel": service.get("tunnel"),
                }
            ports.append(entry)
        return {
            "address": primary,
            "addresses": addresses,
            "state": status.get("state") if status is not None else None,
            "reason": status.get("reason") if status is not None else None,
            "hostnames": [h.get("name") for h in host.findall("hostnames/hostname")],
            "ports": ports,
            "extraports": [
                {"state": e.get("state"), "count": _int(e.get("count"))} for e in host.findall("ports/extraports")
            ],
        }
