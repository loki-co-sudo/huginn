import json
import pathlib

import pytest

import redaction
from adapters.base import ToolResult, ToolSpec
from adapters.nmap_xml import NmapXmlAdapter, NmapXmlError
from importer import import_artifact_file
from reporting import render_case
from storage import Store

FIXTURE = pathlib.Path("fixtures/nmap_sample.xml")
adapter = NmapXmlAdapter()


def _result(data: bytes = None) -> ToolResult:
    return adapter.parse(FIXTURE.read_bytes() if data is None else data)


def _hosts(result):
    return {e.content["address"]: e for e in result.evidence if e.source == "nmap_host"}


# --- 契約: 取り込み専用(executeを持たない) ---

def test_the_adapter_is_import_only_and_declares_its_spec():
    assert isinstance(adapter.spec, ToolSpec)
    assert adapter.spec.name == "nmap_xml" and adapter.spec.risk == "import_only"
    assert not hasattr(adapter, "execute")


# --- 抽出 ---

def test_hosts_ports_and_services_are_extracted():
    result = _result()
    assert result.status == "ok" and result.exit_code is None
    hosts = _hosts(result)
    assert set(hosts) == {"192.0.2.10", "192.0.2.11"}
    up = hosts["192.0.2.10"].content
    assert up["state"] == "up" and up["hostnames"] == ["lab-web.example.test"]
    ports = {(p["protocol"], p["port"]): p for p in up["ports"]}
    assert ports[("tcp", 22)]["state"] == "open" and ports[("tcp", 22)]["service"]["product"] == "OpenSSH"
    assert ports[("tcp", 445)]["state"] == "filtered"
    assert hosts["192.0.2.11"].content["state"] == "down" and hosts["192.0.2.11"].content["ports"] == []


def test_service_names_keep_their_provenance_and_open_ports_are_not_findings():
    ports = {p["port"]: p for p in _hosts(_result())["192.0.2.10"].content["ports"]}
    ssh, http = ports[22]["service"], ports[80]["service"]
    assert (ssh["method"], ssh["estimated"], ssh["conf"]) == ("probed", False, 10)
    assert (http["method"], http["estimated"]) == ("table", True)  # ポート番号からの推定
    def keys(value):
        if isinstance(value, dict):
            for k, v in value.items():
                yield k
                yield from keys(v)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)

    # 開いている=脆弱性、とはしない: 脆弱性・検出結果を表すフィールドを作らない。
    all_keys = {k.lower() for e in _result().evidence for k in keys(e.content)}
    assert not {k for k in all_keys if "vuln" in k or "finding" in k or "exploit" in k}


def test_scan_summary_records_provenance_and_completeness():
    summary = next(e for e in _result().evidence if e.source == "nmap_scan")
    assert summary.status == "ok" and summary.coverage["truncated"] is False
    assert summary.content["scanner_version"] == "7.95" and summary.content["hosts_up"] == 1
    assert summary.content["exit"] == "success"


# --- 不正・途中・過大 ---

def test_truncated_xml_is_rejected_not_treated_as_a_normal_completion():
    data = FIXTURE.read_bytes()
    with pytest.raises(NmapXmlError):
        _result(data[: len(data) // 2])
    with pytest.raises(NmapXmlError):
        _result(data.replace(b"</nmaprun>", b""))


def test_well_formed_xml_without_runstats_is_stored_as_incomplete():
    data = FIXTURE.read_bytes()
    start, end = data.index(b"<runstats>"), data.index(b"</runstats>") + len(b"</runstats>")
    result = _result(data[:start] + data[end:])  # 最後まで書かれたが、完了の印(runstats)が無い
    summary = next(e for e in result.evidence if e.source == "nmap_scan")
    assert result.status == "partial" and summary.coverage["truncated"] is True
    assert any("runstats" in w for w in result.warnings)


def test_a_scan_that_finished_with_an_error_is_an_error_not_ok():
    data = FIXTURE.read_bytes().replace(b'exit="success"', b'exit="error" errormsg="Host is unreachable"')
    result = _result(data)
    summary = next(e for e in result.evidence if e.source == "nmap_scan")
    assert summary.status == "error" and result.status == "partial"
    assert summary.content["errormsg"] == "Host is unreachable"


@pytest.mark.parametrize(
    "mutation",
    [
        lambda d: d.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun [<!ENTITY x "boom">]>'),
        lambda d: d.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun SYSTEM "http://127.0.0.1/evil.dtd">'),
        lambda d: d.replace(b"<!DOCTYPE nmaprun>", b'<!DOCTYPE nmaprun PUBLIC "-//x//y" "file:///etc/passwd">'),
        lambda d: d.replace(b"<verbose", b'<!ENTITY lol "lol"><verbose'),
        lambda d: d.replace(b"<nmaprun ", b"<notnmap "),
        lambda d: b"\xff\xfe not xml",
        lambda d: b"",
    ],
)
def test_dangerous_or_wrong_documents_are_rejected(mutation):
    with pytest.raises(NmapXmlError):
        _result(mutation(FIXTURE.read_bytes()))


def test_the_real_nmap_header_with_a_bare_doctype_and_a_stylesheet_is_accepted():
    # 本物のNmapは `<!DOCTYPE nmaprun>` と file:// のxml-stylesheet指示を出す。後者は決して辿らない。
    assert b"<!DOCTYPE nmaprun>" in FIXTURE.read_bytes() and b"xml-stylesheet" in FIXTURE.read_bytes()
    assert _result().status == "ok"


def test_too_many_elements_are_rejected(monkeypatch):
    monkeypatch.setattr("config.NMAP_MAX_ELEMENTS", 10)
    with pytest.raises(NmapXmlError):
        _result()


def test_a_file_over_the_size_limit_is_rejected_before_parsing(tmp_path, monkeypatch):
    big = tmp_path / "big.xml"
    big.write_bytes(FIXTURE.read_bytes())
    monkeypatch.setattr("config.IMPORT_MAX_BYTES", 100)
    from importer import ObservationImportError, load_artifact_bytes

    with pytest.raises(ObservationImportError):
        load_artifact_bytes(str(big))


# --- 取り込みの安全性 ---

def test_script_output_is_masked_and_hosts_never_become_scope_or_targets():
    result = _result()
    blob = json.dumps([e.content for e in result.evidence])
    assert "hunter2" not in blob and "[REDACTED:" in blob
    assert all(e.target is None for e in result.evidence)  # 対象台帳(PIDの同一性)に入れない


# --- ケースへの取り込み: 重複・レポート ---

@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db" / "huginn.db"))
    s.open()
    yield s
    s.close()


@pytest.fixture
def case(store):
    ws = store.ensure_default_workspace()
    return store.create_case(ws.id, "Nmap取り込み", {"host": "localhost"})


def test_import_into_a_case_stores_masked_evidence_and_does_not_change_the_scope(store, case):
    evidence, created = import_artifact_file(store, case, adapter, str(FIXTURE))
    assert created is True and {e.source for e in evidence} == {"nmap_host", "nmap_scan"}
    assert all(e.redaction_version == redaction.REDACTION_VERSION for e in evidence)
    assert "hunter2" not in json.dumps([store.get_evidence(e.id).content for e in evidence])
    assert store.get_case(case.id).target_scope == {"host": "localhost"}  # 外部結果の本文から対象範囲を変えない


def test_importing_the_same_scan_twice_does_not_duplicate(store, case):
    first, c1 = import_artifact_file(store, case, adapter, str(FIXTURE))
    second, c2 = import_artifact_file(store, case, adapter, str(FIXTURE))
    assert (c1, c2) == (True, False)
    assert {e.id for e in first} == {e.id for e in second}
    assert len(store.list_evidence(case_id=case.id)) == len(first)


def test_a_rejected_file_stores_nothing(store, case, tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_bytes(FIXTURE.read_bytes()[:200])
    from importer import ObservationImportError

    with pytest.raises(ObservationImportError):
        import_artifact_file(store, case, adapter, str(bad))
    assert store.list_evidence(case_id=case.id) == []


def test_the_report_shows_estimated_services_and_incomplete_scans(store, case, tmp_path):
    import_artifact_file(store, case, adapter, str(FIXTURE))
    text = render_case(store, case.id)
    assert "192.0.2.10" in text and "推定" in text and "80/tcp http(推定)" in text and "22/tcp ssh(検出)" in text
    data = FIXTURE.read_bytes()
    start, end = data.index(b"<runstats>"), data.index(b"</runstats>") + len(b"</runstats>")
    partial = tmp_path / "partial.xml"
    partial.write_bytes(data[:start] + data[end:])
    ws = store.ensure_default_workspace()
    other = store.create_case(ws.id, "途中のスキャン", {})
    import_artifact_file(store, other, adapter, str(partial))
    facts = render_case(store, other.id).split("## 事実")[1].split("## ")[0]
    assert "一部" in facts
