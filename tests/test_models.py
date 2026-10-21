import json

import pytest

import models
from models import (
    ActionEvent,
    Case,
    Claim,
    Evidence,
    ModelError,
    Run,
    Workspace,
    evidence_status_for,
)


def _evidence(**overrides):
    kwargs = dict(
        run_id="run-1",
        source="inspect_process",
        status="ok",
        content={"pid": 7788, "comm": "python3"},
        parser_version="tool-result-1",
        redaction_version="redact-1",
        observed_at=1000.0,
    )
    kwargs.update(overrides)
    return Evidence.create(**kwargs)


# --- 状態の対応表: 取得失敗と該当なしを区別する ---

@pytest.mark.parametrize(
    "raw,expected_status,found",
    [
        ("ok", "ok", True),
        ("not_found", "ok", False),  # 該当なし: 観測は成功し、対象が存在しなかった
        ("timeout", "timeout", True),
        ("permission_denied", "permission_denied", True),
        ("target_changed", "unavailable", True),  # 対象を特定できず取得できなかった
        ("identity_unavailable", "unavailable", True),
        ("command_not_found", "unavailable", True),
        ("sudo_failed", "unavailable", True),
        ("error", "error", True),
        ("tool_error", "error", True),
        ("invalid_source", "error", True),
        ("invalid_service_name", "error", True),
        ("invalid_reader_output", "error", True),
    ],
)
def test_every_tool_status_maps_to_an_evidence_status(raw, expected_status, found):
    status, coverage = evidence_status_for({"status": raw})
    assert status == expected_status
    assert coverage["found"] is found
    assert status in models.EVIDENCE_STATUSES


def test_unknown_or_missing_tool_status_fails_closed_to_error():
    for result in ({"status": "something_new"}, {}, {"status": None}, "not a dict"):
        status, _ = evidence_status_for(result)
        assert status == "error"


def test_truncation_is_carried_into_coverage():
    status, coverage = evidence_status_for(
        {"status": "ok", "truncated": True, "omitted_count": 402, "count": 442}
    )
    assert status == "ok"
    assert coverage == {"found": True, "truncated": True, "omitted_count": 402}
    _, complete = evidence_status_for({"status": "ok"})
    assert complete == {"found": True, "truncated": False, "omitted_count": 0}


def test_all_tool_statuses_emitted_by_the_code_are_mapped():
    import re
    import pathlib

    emitted = set()
    for name in ("actions.py", "loop.py"):
        text = pathlib.Path(name).read_text(encoding="utf-8")
        emitted.update(re.findall(r'"status": "([a-z_]+)"', text))
    assert emitted <= set(models.TOOL_STATUS_MAP), emitted - set(models.TOOL_STATUS_MAP)


# --- Evidence ---

def test_evidence_hash_covers_the_content_and_is_stable():
    a = _evidence()
    b = _evidence(content={"comm": "python3", "pid": 7788})  # キー順だけ違う
    c = _evidence(content={"pid": 7788, "comm": "other"})
    assert a.content_hash == b.content_hash != c.content_hash
    assert len(a.content_hash) == 64


def test_evidence_requires_a_redaction_version_and_a_valid_status():
    with pytest.raises(ModelError):
        _evidence(redaction_version="")
    with pytest.raises(ModelError):
        _evidence(redaction_version=None)
    with pytest.raises(ModelError):
        _evidence(status="not_found")  # 生のツール状態は直接使えない


def test_evidence_keeps_the_target_identity_for_later_runs():
    ev = _evidence(target={"pid": 7788, "boot_id": "boot-a", "start_time": "77880"})
    assert ev.target_id == "7788@boot-a@77880"
    restored = Evidence.from_dict(json.loads(json.dumps(ev.to_dict())))
    assert restored == ev


# --- Claim: モデルの出力は確認済みにできない ---

def test_a_model_claim_can_never_be_confirmed():
    with pytest.raises(ModelError):
        Claim.create(case_id="c", kind="hypothesis", statement="x", evidence_ids=["e"], origin="model", verification_status="confirmed")
    claim = Claim.from_model_hypothesis(case_id="c", statement="x", evidence_ids=["e"])
    assert claim.origin == "model" and claim.verification_status == "unverified" and claim.kind == "hypothesis"


def test_a_user_can_confirm_a_claim():
    claim = Claim.create(case_id="c", kind="conclusion", statement="x", evidence_ids=["e"], origin="user", verification_status="confirmed")
    assert claim.verification_status == "confirmed"


# --- 共通: 版番号と検証 ---

def test_records_round_trip_with_a_schema_version():
    ws = Workspace.create(name="default")
    case = Case.create(workspace_id=ws.id, objective="調査", target_scope={"host": "localhost"})
    run = Run.create(case_id=case.id, model="qwen3.5:4b", config_version="cfg-1", owner={"pid": 1, "boot_id": "b", "start_time": "10"})
    action = ActionEvent.create(run_id=run.id, tool="list_processes", canonical_args={})
    for record in (ws, case, run, action):
        data = record.to_dict()
        assert data["schema_version"] == models.SCHEMA_VERSION
        assert type(record).from_dict(json.loads(json.dumps(data))) == record


def test_a_future_schema_version_or_unknown_field_is_rejected():
    data = Workspace.create(name="default").to_dict()
    with pytest.raises(ModelError):
        Workspace.from_dict({**data, "schema_version": models.SCHEMA_VERSION + 1})
    with pytest.raises(ModelError):
        Workspace.from_dict({**data, "surprise": 1})


def test_ids_are_uuids_and_statuses_are_validated():
    import uuid

    uuid.UUID(Workspace.create(name="a").id)
    with pytest.raises(ModelError):
        Run.create(case_id="c", model="m", config_version="v", owner={}, status="paused")
    with pytest.raises(ModelError):
        ActionEvent.create(run_id="r", tool="t", canonical_args={}, status="done")
    with pytest.raises(ModelError):
        Case.create(workspace_id="w", objective="", target_scope={})
