import json

import pytest

import redaction
from importer import ObservationImportError, import_observation, load_observation_file
from storage import Store

FIXTURE = {
    "source": "ss -tunapH",
    "capture": {"kind": "fixture"},
    "connections": [{"proto": "tcp", "state": "ESTAB", "local": "10.0.0.1:22", "peer": "10.0.0.9:50000", "pid": 612, "process_name": "sshd"}],
}


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db" / "huginn.db"))
    s.open()
    yield s
    s.close()


@pytest.fixture
def case(store):
    ws = store.ensure_default_workspace()
    return store.create_case(ws.id, "取り込み試験", {})


def test_import_stores_masked_evidence_without_a_model(store, case):
    data = {**FIXTURE, "extra": None}
    data.pop("extra")
    data["connections"] = [{**FIXTURE["connections"][0], "cmd": "mysql --password hunter2"}]
    evidence, created = import_observation(store, case, data)
    assert created is True
    got = store.get_evidence(evidence.id)
    assert got.source == "import" and got.status == "ok"
    assert got.redaction_version == redaction.REDACTION_VERSION
    assert "hunter2" not in json.dumps(got.content)
    assert got.content["connections"][0]["pid"] == 612
    run = store.get_run(got.run_id)
    assert (run.status, run.stop_reason, run.model) == ("completed", "imported", "import")


def test_importing_the_same_input_twice_does_not_duplicate(store, case):
    first, created1 = import_observation(store, case, FIXTURE)
    second, created2 = import_observation(store, case, json.loads(json.dumps(FIXTURE)))
    assert (created1, created2) == (True, False)
    assert second.id == first.id
    assert len(store.list_evidence(case_id=case.id)) == 1


def test_a_different_observation_of_the_same_kind_is_kept_as_history(store, case):
    import_observation(store, case, FIXTURE)
    other = {**FIXTURE, "connections": []}
    _, created = import_observation(store, case, other)
    assert created is True and len(store.list_evidence(case_id=case.id)) == 2


def test_the_same_input_in_another_workspace_is_not_a_duplicate(store, case):
    other_ws = store.create_workspace("lab-b")
    other_case = store.create_case(other_ws.id, "別案件", {})
    import_observation(store, case, FIXTURE)
    _, created = import_observation(store, other_case, FIXTURE)
    assert created is True


@pytest.mark.parametrize(
    "bad",
    [
        [],  # オブジェクトでない
        "text",
        {"connections": "not a list"},
        {"connections": [1, 2]},
        {"surprise_key": 1},  # 既知の形に無いキー
        {"connections": [{"pid": 1}], "tool_results": "x"},
    ],
)
def test_malformed_observations_are_rejected_and_nothing_is_stored(store, case, bad):
    with pytest.raises(ObservationImportError):
        import_observation(store, case, bad)
    assert store.list_evidence(case_id=case.id) == []


def test_file_loading_rejects_invalid_truncated_and_oversized_files(tmp_path, monkeypatch):
    good = tmp_path / "good.json"
    good.write_text(json.dumps(FIXTURE), encoding="utf-8")
    assert load_observation_file(str(good)) == FIXTURE

    truncated = tmp_path / "truncated.json"
    truncated.write_text(json.dumps(FIXTURE)[:-10], encoding="utf-8")  # 途中で切れたJSON
    with pytest.raises(ObservationImportError):
        load_observation_file(str(truncated))

    monkeypatch.setattr("config.IMPORT_MAX_BYTES", 50)
    with pytest.raises(ObservationImportError):
        load_observation_file(str(good))  # 過大

    with pytest.raises(ObservationImportError):
        load_observation_file(str(tmp_path / "missing.json"))
