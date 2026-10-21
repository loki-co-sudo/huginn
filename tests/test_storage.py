import os
import sqlite3
import stat

import pytest

import models
from models import Case, Claim, Evidence, Run, Workspace
from storage import Store, StorageError


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db" / "huginn.db"))
    s.open()
    yield s
    s.close()


OWNER = {"pid": 4242, "boot_id": "boot-a", "start_time": "100"}


def _case(store):
    ws = store.ensure_default_workspace()
    return store.create_case(ws.id, "不審な通信の調査", {"host": "localhost"})


def _run(store, case=None, owner=OWNER):
    case = case or _case(store)
    return store.start_run(case.id, model="qwen3.5:4b", config_version="cfg-1", owner=owner)


def _evidence(run_id, **overrides):
    kwargs = dict(
        run_id=run_id,
        source="inspect_process",
        status="ok",
        content={"pid": 7788},
        parser_version="p1",
        redaction_version="redact-1",
    )
    kwargs.update(overrides)
    return Evidence.create(**kwargs)


# --- ファイルと権限 ---

def test_database_and_sidecars_are_private(tmp_path):
    path = tmp_path / "private" / "huginn.db"
    old_umask = os.umask(0o022)  # 寛容なumaskでも
    try:
        s = Store(str(path))
        s.open()
        run = _run(s)
        s.begin_action(run.id, "list_processes", {})
        directory = path.parent
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        files = list(directory.iterdir())
        assert path in files
        for f in files:  # 本体と -wal / -shm / -journal
            assert stat.S_IMODE(f.stat().st_mode) == 0o600, f
        s.close()
        assert os.umask(old_umask) == 0o022  # プロセスのumaskを変えたまま残さない
    finally:
        os.umask(old_umask)


def test_reopening_keeps_data_and_migrations_are_not_reapplied(tmp_path):
    path = str(tmp_path / "huginn.db")
    s = Store(path)
    s.open()
    case = _case(s)
    s.close()
    s2 = Store(path)
    s2.open()
    assert s2.get_case(case.id) == case
    assert s2.schema_version() >= 1
    s2.close()


def test_a_database_from_a_newer_version_is_refused(tmp_path):
    path = str(tmp_path / "huginn.db")
    s = Store(path)
    s.open()
    s.close()
    con = sqlite3.connect(path)
    con.execute("INSERT INTO schema_migrations(version, applied_at) VALUES (9999, 0)")
    con.commit()
    con.close()
    with pytest.raises(StorageError):
        Store(path).open()


# --- 基本の保存と読み出し ---

def test_workspace_case_run_round_trip(store):
    case = _case(store)
    run = _run(store, case)
    assert store.get_case(case.id) == case
    assert store.get_run(run.id) == run
    assert store.ensure_default_workspace().id == store.ensure_default_workspace().id  # 冪等
    assert [c.id for c in store.list_cases()] == [case.id]


def test_foreign_keys_are_enforced(store):
    with pytest.raises(StorageError):
        store.start_run("no-such-case", "m", "c", OWNER)


# --- ツール開始 -> 完了を一つの取引で確定する ---

def test_action_is_recorded_as_started_before_the_tool_runs(store):
    run = _run(store)
    action = store.begin_action(run.id, "inspect_process", {"pid": 7788})
    assert action.status == "started" and action.started_at is not None
    assert store.get_action(action.id).status == "started"


def test_finishing_an_action_stores_evidence_and_the_end_event_together(store):
    run = _run(store)
    action = store.begin_action(run.id, "inspect_process", {"pid": 7788})
    ev = _evidence(run.id)
    done = store.finish_action(action.id, "succeeded", evidence=ev)
    assert done.status == "succeeded" and done.evidence_ids == [ev.id] and done.ended_at is not None
    assert store.get_evidence(ev.id) == ev


def test_a_failed_finish_leaves_no_partial_state(store, monkeypatch):
    run = _run(store)
    action = store.begin_action(run.id, "inspect_process", {"pid": 7788})
    good = _evidence(run.id)
    bad = _evidence(run.id)
    bad.status = "bogus"  # DBのCHECKで失敗する
    with pytest.raises(StorageError):
        store.finish_action(action.id, "succeeded", evidence=bad)
    assert store.get_action(action.id).status == "started"  # 取引ごとロールバック
    assert store.list_evidence(run_id=run.id) == []
    store.finish_action(action.id, "succeeded", evidence=good)  # その後は通常どおり保存できる


def test_storage_refuses_unredacted_evidence(store):
    run = _run(store)
    action = store.begin_action(run.id, "inspect_process", {"pid": 1})
    ev = _evidence(run.id)
    ev.redaction_version = ""
    with pytest.raises(StorageError):
        store.finish_action(action.id, "succeeded", evidence=ev)
    ev2 = _evidence(run.id)
    ev2.redaction_version = None
    with pytest.raises(StorageError):
        store.add_evidence(ev2)


def test_stored_evidence_cannot_be_rewritten(store):
    run = _run(store)
    ev = store.add_evidence(_evidence(run.id))
    with pytest.raises(StorageError):
        store._execute_for_test("UPDATE evidence SET content = '{}' WHERE id = ?", (ev.id,))
    assert store.get_evidence(ev.id).content == {"pid": 7788}


def test_failure_and_not_found_are_distinguishable_after_storage(store):
    run = _run(store)
    status, coverage = models.evidence_status_for({"status": "not_found", "pid": 1})
    nf = store.add_evidence(_evidence(run.id, status=status, coverage=coverage, content={"status": "not_found", "pid": 1}))
    status, coverage = models.evidence_status_for({"status": "command_not_found", "command": "journalctl"})
    un = store.add_evidence(_evidence(run.id, status=status, coverage=coverage, content={"status": "command_not_found"}))
    got_nf, got_un = store.get_evidence(nf.id), store.get_evidence(un.id)
    assert (got_nf.status, got_nf.coverage["found"]) == ("ok", False)
    assert (got_un.status, got_un.coverage["found"]) == ("unavailable", True)


# --- 再開: 中断の判定 ---

def test_a_run_whose_owner_is_gone_is_marked_interrupted_and_open_actions_unknown(store):
    run = _run(store)
    action = store.begin_action(run.id, "inspect_process", {"pid": 7788})
    done = store.begin_action(run.id, "list_processes", {})
    store.finish_action(done.id, "succeeded", evidence=_evidence(run.id))

    interrupted = store.recover_interrupted_runs(is_alive=lambda owner: False)

    assert interrupted == [run.id]
    assert store.get_run(run.id).status == "interrupted"
    assert store.get_action(action.id).status == "unknown"  # 結果不明。再実行しない
    assert store.get_action(done.id).status == "succeeded"  # 完了済みは変えない


def test_a_run_owned_by_a_live_process_is_left_alone(store):
    run = _run(store)
    action = store.begin_action(run.id, "inspect_process", {"pid": 7788})
    assert store.recover_interrupted_runs(is_alive=lambda owner: True) == []
    assert store.get_run(run.id).status == "running"
    assert store.get_action(action.id).status == "started"


def test_owner_liveness_uses_pid_boot_id_and_start_time(store, monkeypatch):
    import storage

    monkeypatch.setattr(storage, "read_boot_id", lambda: "boot-a")
    monkeypatch.setattr(storage, "read_start_time", lambda pid: "100" if pid == 4242 else None)
    assert storage.owner_is_alive({"pid": 4242, "boot_id": "boot-a", "start_time": "100"}) is True
    assert storage.owner_is_alive({"pid": 4242, "boot_id": "boot-a", "start_time": "999"}) is False  # PID再利用
    assert storage.owner_is_alive({"pid": 4242, "boot_id": "boot-b", "start_time": "100"}) is False  # 再起動後
    assert storage.owner_is_alive({"pid": 1, "boot_id": "boot-a", "start_time": "1"}) is False


def test_actions_of_an_interrupted_run_are_available_for_duplicate_rejection(store):
    run = _run(store)
    store.begin_action(run.id, "inspect_process", {"pid": 7788})
    store.recover_interrupted_runs(is_alive=lambda owner: False)
    history = store.executed_actions(run.case_id)
    assert [(a.tool, a.canonical_args, a.status) for a in history] == [("inspect_process", {"pid": 7788}, "unknown")]


def test_finishing_a_run_records_status_and_stop_reason(store):
    run = _run(store)
    store.finish_run(run.id, "completed", stop_reason="no_action")
    got = store.get_run(run.id)
    assert (got.status, got.stop_reason) == ("completed", "no_action") and got.ended_at is not None


# --- Claim ---

def test_claims_keep_their_evidence_links(store):
    case = _case(store)
    run = _run(store, case)
    ev = store.add_evidence(_evidence(run.id))
    claim = store.add_claim(Claim.from_model_hypothesis(case.id, "疑わしい通信", [ev.id]))
    got = store.list_claims(case.id)
    assert got == [claim] and got[0].verification_status == "unverified"


def test_storage_rejects_a_confirmed_model_claim(store):
    case = _case(store)
    run = _run(store, case)
    ev = store.add_evidence(_evidence(run.id))
    claim = Claim.from_model_hypothesis(case.id, "x", [ev.id])
    claim.verification_status = "confirmed"
    with pytest.raises(StorageError):
        store.add_claim(claim)


# --- 削除 ---

def test_deleting_evidence_invalidates_a_claim_that_loses_its_only_support(store):
    case = _case(store)
    run = _run(store, case)
    ev = store.add_evidence(_evidence(run.id))
    claim = store.add_claim(Claim.create(case.id, "conclusion", "確認済みの結論", [ev.id], origin="user", verification_status="confirmed"))
    store.delete_evidence(ev.id)
    assert store.get_evidence(ev.id) is None
    assert store.list_claims(case.id)[0].verification_status == "invalidated"
    assert store.list_claims(case.id)[0].id == claim.id


def test_a_claim_with_remaining_support_needs_reverification_not_invalidation(store):
    case = _case(store)
    run = _run(store, case)
    e1 = store.add_evidence(_evidence(run.id, content={"a": 1}))
    e2 = store.add_evidence(_evidence(run.id, content={"b": 2}))
    store.add_claim(Claim.create(case.id, "conclusion", "結論", [e1.id, e2.id], origin="user", verification_status="confirmed"))
    store.delete_evidence(e1.id)
    claim = store.list_claims(case.id)[0]
    assert claim.verification_status == "unverified" and claim.evidence_ids == [e2.id]


def test_deleting_a_case_removes_everything_and_leaves_a_contentless_audit_event(store):
    case = _case(store)
    run = _run(store, case)
    action = store.begin_action(run.id, "list_processes", {})
    ev = store.add_evidence(_evidence(run.id, content={"secret-ish": "value"}))
    store.add_claim(Claim.from_model_hypothesis(case.id, "x", [ev.id]))
    store.delete_case(case.id)
    assert store.get_case(case.id) is None and store.get_run(run.id) is None
    assert store.get_action(action.id) is None and store.get_evidence(ev.id) is None
    assert store.list_claims(case.id) == []
    events = store.deletion_events()
    assert [(e["kind"], e["target_id"]) for e in events] == [("case", case.id)]
    assert set(events[0]) == {"id", "kind", "target_id", "deleted_at"}  # 内容は残さない


def test_expired_evidence_is_purged_by_the_workspace_retention(store):
    ws = store.ensure_default_workspace()
    case = store.create_case(ws.id, "古い調査", {})
    run = store.start_run(case.id, "m", "c", OWNER)
    old = store.add_evidence(_evidence(run.id, observed_at=1000.0, content={"old": 1}))
    new = store.add_evidence(_evidence(run.id, observed_at=1000.0 + 86400 * 100, content={"new": 1}))
    purged = store.purge_expired(now=1000.0 + 86400 * 100 + 1)  # 保持90日
    assert purged == [old.id]
    assert store.get_evidence(old.id) is None and store.get_evidence(new.id) is not None


def test_a_really_killed_process_is_detected_as_interrupted(tmp_path):
    """別プロセスが実行を開始したまま死んだ状況を、本物のプロセスで再現する(偽の所有者ではなく)。"""
    import subprocess
    import sys
    import textwrap

    path = str(tmp_path / "killed" / "huginn.db")
    code = textwrap.dedent(f"""
        import os, sys
        sys.path.insert(0, {os.getcwd()!r})
        from storage import Store, current_owner
        s = Store({path!r}); s.open()
        ws = s.ensure_default_workspace()
        case = s.create_case(ws.id, "killed", {{}})
        run = s.start_run(case.id, "m", "c", current_owner())
        s.begin_action(run.id, "inspect_process", {{"pid": 1}})
        print(run.id, flush=True)
        os._exit(1)  # 終了処理(finish_run等)を一切せずに死ぬ
    """)
    proc = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30)
    run_id = proc.stdout.strip().splitlines()[-1]

    s = Store(path)
    s.open()
    try:
        assert s.get_run(run_id).status == "running"  # 死んだ直後はまだrunningのまま
        assert s.recover_interrupted_runs() == [run_id]  # 既定の生存確認(pid/boot_id/start_time)で判定
        assert s.get_run(run_id).status == "interrupted"
        action = s.executed_actions(s.get_run(run_id).case_id)[0]
        assert action.status == "unknown"
    finally:
        s.close()


def test_a_live_process_is_not_marked_interrupted_by_a_concurrent_recovery(store):
    run = store.start_run(_case(store).id, "m", "c", __import__("storage").current_owner())  # このテスト自身=生きている
    assert store.recover_interrupted_runs() == []
    assert store.get_run(run.id).status == "running"


def test_purge_also_removes_conversation_older_than_the_retention(store):
    from models import Message

    ws = store.ensure_default_workspace()
    case = store.create_case(ws.id, "古い会話", {})
    day = 86400
    old = store.add_message(Message.create(case.id, "assistant", "古い回答（証拠の要約）", created_at=1000.0))
    recent = store.add_message(Message.create(case.id, "user", "最近の質問", created_at=1000.0 + day * 100))
    store.purge_expired(now=1000.0 + day * 100 + 1)  # 保持90日
    assert [m.id for m in store.list_messages(case.id)] == [recent.id]
    assert store.last_purge == {"evidence": 0, "messages": 1}
    events = store.deletion_events()
    assert [(e["kind"], e["target_id"]) for e in events] == [("message", old.id)]
    assert set(events[0]) == {"id", "kind", "target_id", "deleted_at"}  # 内容は残さない
