"""R1: ケースと永続証拠のSQLite保存(IMPLEMENTATION_PLAN.md 第3節「保存と再開」)。

- 標準ライブラリのsqlite3のみ。外部キー有効。マイグレーションは`migrations/NNNN_*.sql`を順に適用する。
- DBと-wal/-shmは0600、ディレクトリは0700で作る(umaskを書き込み中だけ0o077にする)。
- ツール開始イベントを先に確定し、完了時に証拠と終了イベントを同じ取引で保存する。取引はツール実行中に保持しない。
- マスク済みの内容だけを受け付ける(redaction_version必須)。保存した証拠は更新できない(DBトリガ)。
- 再開時の中断判定は、実行プロセスの生存(pid・boot ID・起動時刻)を確認してから行う。
"""

import json
import os
import re
import sqlite3
import time
import uuid
from contextlib import contextmanager

import config
from models import (
    ActionEvent,
    Case,
    Claim,
    Evidence,
    Message,
    Run,
    Workspace,
    canonical_hash,
)
from process_identity import read_boot_id, read_start_time

MIGRATIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "migrations")
DEFAULT_WORKSPACE_NAME = "default"
_DAY_SEC = 86400


class StorageError(Exception):
    """保存・読み出しに失敗した(制約違反、DBが新しすぎる、書き込み不能など)。"""


@contextmanager
def _private_umask():
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def owner_is_alive(owner: dict) -> bool:
    """保存した実行プロセスがまだ同じプロセスとして生きているか。PID再利用や再起動後は偽。"""
    try:
        pid = owner["pid"]
        return read_boot_id() == owner["boot_id"] and read_start_time(pid) == owner["start_time"]
    except (KeyError, TypeError):
        return False


def current_owner() -> dict:
    pid = os.getpid()
    return {"pid": pid, "boot_id": read_boot_id(), "start_time": read_start_time(pid)}


def _dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False)


class Store:
    def __init__(self, path: str = None):
        self.path = path or config.DB_PATH
        self._con = None
        self.last_purge = {"evidence": 0, "messages": 0}

    # --- 接続とマイグレーション ---

    def open(self):
        directory = os.path.dirname(self.path) or "."
        with _private_umask():
            os.makedirs(directory, mode=0o700, exist_ok=True)
            os.chmod(directory, 0o700)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
            try:
                self._con = sqlite3.connect(self.path, isolation_level=None)
                self._con.row_factory = sqlite3.Row
                self._con.execute("PRAGMA foreign_keys = ON")
                self._con.execute("PRAGMA busy_timeout = 5000")
                self._con.execute("PRAGMA journal_mode = WAL")
                self._migrate()
            except sqlite3.Error as exc:
                self.close()
                raise StorageError(f"cannot open {self.path}: {exc}") from exc
            except StorageError:
                self.close()
                raise

    def close(self):
        if self._con is not None:
            self._con.close()
            self._con = None

    def _migrations(self):
        found = []
        for name in sorted(os.listdir(MIGRATIONS_DIR)):
            match = re.fullmatch(r"(\d{4})_[a-z0-9_]+\.sql", name)
            if match:
                found.append((int(match.group(1)), os.path.join(MIGRATIONS_DIR, name)))
        return found

    def _migrate(self):
        self._con.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at REAL NOT NULL)"
        )
        applied = {row[0] for row in self._con.execute("SELECT version FROM schema_migrations")}
        known = self._migrations()
        newest_known = max((v for v, _ in known), default=0)
        if applied and max(applied) > newest_known:
            raise StorageError(
                f"database schema version {max(applied)} is newer than this program supports ({newest_known})"
            )
        for version, path in known:
            if version in applied:
                continue
            with open(path, encoding="utf-8") as f:
                script = f.read()
            self._con.executescript(
                f"BEGIN IMMEDIATE;\n{script}\n"
                f"INSERT INTO schema_migrations(version, applied_at) VALUES ({version}, {time.time()!r});\nCOMMIT;"
            )

    def schema_version(self) -> int:
        row = self._con.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
        return row[0] or 0

    @contextmanager
    def _tx(self):
        """書き込み取引。失敗は全体をロールバックし、StorageErrorにそろえる。"""
        with _private_umask():
            try:
                self._con.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise StorageError(str(exc)) from exc
            try:
                yield self._con
                self._con.execute("COMMIT")
            except sqlite3.Error as exc:
                self._rollback()
                raise StorageError(str(exc)) from exc
            except BaseException:
                self._rollback()
                raise

    def _rollback(self):
        try:
            self._con.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _execute_for_test(self, sql, params=()):
        with self._tx() as con:
            con.execute(sql, params)

    # --- 作成 ---

    def ensure_default_workspace(self) -> Workspace:
        row = self._con.execute(
            "SELECT * FROM workspaces WHERE name = ?", (DEFAULT_WORKSPACE_NAME,)
        ).fetchone()
        if row is not None:
            return Workspace(id=row["id"], name=row["name"], retention_days=row["retention_days"])
        ws = Workspace.create(DEFAULT_WORKSPACE_NAME)
        with self._tx() as con:
            con.execute(
                "INSERT INTO workspaces(id, name, retention_days) VALUES (?, ?, ?)",
                (ws.id, ws.name, ws.retention_days),
            )
        return ws

    def create_workspace(self, name, retention_days=None) -> Workspace:
        ws = Workspace.create(name) if retention_days is None else Workspace.create(name, retention_days)
        with self._tx() as con:
            con.execute(
                "INSERT INTO workspaces(id, name, retention_days) VALUES (?, ?, ?)",
                (ws.id, ws.name, ws.retention_days),
            )
        return ws

    def import_observation(self, case, content, input_hash, parser_version, redaction_version):
        """取り込んだ観測を証拠として保存する。workspace・入力ハッシュ・parser_versionが同じなら重複とみなし、
        何も作らず既存の証拠を返す。返り値は(証拠, 新規に作ったか)。"""
        with self._tx() as con:
            row = con.execute(
                "SELECT evidence_id FROM imports WHERE workspace_id = ? AND input_hash = ? AND parser_version = ?",
                (case.workspace_id, input_hash, parser_version),
            ).fetchone()
            if row is not None and row["evidence_id"] is not None:
                existing = con.execute("SELECT * FROM evidence WHERE id = ?", (row["evidence_id"],)).fetchone()
                return self._evidence(existing), False
            if row is not None:
                # 証拠が保持期間で削除された過去の取り込み。同じ入力の再取り込みを許す。
                con.execute(
                    "DELETE FROM imports WHERE workspace_id = ? AND input_hash = ? AND parser_version = ?",
                    (case.workspace_id, input_hash, parser_version),
                )
            run = Run.create(case.id, "import", "import-1", current_owner(), status="completed")
            run.ended_at, run.stop_reason = run.started_at, "imported"
            con.execute(
                "INSERT INTO runs(id, case_id, status, model, config_version, started_at, ended_at, stop_reason, owner)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (run.id, run.case_id, run.status, run.model, run.config_version, run.started_at,
                 run.ended_at, run.stop_reason, _dumps(run.owner)),
            )
            evidence = Evidence.create(
                run_id=run.id, source="import", status="ok", content=content,
                parser_version=parser_version, redaction_version=redaction_version,
            )
            self._insert_evidence(con, evidence)
            con.execute(
                "INSERT INTO imports(id, workspace_id, input_hash, parser_version, case_id, imported_at, evidence_id)"
                " VALUES (?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), case.workspace_id, input_hash, parser_version, case.id, time.time(), evidence.id),
            )
        return evidence, True

    def import_evidence_set(self, case, drafts, input_hash, parser_version, redaction_version):
        """外部ツールの出力から作った複数の証拠を、1つの取り込み(Run)として保存する。重複判定は
        import_observationと同じ(workspace・入力ハッシュ・parser_version)。返り値は(証拠のリスト, 新規か)。"""
        if not drafts:
            raise StorageError("nothing to import")
        with self._tx() as con:
            row = con.execute(
                "SELECT evidence_id FROM imports WHERE workspace_id = ? AND input_hash = ? AND parser_version = ?",
                (case.workspace_id, input_hash, parser_version),
            ).fetchone()
            if row is not None and row["evidence_id"] is not None:
                first = con.execute("SELECT run_id FROM evidence WHERE id = ?", (row["evidence_id"],)).fetchone()
                if first is not None:
                    rows = con.execute(
                        "SELECT * FROM evidence WHERE run_id = ? ORDER BY rowid", (first["run_id"],)).fetchall()
                    return [self._evidence(r) for r in rows], False
            if row is not None:
                con.execute(
                    "DELETE FROM imports WHERE workspace_id = ? AND input_hash = ? AND parser_version = ?",
                    (case.workspace_id, input_hash, parser_version),
                )
            run = Run.create(case.id, "import", "import-1", current_owner(), status="completed")
            run.ended_at, run.stop_reason = run.started_at, "imported"
            con.execute(
                "INSERT INTO runs(id, case_id, status, model, config_version, started_at, ended_at, stop_reason, owner)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (run.id, run.case_id, run.status, run.model, run.config_version, run.started_at,
                 run.ended_at, run.stop_reason, _dumps(run.owner)),
            )
            stored = []
            for draft in drafts:
                evidence = Evidence.create(
                    run_id=run.id, source=draft.source, status=draft.status, content=draft.content,
                    parser_version=parser_version, redaction_version=redaction_version,
                    coverage=draft.coverage, target=draft.target,
                )
                self._insert_evidence(con, evidence)
                stored.append(evidence)
            con.execute(
                "INSERT INTO imports(id, workspace_id, input_hash, parser_version, case_id, imported_at, evidence_id)"
                " VALUES (?,?,?,?,?,?,?)",
                (str(uuid.uuid4()), case.workspace_id, input_hash, parser_version, case.id, time.time(), stored[0].id),
            )
        return stored, True

    def create_case(self, workspace_id, objective, target_scope) -> Case:
        case = Case.create(workspace_id, objective, target_scope)
        with self._tx() as con:
            con.execute(
                "INSERT INTO cases(id, workspace_id, objective, target_scope, status, created_at) VALUES (?,?,?,?,?,?)",
                (case.id, case.workspace_id, case.objective, _dumps(case.target_scope), case.status, case.created_at),
            )
        return case

    def start_run(self, case_id, model, config_version, owner) -> Run:
        run = Run.create(case_id, model, config_version, owner)
        with self._tx() as con:
            con.execute(
                "INSERT INTO runs(id, case_id, status, model, config_version, started_at, ended_at, stop_reason, owner)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (run.id, run.case_id, run.status, run.model, run.config_version, run.started_at,
                 None, None, _dumps(run.owner)),
            )
        return run

    def finish_run(self, run_id, status, stop_reason=None):
        with self._tx() as con:
            con.execute(
                "UPDATE runs SET status = ?, stop_reason = ?, ended_at = ? WHERE id = ?",
                (status, stop_reason, time.time(), run_id),
            )

    def begin_action(self, run_id, tool, canonical_args) -> ActionEvent:
        """ツール開始イベントを先に確定する。ツール実行中は取引を保持しない。"""
        action = ActionEvent.create(run_id, tool, canonical_args, status="started")
        action.started_at = time.time()
        with self._tx() as con:
            con.execute(
                "INSERT INTO action_events(id, run_id, tool, canonical_args, status, evidence_ids, started_at, ended_at, grant_id)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (action.id, run_id, tool, _dumps(action.canonical_args), action.status, "[]",
                 action.started_at, None, None),
            )
        return action

    def finish_action(self, action_id, status, evidence: Evidence = None) -> ActionEvent:
        """証拠(あれば)と終了イベントを同じ取引で保存する。"""
        if status not in ("succeeded", "failed", "unknown"):
            raise StorageError(f"invalid final action status {status!r}")
        with self._tx() as con:
            row = con.execute("SELECT run_id FROM action_events WHERE id = ?", (action_id,)).fetchone()
            if row is None:
                raise StorageError(f"unknown action {action_id}")
            ids = []
            if evidence is not None:
                if evidence.run_id != row["run_id"]:
                    raise StorageError("evidence belongs to a different run")
                self._insert_evidence(con, evidence)
                ids = [evidence.id]
            con.execute(
                "UPDATE action_events SET status = ?, evidence_ids = ?, ended_at = ? WHERE id = ?",
                (status, _dumps(ids), time.time(), action_id),
            )
        return self.get_action(action_id)

    def add_evidence(self, evidence: Evidence) -> Evidence:
        with self._tx() as con:
            self._insert_evidence(con, evidence)
        return evidence

    def _insert_evidence(self, con, evidence: Evidence):
        if not evidence.redaction_version:
            raise StorageError("evidence must carry a redaction_version (unredacted content is not stored)")
        if evidence.content_hash != canonical_hash(evidence.content):
            raise StorageError("evidence content_hash does not match its content")
        con.execute(
            "INSERT INTO evidence(id, run_id, source, observed_at, status, content, content_hash, parser_version,"
            " redaction_version, coverage, target_id, target) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (evidence.id, evidence.run_id, evidence.source, evidence.observed_at, evidence.status,
             _dumps(evidence.content), evidence.content_hash, evidence.parser_version,
             evidence.redaction_version, _dumps(evidence.coverage), evidence.target_id,
             _dumps(evidence.target) if evidence.target is not None else None),
        )

    def add_claim(self, claim: Claim) -> Claim:
        if claim.origin == "model" and claim.verification_status == "confirmed":
            raise StorageError("a model-originated claim cannot be confirmed")
        with self._tx() as con:
            con.execute(
                "INSERT INTO claims(id, case_id, kind, statement, origin, verification_status, memory_refs)"
                " VALUES (?,?,?,?,?,?,?)",
                (claim.id, claim.case_id, claim.kind, claim.statement, claim.origin,
                 claim.verification_status, _dumps(claim.memory_refs)),
            )
            for position, evidence_id in enumerate(claim.evidence_ids):
                con.execute(
                    "INSERT INTO claim_evidence(claim_id, evidence_id, position) VALUES (?,?,?)",
                    (claim.id, evidence_id, position),
                )
        return claim

    # --- 読み出し ---

    def get_case(self, case_id):
        row = self._con.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        return None if row is None else self._case(row)

    def list_cases(self):
        return [self._case(r) for r in self._con.execute("SELECT * FROM cases ORDER BY created_at, id")]

    @staticmethod
    def _case(row):
        return Case(id=row["id"], workspace_id=row["workspace_id"], objective=row["objective"],
                    target_scope=json.loads(row["target_scope"]), status=row["status"], created_at=row["created_at"])

    def get_run(self, run_id):
        row = self._con.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        return None if row is None else self._run(row)

    @staticmethod
    def _run(row):
        return Run(id=row["id"], case_id=row["case_id"], status=row["status"], model=row["model"],
                   config_version=row["config_version"], started_at=row["started_at"], owner=json.loads(row["owner"]),
                   ended_at=row["ended_at"], stop_reason=row["stop_reason"])

    def list_runs(self, case_id):
        return [self._run(r) for r in self._con.execute(
            "SELECT * FROM runs WHERE case_id = ? ORDER BY started_at, id", (case_id,))]

    def get_action(self, action_id):
        row = self._con.execute("SELECT * FROM action_events WHERE id = ?", (action_id,)).fetchone()
        return None if row is None else self._action(row)

    @staticmethod
    def _action(row):
        return ActionEvent(id=row["id"], run_id=row["run_id"], tool=row["tool"],
                           canonical_args=json.loads(row["canonical_args"]), status=row["status"],
                           evidence_ids=json.loads(row["evidence_ids"]), started_at=row["started_at"],
                           ended_at=row["ended_at"], grant_id=row["grant_id"])

    def executed_actions(self, case_id):
        """ケース内の全実行の操作履歴(結果不明のものを含む)。再開時の重複拒否の復元に使う。"""
        rows = self._con.execute(
            "SELECT a.* FROM action_events a JOIN runs r ON r.id = a.run_id WHERE r.case_id = ?"
            " ORDER BY a.started_at, a.id", (case_id,),
        )
        return [self._action(r) for r in rows]

    def get_evidence(self, evidence_id):
        row = self._con.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        return None if row is None else self._evidence(row)

    def list_evidence(self, run_id=None, case_id=None):
        if run_id is not None:
            rows = self._con.execute("SELECT * FROM evidence WHERE run_id = ? ORDER BY observed_at, id", (run_id,))
        elif case_id is not None:
            rows = self._con.execute(
                "SELECT e.* FROM evidence e JOIN runs r ON r.id = e.run_id WHERE r.case_id = ?"
                " ORDER BY e.observed_at, e.id", (case_id,))
        else:
            rows = self._con.execute("SELECT * FROM evidence ORDER BY observed_at, id")
        return [self._evidence(r) for r in rows]

    @staticmethod
    def _evidence(row):
        return Evidence(id=row["id"], run_id=row["run_id"], source=row["source"], observed_at=row["observed_at"],
                        status=row["status"], content=json.loads(row["content"]), content_hash=row["content_hash"],
                        parser_version=row["parser_version"], redaction_version=row["redaction_version"],
                        coverage=json.loads(row["coverage"]), target_id=row["target_id"],
                        target=json.loads(row["target"]) if row["target"] else None)

    def add_message(self, message: Message) -> Message:
        with self._tx() as con:
            con.execute(
                "INSERT INTO messages(id, case_id, role, content, referenced_ids, meta, created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (message.id, message.case_id, message.role, message.content,
                 _dumps(message.referenced_ids), _dumps(message.meta), message.created_at),
            )
        return message

    def list_messages(self, case_id):
        rows = self._con.execute(
            "SELECT * FROM messages WHERE case_id = ? ORDER BY created_at, rowid", (case_id,))
        return [Message(id=r["id"], case_id=r["case_id"], role=r["role"], content=r["content"],
                        referenced_ids=json.loads(r["referenced_ids"]), created_at=r["created_at"],
                        meta=json.loads(r["meta"])) for r in rows]

    def list_claims(self, case_id):
        claims = []
        for row in self._con.execute("SELECT * FROM claims WHERE case_id = ? ORDER BY rowid", (case_id,)):
            ids = [r[0] for r in self._con.execute(
                "SELECT evidence_id FROM claim_evidence WHERE claim_id = ? ORDER BY position", (row["id"],))]
            claims.append(Claim(id=row["id"], case_id=row["case_id"], kind=row["kind"], statement=row["statement"],
                                evidence_ids=ids, origin=row["origin"],
                                verification_status=row["verification_status"],
                                memory_refs=json.loads(row["memory_refs"])))
        return claims

    # --- 再開 ---

    def recover_interrupted_runs(self, is_alive=owner_is_alive):
        """実行プロセスがもう居ない未完了のRunをinterruptedにし、未完了の操作をunknownにする。
        生きている実行(別のhuginn)には触らない。unknownの操作は再実行しない。"""
        recovered = []
        with self._tx() as con:
            for row in con.execute("SELECT id, owner FROM runs WHERE status = 'running'").fetchall():
                if is_alive(json.loads(row["owner"])):
                    continue
                now = time.time()
                con.execute(
                    "UPDATE runs SET status = 'interrupted', stop_reason = 'owner_gone', ended_at = ? WHERE id = ?",
                    (now, row["id"]),
                )
                con.execute(
                    "UPDATE action_events SET status = 'unknown', ended_at = ?"
                    " WHERE run_id = ? AND status IN ('proposed', 'validated', 'started')",
                    (now, row["id"]),
                )
                recovered.append(row["id"])
        return recovered

    # --- 削除 ---

    def delete_evidence(self, evidence_id):
        with self._tx() as con:
            self._delete_evidence(con, evidence_id)

    def _delete_evidence(self, con, evidence_id):
        """証拠を削除し、裏付けを失う主張を失効させる。独立した根拠が残る確認済みの主張は再検証待ちにする。"""
        claim_ids = [r[0] for r in con.execute(
            "SELECT claim_id FROM claim_evidence WHERE evidence_id = ?", (evidence_id,))]
        con.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
        for claim_id in claim_ids:
            remaining = con.execute(
                "SELECT COUNT(*) FROM claim_evidence WHERE claim_id = ?", (claim_id,)).fetchone()[0]
            if remaining == 0:
                con.execute("UPDATE claims SET verification_status = 'invalidated' WHERE id = ?", (claim_id,))
            else:
                con.execute(
                    "UPDATE claims SET verification_status = 'unverified'"
                    " WHERE id = ? AND verification_status = 'confirmed'", (claim_id,))
        self._record_deletion(con, "evidence", evidence_id)

    def delete_case(self, case_id):
        with self._tx() as con:
            con.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            self._record_deletion(con, "case", case_id)

    @staticmethod
    def _record_deletion(con, kind, target_id):
        con.execute(
            "INSERT INTO deletion_events(id, kind, target_id, deleted_at) VALUES (?,?,?,?)",
            (str(uuid.uuid4()), kind, target_id, time.time()),
        )

    def deletion_events(self):
        return [dict(r) for r in self._con.execute(
            "SELECT id, kind, target_id, deleted_at FROM deletion_events ORDER BY deleted_at, id")]

    def purge_expired(self, now=None):
        """ワークスペースの保持期間を過ぎた証拠と会話を削除し、削除した証拠IDを返す。
        会話(質問・回答)は証拠の要約を含み得る派生データなので、同じ保持期間に従って削除する(内容を含まない削除記録を残す)。
        件数は`last_purge`に残す。主張(claims)は削除せず、裏付けを失ったものは失効にする。"""
        now = time.time() if now is None else now
        purged = []
        purged_messages = 0
        with self._tx() as con:
            old_messages = con.execute(
                "SELECT m.id FROM messages m JOIN cases c ON c.id = m.case_id JOIN workspaces w ON w.id = c.workspace_id"
                " WHERE m.created_at < ? - w.retention_days * ? ORDER BY m.created_at, m.rowid",
                (now, _DAY_SEC),
            ).fetchall()
            for row in old_messages:
                con.execute("DELETE FROM messages WHERE id = ?", (row["id"],))
                self._record_deletion(con, "message", row["id"])
                purged_messages += 1
            rows = con.execute(
                "SELECT e.id FROM evidence e JOIN runs r ON r.id = e.run_id JOIN cases c ON c.id = r.case_id"
                " JOIN workspaces w ON w.id = c.workspace_id"
                " WHERE e.observed_at < ? - w.retention_days * ? ORDER BY e.observed_at, e.id",
                (now, _DAY_SEC),
            ).fetchall()
            for row in rows:
                self._delete_evidence(con, row["id"])
                purged.append(row["id"])
        self.last_purge = {"evidence": len(purged), "messages": purged_messages}
        return purged
