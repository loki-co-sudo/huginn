"""R1: ケースと永続証拠のデータモデル(IMPLEMENTATION_PLAN.md 第3節)。

保存(storage.py)やマスク(redaction.py)には依存しない純粋な型と検証だけを置く。
Message / Feedback / Memory / MemoryUse / Playbook はR2以降の範囲でここには含めない。
"""

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field, fields

SCHEMA_VERSION = 1

EVIDENCE_STATUSES = ("ok", "unavailable", "permission_denied", "timeout", "error")
RUN_STATUSES = ("running", "completed", "interrupted", "error")
ACTION_STATUSES = ("proposed", "validated", "started", "succeeded", "failed", "unknown")
CASE_STATUSES = ("open", "closed")
CLAIM_KINDS = ("observation", "hypothesis", "conclusion")
# invalidated: 唯一の裏付けとなる証拠が削除された主張(再検証できる根拠が残っていない)。
CLAIM_VERIFICATION = ("unverified", "confirmed", "rejected", "invalidated")
CLAIM_ORIGINS = ("model", "user", "system")

DEFAULT_RETENTION_DAYS = 90


class ModelError(ValueError):
    """モデルの検証に失敗した。"""


# ツールが返すstatus -> (Evidence.status, 該当あり)。
# 「取得失敗」と「該当なし」を分ける: not_foundは観測自体は成功して対象が無かった(ok, found=False)。
# 対象を特定できず・コマンドが無く取得できなかったものはunavailable、入力不正や想定外はerror。
# 未知の値はerrorに倒し、okにはしない(test_modelsがコード中の全statusの対応漏れを検査する)。
TOOL_STATUS_MAP = {
    "ok": ("ok", True),
    "not_found": ("ok", False),
    "timeout": ("timeout", True),
    "permission_denied": ("permission_denied", True),
    "target_changed": ("unavailable", True),
    "identity_unavailable": ("unavailable", True),
    "command_not_found": ("unavailable", True),
    "sudo_failed": ("unavailable", True),
    "error": ("error", True),
    "tool_error": ("error", True),
    "invalid_source": ("error", True),
    "invalid_service_name": ("error", True),
    "invalid_reader_output": ("error", True),
}


def evidence_status_for(result) -> tuple:
    """ツール結果から(Evidence.status, coverage)を決める。生のstatusはcontentに残す前提。"""
    raw = result.get("status") if isinstance(result, dict) else None
    status, found = TOOL_STATUS_MAP.get(raw, ("error", True))
    coverage = {"found": found, "truncated": False, "omitted_count": 0}
    if isinstance(result, dict) and result.get("truncated") is True:
        coverage["truncated"] = True
        coverage["omitted_count"] = int(result.get("omitted_count") or 0)
    return status, coverage


def canonical_hash(content) -> str:
    """キー順に依存しない内容ハッシュ。"""
    text = json.dumps(content, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _new_id() -> str:
    return str(uuid.uuid4())


def _check(value, allowed, name):
    if value not in allowed:
        raise ModelError(f"{name} must be one of {allowed}, got {value!r}")


class _Record:
    """to_dict/from_dictと版番号の検証を共通化する。"""

    def to_dict(self) -> dict:
        data = {f.name: getattr(self, f.name) for f in fields(self)}
        data["schema_version"] = SCHEMA_VERSION
        return data

    @classmethod
    def from_dict(cls, data: dict):
        data = dict(data)
        version = data.pop("schema_version", None)
        if version != SCHEMA_VERSION:
            raise ModelError(f"{cls.__name__}: unsupported schema_version {version!r}")
        known = {f.name for f in fields(cls)}
        unknown = set(data) - known
        if unknown:
            raise ModelError(f"{cls.__name__}: unknown fields {sorted(unknown)}")
        return cls(**data)


@dataclass
class Workspace(_Record):
    id: str
    name: str
    retention_days: int = DEFAULT_RETENTION_DAYS

    @classmethod
    def create(cls, name, retention_days=DEFAULT_RETENTION_DAYS):
        if not name:
            raise ModelError("Workspace.name is required")
        if not isinstance(retention_days, int) or retention_days < 1:
            raise ModelError("Workspace.retention_days must be a positive integer")
        return cls(id=_new_id(), name=name, retention_days=retention_days)


@dataclass
class Case(_Record):
    id: str
    workspace_id: str
    objective: str
    target_scope: dict
    status: str
    created_at: float

    @classmethod
    def create(cls, workspace_id, objective, target_scope, status="open", created_at=None):
        if not objective:
            raise ModelError("Case.objective is required")
        _check(status, CASE_STATUSES, "Case.status")
        return cls(
            id=_new_id(),
            workspace_id=workspace_id,
            objective=objective,
            target_scope=dict(target_scope),
            status=status,
            created_at=time.time() if created_at is None else created_at,
        )


@dataclass
class Run(_Record):
    id: str
    case_id: str
    status: str
    model: str
    config_version: str
    started_at: float
    owner: dict  # 実行プロセスの {pid, boot_id, start_time}。生存確認に使い、他の実行中の実行を誤って中断扱いにしない
    ended_at: float = None
    stop_reason: str = None

    @classmethod
    def create(cls, case_id, model, config_version, owner, status="running", started_at=None):
        _check(status, RUN_STATUSES, "Run.status")
        return cls(
            id=_new_id(),
            case_id=case_id,
            status=status,
            model=model,
            config_version=config_version,
            started_at=time.time() if started_at is None else started_at,
            owner=dict(owner),
        )


@dataclass
class Evidence(_Record):
    """変更しない観測記録。取得失敗・省略も保持する。生のツールstatusはcontentに残る。"""

    id: str
    run_id: str
    source: str
    observed_at: float
    status: str
    content: dict
    content_hash: str
    parser_version: str
    redaction_version: str
    coverage: dict
    target_id: str = None
    target: dict = None  # {pid, boot_id, start_time}。再起動後の再開でPIDの再利用を拒否するための同一性

    @classmethod
    def create(
        cls, run_id, source, status, content, parser_version, redaction_version,
        observed_at=None, coverage=None, target=None,
    ):
        _check(status, EVIDENCE_STATUSES, "Evidence.status")
        if not redaction_version:
            # マスク済みの内容だけを保存できるようにする(保存層も同じ検査をする)。
            raise ModelError("Evidence.redaction_version is required")
        target_id = None
        if target is not None:
            target_id = f"{target['pid']}@{target['boot_id']}@{target['start_time']}"
        return cls(
            id=_new_id(),
            run_id=run_id,
            source=source,
            observed_at=time.time() if observed_at is None else observed_at,
            status=status,
            content=content,
            content_hash=canonical_hash(content),
            parser_version=parser_version,
            redaction_version=redaction_version,
            coverage=dict(coverage) if coverage is not None else {"found": True, "truncated": False, "omitted_count": 0},
            target_id=target_id,
            target=dict(target) if target is not None else None,
        )


@dataclass
class Claim(_Record):
    id: str
    case_id: str
    kind: str
    statement: str
    evidence_ids: list
    origin: str
    verification_status: str
    memory_refs: list = field(default_factory=list)

    @classmethod
    def create(cls, case_id, kind, statement, evidence_ids, origin, verification_status="unverified", memory_refs=None):
        _check(kind, CLAIM_KINDS, "Claim.kind")
        _check(origin, CLAIM_ORIGINS, "Claim.origin")
        _check(verification_status, CLAIM_VERIFICATION, "Claim.verification_status")
        if origin == "model" and verification_status == "confirmed":
            # モデルの自己評価や出力だけで確認済みにしない(IMPLEMENTATION_PLAN §3 / §7)。
            raise ModelError("a model-originated claim cannot be confirmed")
        if not statement:
            raise ModelError("Claim.statement is required")
        return cls(
            id=_new_id(),
            case_id=case_id,
            kind=kind,
            statement=statement,
            evidence_ids=list(evidence_ids),
            origin=origin,
            verification_status=verification_status,
            memory_refs=list(memory_refs or []),
        )

    @classmethod
    def from_model_hypothesis(cls, case_id, statement, evidence_ids):
        return cls.create(case_id, "hypothesis", statement, evidence_ids, origin="model")


@dataclass
class ActionEvent(_Record):
    id: str
    run_id: str
    tool: str
    canonical_args: dict
    status: str
    evidence_ids: list
    started_at: float = None
    ended_at: float = None
    grant_id: str = None

    @classmethod
    def create(cls, run_id, tool, canonical_args, status="proposed", evidence_ids=None):
        _check(status, ACTION_STATUSES, "ActionEvent.status")
        return cls(
            id=_new_id(),
            run_id=run_id,
            tool=tool,
            canonical_args=dict(canonical_args),
            status=status,
            evidence_ids=list(evidence_ids or []),
        )


MESSAGE_ROLES = ("user", "assistant")


@dataclass
class Message(_Record):
    """ケースに紐づく会話の1発言。assistantの発言はモデルの文章であり、証拠ではない。"""

    id: str
    case_id: str
    role: str
    content: str
    referenced_ids: list
    created_at: float
    meta: dict = field(default_factory=dict)

    @classmethod
    def create(cls, case_id, role, content, referenced_ids=None, meta=None, created_at=None):
        _check(role, MESSAGE_ROLES, "Message.role")
        if not content:
            raise ModelError("Message.content is required")
        return cls(
            id=_new_id(),
            case_id=case_id,
            role=role,
            content=content,
            referenced_ids=list(referenced_ids or []),
            created_at=time.time() if created_at is None else created_at,
            meta=dict(meta or {}),
        )
