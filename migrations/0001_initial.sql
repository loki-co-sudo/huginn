-- R1: ケースと永続証拠 (IMPLEMENTATION_PLAN.md 第3節)。
-- Message / Feedback / Memory / MemoryUse / Playbook はR2以降のマイグレーションで追加する。

CREATE TABLE workspaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    retention_days INTEGER NOT NULL CHECK (retention_days >= 1)
);

CREATE TABLE cases (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    objective TEXT NOT NULL,
    target_scope TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
    created_at REAL NOT NULL
);

CREATE TABLE runs (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('running', 'completed', 'interrupted', 'error')),
    model TEXT NOT NULL,
    config_version TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    stop_reason TEXT,
    owner TEXT NOT NULL
);

CREATE TABLE evidence (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    observed_at REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'unavailable', 'permission_denied', 'timeout', 'error')),
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    parser_version TEXT NOT NULL,
    redaction_version TEXT NOT NULL CHECK (length(redaction_version) > 0),
    coverage TEXT NOT NULL,
    target_id TEXT,
    target TEXT
);

-- 保存した証拠は書き換えない(削除だけ許す)。
CREATE TRIGGER evidence_is_immutable BEFORE UPDATE ON evidence
BEGIN
    SELECT RAISE(ABORT, 'evidence is immutable');
END;

CREATE TABLE action_events (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    tool TEXT NOT NULL,
    canonical_args TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('proposed', 'validated', 'started', 'succeeded', 'failed', 'unknown')),
    -- 完了時の証拠ID(JSON配列)。証拠を削除しても操作の記録は残す。
    evidence_ids TEXT NOT NULL,
    started_at REAL,
    ended_at REAL,
    grant_id TEXT
);

CREATE TABLE claims (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('observation', 'hypothesis', 'conclusion')),
    statement TEXT NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('model', 'user', 'system')),
    verification_status TEXT NOT NULL CHECK (verification_status IN ('unverified', 'confirmed', 'rejected', 'invalidated')),
    memory_refs TEXT NOT NULL,
    -- モデル由来の主張は確認済みにできない。
    CHECK (NOT (origin = 'model' AND verification_status = 'confirmed'))
);

CREATE TABLE claim_evidence (
    claim_id TEXT NOT NULL REFERENCES claims(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    PRIMARY KEY (claim_id, evidence_id)
);

-- 同じ入力の重複取り込みを識別する(workspace・入力ハッシュ・parser_version)。
CREATE TABLE imports (
    id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    input_hash TEXT NOT NULL,
    parser_version TEXT NOT NULL,
    case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
    imported_at REAL NOT NULL,
    UNIQUE (workspace_id, input_hash, parser_version)
);

-- 削除の監査。内容は残さない。
CREATE TABLE deletion_events (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    deleted_at REAL NOT NULL
);

CREATE INDEX idx_runs_case ON runs(case_id);
CREATE INDEX idx_evidence_run ON evidence(run_id);
CREATE INDEX idx_actions_run ON action_events(run_id);
CREATE INDEX idx_claims_case ON claims(case_id);
