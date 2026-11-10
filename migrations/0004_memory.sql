-- 訂正・記憶・再利用の最小ループ(docs/HANDOFF_LOCAL_AI_EVOLUTION.md)。
--
-- feedback: 利用者が主張に対して行った訂正・確認の記録。
-- memories: 訂正から作る、対象と適用条件つきの版付き記憶。1つのidにつき有効(confirmed)な版は1つだけ。
--   証拠への外部キーは持たない。元の証拠が保持期間で消えても、訂正の履歴と記憶は残る(証拠の有無は照合時に確認する)。
--   ケースを利用者が削除したときは、そのケースから作った記憶も削除する。
-- memory_events: 記憶の登録・訂正・再確認・無効化・削除の履歴。内容(文章)は持たない。
-- memory_uses: どの実行がどの記憶をどう判定し、モデルに見せ、引用されたか。

CREATE TABLE feedback (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    claim_id TEXT,
    type TEXT NOT NULL CHECK (type IN ('correct', 'confirm', 'false_positive', 'unresolved')),
    statement TEXT,
    verdict TEXT CHECK (verdict IS NULL OR verdict IN ('benign', 'suspicious', 'malicious', 'needs_investigation')),
    author TEXT NOT NULL CHECK (author IN ('user')),
    evidence_ids TEXT NOT NULL,
    memory_id TEXT,
    memory_revision INTEGER,
    created_at REAL NOT NULL
);

CREATE TABLE memories (
    id TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK (revision >= 1),
    workspace_id TEXT NOT NULL REFERENCES workspaces(id),
    kind TEXT NOT NULL CHECK (kind IN ('conclusion')),
    target_kind TEXT NOT NULL CHECK (target_kind IN ('process', 'listener', 'outbound')),
    target_key TEXT NOT NULL,
    target_key_hash TEXT NOT NULL,
    conditions TEXT NOT NULL,
    conditions_hash TEXT NOT NULL,
    statement TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('benign', 'suspicious', 'malicious', 'needs_investigation')),
    status TEXT NOT NULL CHECK (status IN ('candidate', 'confirmed', 'superseded', 'disabled')),
    author TEXT NOT NULL CHECK (author IN ('user', 'system')),
    created_at REAL NOT NULL,
    valid_until REAL NOT NULL,
    last_confirmed_at REAL NOT NULL,
    source_case_id TEXT REFERENCES cases(id) ON DELETE CASCADE,
    source_claim_id TEXT,
    source_evidence_ids TEXT NOT NULL,
    supersedes_revision INTEGER,
    PRIMARY KEY (id, revision),
    -- 確認済みにできるのは利用者が確認した記憶だけ(モデルやシステムが作った候補は確認済みにならない)。
    CHECK (NOT (author != 'user' AND status = 'confirmed'))
);

-- 1つの記憶につき、有効な版は1つだけ。
CREATE UNIQUE INDEX idx_memories_one_active ON memories(id) WHERE status = 'confirmed';
CREATE INDEX idx_memories_lookup ON memories(workspace_id, status, target_key_hash);

-- 版の内容(対象・条件・結論)は書き換えない。変えるときは新しい版を作る。状態と期限だけ更新できる。
CREATE TRIGGER memory_content_is_immutable
BEFORE UPDATE OF workspace_id, kind, target_kind, target_key, target_key_hash, conditions, conditions_hash,
                 statement, verdict, author, created_at, source_case_id, source_claim_id, source_evidence_ids
ON memories
BEGIN
    SELECT RAISE(ABORT, 'a memory revision is immutable; create a new revision');
END;

CREATE TABLE memory_events (
    id TEXT PRIMARY KEY,
    memory_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    event TEXT NOT NULL CHECK (event IN ('registered', 'corrected', 'reconfirmed', 'disabled', 'enabled', 'deleted')),
    detail TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX idx_memory_events ON memory_events(memory_id, created_at);

CREATE TABLE memory_uses (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    memory_id TEXT NOT NULL,
    revision INTEGER NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('applicable', 'mismatch', 'hold')),
    shown INTEGER NOT NULL CHECK (shown IN (0, 1)),
    cited INTEGER NOT NULL CHECK (cited IN (0, 1)),
    reasons TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at REAL NOT NULL
);
CREATE INDEX idx_memory_uses_run ON memory_uses(run_id);
CREATE INDEX idx_feedback_case ON feedback(case_id, created_at);
