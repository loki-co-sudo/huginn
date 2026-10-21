-- R2: ケース単位の対話。会話はケースに紐づき、参照する証拠のID(JSON配列)を持つ。
-- 証拠を削除しても会話は残す(参照先が無くなったことは表示で分かる)。
CREATE TABLE messages (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
    content TEXT NOT NULL,
    referenced_ids TEXT NOT NULL,
    meta TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE INDEX idx_messages_case ON messages(case_id, created_at);
