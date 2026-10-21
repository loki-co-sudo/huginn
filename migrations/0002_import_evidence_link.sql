-- 重複取り込みのとき、既に保存した証拠を返せるように、取り込み記録から証拠を参照する。
ALTER TABLE imports ADD COLUMN evidence_id TEXT REFERENCES evidence(id) ON DELETE SET NULL;
