# Huginn

ローカル環境の観測とOllamaによる構造化分析を行うPython CLI。ITセキュリティ全般の相談・学習を支え、将来は許可範囲内の自律ペネトレーションテストと設置PCの防御を担う相棒を目指しています。現在は観測と分析の基盤を開発中で、永続記憶・訂正からの学習・外部ツール連携・自律ペンテスト・自動防御は未実装です。

## セットアップ

Linux環境で、リポジトリ直下から実行します。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

分析にはOllamaと設定したモデルが必要です。既定値は`http://localhost:11434`、`qwen3.5:4b`です。`HUGINN_OLLAMA_URL`と`HUGINN_MODEL`で変更できます。

## 実行

```bash
# 保存済みサンプル接続を分析（Ollamaが必要）
.venv/bin/python main.py

# 実機の接続を取得して分析
.venv/bin/python main.py --live

# 実機の読み取り専用ツールを使いながら追加調査
.venv/bin/python main.py --live --loop

# LLMを介さずサービス状態を取得
.venv/bin/python main.py --list-services
```

`--loop`は許可されたローカル読み取り操作を自動実行します。`--live`を省略した場合も追加ツールは実機を参照するため、fixtureだけの完全なオフライン試験ではありません。全オプションは`--help`で確認できます。

ループの文脈削減後も、検証用履歴を別に保持して同じ操作を拒否し、取得済みサービスを検証できます。各判断に付随する観測はその時点のスナップショットです。ループ出力の`evidence`は文脈削減後も初期観測・全ツール結果を保持します。各判断の`evaluated_evidence_ids`は、その判断の入力に含めて正常応答を得た証拠IDです。内容の正しさや、モデルが各証拠を実際に理解したことを保証する値ではありません。どの正常判断にも渡せなかった証拠は`unanalyzed_evidence_ids`と標準エラーの警告に表示します。ステップ上限・モデルエラー・文脈削減による未分析を含み、追加のモデル呼び出しは行いません。IDは実行内限定で、検索資料`reference`は証拠IDの対象外です。プロセス一覧からの追加調査では起動時刻を検証し、対象が消滅・変更した場合は拒否します。調査中に変化した場合も`target_changed`を返して取得内容を破棄します。接続由来PIDだけの調査、および手動・sudo調査には、この同一性検証はまだ適用していません。

JSONを標準出力、進捗を標準エラーに出力します。既定の`logs/`にはモデル要求・応答やツール結果が保存されます。現状は秘密情報の自動マスクと保存期間管理が未実装のため、ログの共有前に内容を確認してください。保存先は`HUGINN_LOG_DIR`で変更できます。

## 検証と設計

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

テストには実機の`/proc`、systemd、journalへのアクセスを含むものがあります。モデルの応答はテスト用の代替を使用し、実モデルの品質を保証するものではありません。

- [コンセプト](HUGINN_CONCEPT.md)
- [ロードマップと実装記録](ROADMAP.md)
- [具体実装方針](IMPLEMENTATION_PLAN.md)

実装を引き継ぐ場合は[AGENTS.md](AGENTS.md)から読み、ロードマップ第9節と具体実装方針第11節で次の作業を確認してください。
