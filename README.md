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

ループの文脈削減後も、検証用履歴を別に保持して同じ操作を拒否し、取得済みサービスを検証できます。各判断に付随する観測はその時点のスナップショットです。ループ出力の`evidence`は文脈削減後も初期観測・全ツール結果を保持します。各判断の`evaluated_evidence_ids`は、その判断の入力に含めて正常応答を得た証拠IDです。内容の正しさや、モデルが各証拠を実際に理解したことを保証する値ではありません。どの正常判断にも渡せなかった証拠は`unanalyzed_evidence_ids`と標準エラーの警告に表示します。ステップ上限・モデルエラー・文脈削減による未分析を含み、追加のモデル呼び出しは行いません。IDは実行内限定で、検索資料`reference`は証拠IDの対象外です。

`inspect_process`が自動で調査できるのは、同じ実行中の端末で取得したライブ接続、`list_processes`、または`inspect_service`から台帳に登録されたPIDだけです。台帳は取得元、PID、Linuxのboot ID、`/proc/<pid>/stat`の起動時刻を組み合わせます。実行直前と取得後にも照合し、消滅・PID再利用・再起動・識別情報の競合では`target_changed`または拒否となり、詳細は返しません。保存済みfixtureのPIDは現在の実機PIDへの許可に使いません。手動の`--inspect-pid`と確認付きの`--inspect-pid-sudo`は人間が直接指定する別経路で、この台帳照合の対象外です。

`--loop`は調査全体で1つの期限（`HUGINN_LOOP_TIMEOUT_SEC`、既定1800秒）を持ちます。モデル呼び出しには残り時間が要求のタイムアウトとして渡され、ローカルのサブプロセス（`journalctl`・`systemctl`）も残り時間を超えません。残り時間が必要時間（モデル`HUGINN_MODEL_CALL_MIN_SEC`、既定180秒／ツール`HUGINN_TOOL_CALL_MIN_SEC`、既定5秒）に満たない操作は開始せず、`stop_reason`は`timeout`、出力の`skipped_operation`に開始しなかった操作・残り時間・必要時間を示します。取得済みの判断と証拠は返します。ただしHTTP要求の時間制限はソケット操作ごとで、期限を数秒超えることがあります。

停止理由は`max_steps`・`timeout`・`no_action`・`rejected`・`approval_required`・`error`・`interrupted`・`context_overflow`です。`error`にはOllama停止・接続断・不正応答、スキーマ違反、ツールの想定外例外が含まれ、`steps`に原因が残ります。ツールの想定外例外は`tool_error`として証拠に残し、実行済みとは扱いません。`journalctl`・`systemctl`が無い場合は`command_not_found`を返します。Ctrl+Cで中断すると`interrupted`となり、中断した操作は`steps`の`interrupted`にだけ記録され、結果は証拠に入りません。終了コードは`error`と`context_overflow`が1、`interrupted`が130、それ以外は0です（`timeout`は部分結果を返すため0）。

モデルに送るプロンプトは、送信前にOllamaの入力上限に収めます。Ollamaは入力が上限（`num_ctx`が4096なら2050トークン。`num_ctx`が8192では6012トークンが切り詰められず通ったため、実測2点から`num_ctx`−約2046と推定）を超えると、先頭の4トークンだけを残して黙って切り詰めるため、指示文の大半や最新のツール結果が失われます（2026-10-21にOllamaのログで確認）。そこで、指示文と観測の合計が`HUGINN_PROMPT_TOKEN_BUDGET`（未指定なら`num_ctx`−2048の9割。既定の`num_ctx`は8192で5529、4096なら1843）に収まるまで、`reference`、古いツール結果、接続一覧の末尾の順に省きます。最新のツール結果は省きません。何を省いたかは各判断の`input_coverage`に、初期観測が一部しか渡らなかった場合は出力の`partial_evidence_ids`と標準エラーに示します。記録（`evidence`）は常に完全です。指示文と最新のツール結果だけでも収まらなければ、モデルを呼ばずに`context_overflow`で止まります。`--loop`なしの単発の分析（`main.py --live`）も同じように収め、`input_coverage`を出力します。さらに`OllamaClient`は送信直前に、クライアント自身の`num_ctx`に対して上限を超えるプロンプトを拒否します（`OllamaPromptTooLongError`）。トークン数は事前に取得できないため、実測に対して多めになる概算を使います。収まる量は`HUGINN_NUM_CTX`で決まります。

1回のツール結果は文脈予算を超えないよう上限があります（`HUGINN_TOOL_OUTPUT_MAX_ITEMS`40件、`HUGINN_TOOL_OUTPUT_MAX_CHARS`3000文字、`HUGINN_TOOL_OUTPUT_MAX_LINE_CHARS`300文字）。超えた結果には`truncated: true`と`omitted_count`が付きます。`list_processes`は起動が新しい順に上限まで返し（`order: newest_first`）、一覧に載らなかったPIDは台帳にも入らず調査できません。`read_logs`は新しい行を残します。

JSONを標準出力、進捗を標準エラーに出力します。`logs/`（保存先は`HUGINN_LOG_DIR`）には、モデル呼び出しのメタデータ（所要時間・文字数・エラー）とツール結果を保存します。モデルへの要求・応答の全文は既定では保存せず、`HUGINN_LOG_FULL_REQUESTS=1`で有効にできます（有効でもマスクします）。

ツール結果の自由記述（`cmdline`・ログ行・`stderr`・`ExecStart`・サービスの説明）は、受け取った時点で一度だけ秘密らしい値（`password=`形式、`--password VALUE`、Bearerトークン、秘密鍵ブロック、URL内の認証情報、GitHub/AWS/JWT形式）を`[REDACTED:...]`に置き換えます。モデルへの入力、出力の`evidence`、ログは同じマスク済みの内容です。PID・boot ID・起動時刻・unit名などの識別子は変えません。マスクは完全な検出を保証しないため、ログの共有前に内容を確認してください。ログの保存期間管理は未実装です。

## ケースと永続証拠（R1）

調査の記録をローカルのSQLiteに保存し、再起動後も読めます。保存は`--case`を指定したときだけで、指定しなければデータベースには触れません。データベースの既定の場所は`~/.local/share/huginn/huginn.db`（ディレクトリ0700、`-wal`・`-shm`を含めて0600）で、`--db PATH`または`HUGINN_DB_PATH`で変更できます。

```bash
# ケースを作る（IDが出力される）。目的の文章もマスクしてから保存する
.venv/bin/python main.py --case-new "不審な通信の調査"

# 実機の読み取り調査を、このケースに保存しながら実行する（再実行で続きから）
.venv/bin/python main.py --live --loop --case <CASE_ID>

# 保存済みの観測JSONを、モデルなしで証拠として取り込む（同じ入力の再取り込みは重複として扱う）
.venv/bin/python main.py --case <CASE_ID> --case-import observation.json

# 保存済みのNmap XML（-oX）を取り込む。Nmapは実行しない（取り込み専用）
.venv/bin/python main.py --case <CASE_ID> --case-import-nmap scan.xml

# 証拠について質問する（回答は証拠の参照つき。モデルの文章は証拠にはならない）
.venv/bin/python main.py --case-ask <CASE_ID> --question "このホストで何が動いていますか？"

# ケースを作らずに一般的なセキュリティの相談をする（一般知識で回答。端末を観測せず、DBに触れない）
.venv/bin/python main.py --ask "nmapのSYNスキャンとは？"

.venv/bin/python main.py --case-list              # 一覧
.venv/bin/python main.py --case-show <CASE_ID>    # 日本語で表示（モデル不要）
.venv/bin/python main.py --case-export <CASE_ID>  # JSONで出力
.venv/bin/python main.py --case-delete <CASE_ID>  # ケースと配下を削除
.venv/bin/python main.py --purge-expired          # 保持期間（既定90日）を過ぎた証拠を削除
```

`--case-show`は「事実」「該当なし」「取得できなかったもの」「仮説（未確認）」「確認済みの結論」「未確認・結果不明の操作」「次の確認」「証拠一覧」に分けて表示します。**「該当なし」（観測は成功し、対象が存在しなかった）と「取得できなかったもの」（権限不足・コマンド無し・時間切れ・エラー）は別の節**です。モデルの仮説は常に「未確認」で、モデルの出力だけで確認済みにはなりません。

保存の規則:
- ツールを実行する前に「開始」を確定し、終了時に証拠と終了記録を同じトランザクションで保存します。保存される内容はマスク済みで、マスクの版（`redact-1`）を証拠ごとに記録します。保存した証拠は更新できません（削除のみ）。
- 実行プロセスが消えた未完了の実行は、次回の起動時に`interrupted`と表示します（プロセスのPID・boot ID・起動時刻で生存を確認し、別に動いている実行には触れません）。終わっていない操作は`unknown`（結果不明）として残し、**自動では再実行しません**。再開した実行は、結果不明の操作だけを重複として拒否します（成功済みの観測は、時間をあけて再度取得できます。同じ観測でも日時が違えば別の証拠として履歴に残ります）。
- 取り込むJSONは、Huginnの観測の形（`source`・`capture`・`connections`など）だけを受け付けます。ファイルが読めない・途中で切れている・大きすぎる（既定5MB）・未知のキーがある場合は取り込みません。取り込み時は、未知のキーを含む全ての文字列にマスクを適用します。
- `--case-ask`は、ケースの証拠・過去の主張・直近の会話をモデルに渡して回答させます。回答の主張は、**そのとき実際にモデルへ見せた証拠の参照名（E1, E2…）**だけを根拠にできます。参照が無い・存在しない・予算のため省いて見せていない参照を含む主張は採用せず、理由と件数を会話に記録します。採用した主張は「モデルの仮説・未確認」として保存し、質問と回答はマスクしてから保存します。モデルの文章は証拠になりません。入力が収まらない場合は、履歴→過去の主張→古い証拠の順に省き（省いた数は表示）、最新の証拠1件でも収まらなければモデルを呼ばずに止まります。モデル停止・不正な応答のときは、質問だけ保存して明示的に報告します。
- `--ask`（一般相談）は、回答の冒頭に「一般知識で、観測に基づかない」と表示します。「今このPCで…」のように現在の端末の状態を尋ねている質問（語句による簡易判定）には、状態については答えられないことと、調べる方法（`--live --loop --case`、`--case-ask`）を示します。
- Nmap XMLの取り込みは、ホスト・ポート・サービスを証拠にします。サービス名はNmapの報告で、`method`が`table`（ポート番号からの推定）か`probed`（検出）かと`conf`を残し、表示では「推定」「検出」と区別します。開いているポートだけで脆弱性とは判定しません。`<!ENTITY`、および内部サブセット・`SYSTEM`・`PUBLIC`を含むDOCTYPEは拒否します（本物のNmapの`<!DOCTYPE nmaprun>`は受け付けます。XMLのスタイルシート指示は辿りません）。途中で切れたXML・大きすぎるファイル（既定5MB）・要素が多すぎるXML（既定5万）は拒否し、最後まで書かれていても完了の印（`runstats`）が無い、または`exit="error"`のスキャンは「一部のみ」として保存します。スクリプト出力やバナーはマスクし、スキャンの宛先はケースの対象範囲を変更しません。
- データベースに書き込めない場合も調査は続け、部分結果を返して「ケースに保存されませんでした」と表示します。
- 証拠を削除すると、その証拠だけに支えられていた主張は`invalidated`（失効）になります。他の証拠が残る確認済みの主張は未確認に戻ります。ケースを削除すると会話・証拠・主張も削除し、監査には内容を含まない削除記録だけを残します。SQLiteの空き領域やバックアップまで含む物理的な消去は保証しません。保持期間（既定90日）の削除は`--purge-expired`で手動実行します（自動では実行しません）。対象は証拠と会話（質問・回答）で、裏付けを失った主張は失効にしますが、主張の文言はケースを削除するまで残ります。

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
