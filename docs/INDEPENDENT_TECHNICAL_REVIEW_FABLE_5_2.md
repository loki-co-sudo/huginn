# Huginn 独立技術レビュー（Fable 5.2）

> **この文書の位置づけ**: 独立レビュアーによる**改善提案**であり、確定した実装指示ではない。
> 採否・優先順位は利用者（オーナー）が決める。採用する項目は「実装手順」を 1 項目 = 1 タスクとして切り出せる粒度で書いてある。
> 今回のレビューではコード・設定・テストを一切変更していない（追加したのは本書のみ）。
> ただし、テスト実行の副作用として `logs/loop_runs.jsonl`（`.gitignore` 対象）にテスト由来の記録が追記された。
> これは本書 U1 の指摘そのものであり、9 章に記載した。
>
> ロードマップ上の方針（R3 の記憶と訂正、R6 以降の自律実行）への意見は述べない。
> `ROADMAP.md` と `HUGINN_CONCEPT.md` の設計判断を尊重し、**現在実装されている範囲の品質**だけを扱う。

## 1. レビュー概要

- レビュー日: 2026-11-10
- レビュアー: Claude Fable 5.2（独立技術レビュー。コード変更なし）
- 結論の要約:
  - 「LLM の出力を信用せず、許可リストと検証を通した操作だけを実行する」「証拠と判断を分けて保存する」「秘密は保存前とモデル送信前に伏せる」「文脈長を超える入力は送らない」という設計が、コードとテスト（314 件 pass）で裏付けられている。Project Loki の中で、LLM を扱う基盤として最も堅実である。
  - 重大な問題は無い。指摘は運用品質に関するもの: (1) **テストが実際のログディレクトリへ書き込む**、(2) **ログファイルの権限が DB と不揃い**（DB は 0600、ログは 0664）、(3) **ROADMAP の状態欄が実装より古い**、(4) CI が無い、(5) フラットなモジュール配置。
  - INC-20261021-001（Ollama がプロンプトを黙って切り詰める）で得た対策（`context_budget.py`）は、同じ Ollama を使う他ツールへ知見として展開する価値がある。

## 2. 対象ブランチ・コミット・確認範囲

| 項目 | 値 |
|---|---|
| リモート | `https://github.com/loki-co-sudo/huginn.git`（PRIVATE） |
| デフォルトブランチ | `main` |
| レビュー対象コミット | `22df8a8fdc6d5d55fc5f8847374934e71af3cc9a`（2026-10-21、ローカル = リモート、作業ツリー clean） |

- 精読: `ROADMAP.md`（1〜5 章）、`actions.py` の `inspect_process_sudo` と `_log_tool_call`、`schema.py` の許可リスト定義、`config.py` の既定値
- 構造確認（関数一覧・検索）: `actions.py`、`ollama_client.py`、`redaction.py`、`storage.py`、`loop.py`、`registry.py`、`cases_cli.py`、`tests/` の構成
- 実行した検証: `python3 -m pytest -q` → **314 passed**
- 実行していない検証: 実 Ollama での実行、`--live` / `--loop` の実機動作、`sudo` を伴う経路、モデルの判断品質

## 3. プロジェクトの目的と現状

ローカルの観測（接続、プロセス、サービス、ログ）と保存済み Nmap 結果を取り込み、ローカル LLM（Ollama）で構造化された判断を返す Python の CLI。
調査をケースとして SQLite に保存し、再開・対話できる。

| 区分 | 内容（`ROADMAP.md` と実装の照合） |
|---|---|
| 実装済み | R0（調査制御）、R1（ケースと永続証拠、保持期間と削除）、R2 の Nmap XML 取り込み・ケース単位の対話・一般相談、`registry.py` を許可リストの単一の情報源とする統合（コミット `a111d13`、2026-10-21） |
| 未着手 | R3（記憶と訂正の反映）以降。利用者の判断待ちの方針質問が記録されている（最新コミット） |
| 未検証（ROADMAP 記載） | 実 Ollama での品質 |
| 構想段階 | R5 実行連携、R6 自律実行基盤、R7 自律ペンテスト、R8 設置 PC の防御 |

## 4. 技術的な強み（変更不要と判断した部分）

1. **許可リストの単一化**。`schema.py` の `ALLOWED_ACTION_NAMES` は `registry.local_tool_names()` から作られ、LLM に見せる JSON スキーマの `enum` と、実行側の検証が同じ情報源を参照する。
2. **`sudo` を伴う読み取りは LLM から到達できない**。`inspect_process_sudo` は許可リストに含まれず、人間の確認プロンプトと `sudo` 自身の認証を経る。変更の経緯と日付が docstring に残っている。
3. **実行は引数リストで行い、シェルを介さない**（`subprocess.run(cmd, ...)`）。ログソースは固定の許可リストで、任意パスを読まない。
4. **期限の一元管理**。調査全体の期限を超える操作は起動しない（`_run` の `deadline`）。
5. **伏せ字化が保存とモデル送信の両方に掛かる**（`redaction.py`、テスト 208 行）。ツール呼び出しログにも適用される。
6. **文脈長の予算管理**（`context_budget.py`、`ContextOverflow`）。INC-20261021-001 の「黙って切り詰められる」問題を、送信前に検出して止める形で直している。
7. **SQLite の扱い**。DB と WAL/SHM は 0600、ディレクトリは 0700、`BEGIN IMMEDIATE`、`busy_timeout`、外部キー、マイグレーション。異常終了した実行を `interrupted` として扱う。
8. **「取得失敗」と「該当なし」の区別**、「事実・仮説・未確認」の区別が受入条件に入っている。

## 5. 重大な懸念事項

High 以上は無い。

| ID | 重要度 | 要約 | 根拠の種類 |
|---|---|---|---|
| U1 | Medium | テストの一部が実際の `logs/` へ書き込み、実行記録とテスト記録が混ざる | **再現済み**（本レビューのテスト実行で追記された） |
| U2 | Medium | JSONL ログが世界読み取り可能（0664）。DB の 0600 と不揃い | 実ファイルの権限確認 |
| U3 | Medium | `ROADMAP.md` の状態欄が実装より古い | 文書とコミットの照合 |
| U4 | Medium | CI が無い | 事実 |
| U5 | Low | モジュールがリポジトリ直下に平置きで、パッケージになっていない | 構造の確認 |

## 6. 改善推奨事項

共通の完了条件: `python3 -m pytest -q` が全件 pass。`AGENTS.md` と `ROADMAP.md` 第 9.1 節の規約（受け入れ条件で区切る、無関係な変更を混ぜない、修正ごとに検証・コミット・push）に従う。**テストは実 Ollama・`sudo`・ネットワークを呼ばない。**

### U1（Medium）テストが実ログディレクトリへ書かないようにする

- **事実**: 2026-11-10 18:21 に本レビューで `python3 -m pytest -q` を実行したところ、`logs/loop_runs.jsonl` の末尾に同時刻の記録（キー: `timestamp` / `stop_reason` / `step_count`）が追記された。`tests/test_loop.py` は 6 箇所（245、264、280、302、315、342 行）で `monkeypatch.setattr("config.LOG_DIR", str(tmp_path))` を行っているが、ループを実行する他のテストは差し替えていない。`loop.py` 264〜270 行は `config.LOG_DIR` 直下の `loop_runs.jsonl` へ追記する。
- **想定される影響**: (a) `loop_runs.jsonl` は実行の記録であり、後から「いつ・どう止まったか」を調べる材料になる。テストを回すたびに偽の記録が増え、実際の実行と区別できなくなる。(b) R4（評価）でこのログを集計に使う場合、結果が汚れる。(c) `tool_calls.jsonl` と `ollama_client.jsonl` にも同じ経路がある可能性がある（`_log_tool_call`、`OllamaClient._log`。本レビューの実行ではこの 2 ファイルの更新時刻は変わらなかった）。
- **変更対象**: 新規 `tests/conftest.py`、`tests/test_loop.py`（重複する個別の差し替えは残してよい）
- **実装手順**:
  1. `tests/conftest.py` を作り、全テストに自動適用されるフィクスチャを追加する。
     ```python
     import pytest

     @pytest.fixture(autouse=True)
     def _isolate_log_dir(tmp_path, monkeypatch):
         monkeypatch.setattr("config.LOG_DIR", str(tmp_path / "logs"))
     ```
  2. `config.LOG_DIR` を import 時に別名で保持しているモジュールが無いか確認する（`grep -n "LOG_DIR" *.py adapters/*.py`）。`from config import LOG_DIR` の形があれば、`config.LOG_DIR` を実行時に参照する形へ直す（そうしないと差し替えが効かない）。`OllamaClient(log_dir=...)` の既定値がコンストラクタ定義時に評価されていないかも確認する。
  3. 確認用のテストを 1 本追加する（下記）。
- **追加するテスト**: `tests/test_log_isolation.py` — リポジトリの `logs/` ディレクトリ配下の全ファイルについて、サイズと更新時刻をテストセッション開始時（`conftest.py` のセッションスコープのフィクスチャ）に記録し、セッション終了時に**変化していないこと**を assert する。存在しなかったファイルが新しくできていないことも確認する。
- **受入条件**: `python3 -m pytest -q` の前後で `ls -l --time-style=full-iso logs/` の出力が一致する。314 件 + 追加分が pass。
- **追加検証の必要性**: 既に混入しているテスト由来の記録の扱い。削除はしない（どの行がテスト由来かを確実に判別できないため）。README か `logs/` の説明に「2026-11-10 以前の `loop_runs.jsonl` にはテスト実行の記録が混ざっている」と 1 行残すことを推奨する。

### U2（Medium）JSONL ログを 0600 で作る

- **事実**: `logs/` 配下の 3 ファイルは `-rw-rw-r--`（0664）、ディレクトリは `drwxrwxr-x`。`storage.py` は DB を 0600、ディレクトリを 0700 で作る。`_log_tool_call`（`actions.py` 507 行〜）は `open(log_path, "a")` で、権限を指定していない。
- **想定される影響**: ツール呼び出しの結果（伏せ字化済みのプロセス情報、サービス名、ログ抜粋）と、モデルへの要求の記録が、同じマシンの他ユーザーから読める。伏せ字化はパターンに一致した秘密だけを消すため、ログ全体を非公開にする方が確実である。単一ユーザーのマシンでは実害は小さい。
- **実装手順**:
  1. 共通の追記関数を 1 つ作る（置き場所は `storage.py` か新規 `logfile.py`）。
     ```python
     def append_jsonl(path: str, record: dict) -> None:
         directory = os.path.dirname(path)
         os.makedirs(directory, mode=0o700, exist_ok=True)
         fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
         with os.fdopen(fd, "a", encoding="utf-8") as f:
             f.write(json.dumps(record, ensure_ascii=False) + "\n")
     ```
  2. `actions.py` の `_log_tool_call`、`loop.py` 264〜270 行、`ollama_client.py` の `_log` を、この関数の呼び出しに置き換える。
  3. 既存ファイルの権限は自動では変えない。README に「既存のログは `chmod 600 logs/*.jsonl && chmod 700 logs` で揃える」と書く（利用者が実行する）。
- **追加するテスト**: 一時ディレクトリで `append_jsonl` を呼び、ファイルが `0o600`、ディレクトリが `0o700` で作られること（`os.umask(0o022)` の下で確認する）。2 回呼ぶと 2 行になること。3 つの呼び出し元がこの関数を使っていること（各呼び出し元を実行して、できたファイルの権限を確認する）。
- **受入条件**: テスト pass。

### U3（Medium）`ROADMAP.md` の状態欄を実装に合わせる

- **事実**: `ROADMAP.md` 3〜4 行（更新日 2026-10-21）は「registry.py／adapters/local.pyへの統合は未着手」としている。一方、同日のコミット `a111d13`（「R2-b: registry.py is the single source of the tool allowlists」）で `registry.py` と `adapters/local.py` が導入され、`schema.py` と `loop.py` が `registry` を参照している。
- **想定される影響**: 次に作業するエージェントが「未着手」を信じて、既にある統合をやり直すか、重複する実装を足す。`~/projects/AGENTS.md` も Huginn の現在地を ROADMAP に依拠している。
- **実装手順**（文書のみ）:
  1. `git log --oneline -- registry.py adapters/local.py` と `ROADMAP.md` 第 4 章（R2 の 6 項目）を突き合わせ、各項目を「実装済み（コミット ID）」「一部」「未着手」に分類する。**コードを読んで確認できたものだけを実装済みとする。**
  2. 状態欄（3〜4 行）を分類結果に合わせて書き直す。R2 の項目 1（既存関数を `adapters/local.py` から呼ぶ）と項目 3（`registry.py` から引数スキーマ・ハンドラー・操作区分を取得）のどこまでが済んでいるかを明記する。
  3. `~/projects/PROJECT_STATUS.md` の Huginn の行は別リポジトリ（`~/projects` 直下）のため、本リポジトリの変更には含めず、利用者に更新を依頼する。
- **受入条件**: 状態欄の各記述に、根拠となるコミット ID かファイル名が付いている。

### U4（Medium）CI を追加する

- **実装手順**: `.github/workflows/ci.yml`。`ubuntu-latest`、Python 3.11 以上（`tomllib` 等の使用有無に合わせる。最低版は `README.md` の記載に従う）、`pip install -r requirements-dev.txt` → `python -m pytest -q`。テストは Ollama を呼ばない（本レビューで Ollama なしの 314 件 pass を確認済み）。
- **受入条件**: PR と `main` への push で緑になる。U1 のログ隔離テストが CI 上でも通る。
- **追加検証の必要性**: Actions の利用枠（利用者判断）。

### U5（Low）パッケージ化

- **事実**: `main.py`、`loop.py`、`actions.py`、`storage.py` など 20 以上のモジュールがリポジトリ直下にあり、`import config`、`import registry` のようにトップレベル名で参照している。`adapters/` だけがパッケージ。
- **想定される影響**: (a) リポジトリ直下をカレントディレクトリにしないと動かない。(b) `config`、`schema`、`models` など一般的な名前が、他のツールから import する際（R5「他ツールから使える」）に衝突しうる。(c) テストの差し替え対象が文字列（`"config.LOG_DIR"`）で、移動時に壊れやすい。
- **判断**: 現時点で不具合は起きていない。**R5（組み込み）に着手する直前に行えば足りる**。行う場合は、`huginn/` ディレクトリを作って全モジュールを移し、`python -m huginn` で起動できるようにし、ルートに互換用の薄い `main.py` を残す。1 コミットで機械的に行い、機能変更を混ぜない。

### U6（Low）依存バージョンの下限のみの指定

- **事実**: `requirements.txt` は `requests>=2.32`、`jsonschema>=4.20`。上限・ロックファイルは無い。
- **判断**: 依存が 2 つだけで、どちらも安定した API を持つ。**このままでよい**。再現性が必要になった時点（R4 の評価）で `pip freeze` をコミットすれば足りる。

## 7. 優先順位付きの改善ロードマップ

| 順 | 項目 | 規模 | 備考 |
|---|---|---|---|
| 1 | U1 ログの隔離 | 小（`conftest.py` 1 ファイル + テスト） | R4 の評価より前に必須 |
| 2 | U3 ROADMAP の状態欄 | 小（文書のみ） | |
| 3 | U2 ログの権限 | 小 | |
| 4 | U4 CI | 小 | U1 の後に入れると、隔離が保たれていることを継続的に確認できる |
| — | U5 | 中 | R5 着手時 |

いずれも R3 の方針決定（利用者の判断待ち）とは独立しており、待ち時間に進められる。

## 8. 推奨するテスト・検証方法

- 副作用の確認は「起きなかったこと」を直接見る（U1 のログ隔離テスト）。
- 実 Ollama での品質検証（ROADMAP が未検証としている点）は、R4 の評価設計の中で扱う。その際、INC-20261021-001 の再発防止として、**モデル応答の `prompt_eval_count` が、送信前に見積もったトークン数と大きく食い違わないこと**を毎回確認し、食い違えば判断を無効として扱う検査を入れることを推奨する（切り詰めが起きたことの直接の兆候であるため。既に同等の検査があれば不要。`ollama_client.py` は `prompt_eval_count` を記録している）。

## 9. 未確認・未検証の事項

- **本レビューの副作用**: テスト実行により `logs/loop_runs.jsonl` にテスト由来の記録が追記された（件数は未計数。ファイルは `.gitignore` 対象で、作業ツリーは clean のまま）。取り消していない。
- `loop.py`、`analysis.py`、`sessions.py`、`retrieve.py`、`importer.py`、`reporting.py`、`adapters/nmap_xml.py`、`storage.py` の全文精読。
- 実 Ollama での動作と判断品質、`sudo` 経路、`--live` / `--loop`。
- 伏せ字化パターンの網羅性（パターンの一覧を確認したのみ）。
- `ollama_client.jsonl`（285KB）に全文の要求が残っているか。ROADMAP は「全文要求ログを既定で無効」としている。最終更新は 2026-09-21 で、それ以降は書かれていないため、既定で無効になっていると推測されるが、推測である。古い全文ログが残っている場合の削除は利用者が判断する。
- Incident / Playbook との連携（未設計。`~/projects/AGENTS.md` の記載どおり）。

## 10. 総合評価

| 観点 | 評価 | 根拠 |
|---|---|---|
| アーキテクチャ | 良 | 許可リストの単一化、証拠と判断の分離、期限管理 |
| 信頼性 | 良 | 中断・再開、文脈長の事前検査、取得失敗の区別 |
| セキュリティ | 良 | LLM 出力を信用しない、シェル不使用、`sudo` は人間経由のみ、伏せ字化、DB の権限。ログの権限だけ不揃い（U2） |
| テスト | 良 | 314 件。実ログへの書き込み（U1）、CI なし（U4） |
| 文書 | 可 | 設計文書は充実。状態欄が古い（U3） |

作り直す部分は無い。U1〜U4 は小さな作業で、R4（評価）の信頼性を左右する土台になる。
