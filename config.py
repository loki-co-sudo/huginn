"""Huginn runtime configuration (Phase 1: Ollama API client)."""

import os

OLLAMA_URL = os.environ.get("HUGINN_OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("HUGINN_MODEL", "qwen3.5:4b")

# CPU推論が基本運用のため、モデルロード込み・schema制約付き生成でも余裕を持たせる。
# 実測: 351 tokenのschema制約付き応答で約50秒(eval約7 tok/s)。num_ctx 8192では入力約4700トークン
# (処理約35 tok/s)+出力約500トークンで1回約230秒かかるため、余裕を見て600秒にしている。
REQUEST_TIMEOUT = float(os.environ.get("HUGINN_REQUEST_TIMEOUT", "600"))

# 2026-10-21に利用者の判断で4096から8192へ変更(旧コンセプト文書の基本設定は4096。現行のHUGINN_CONCEPT.mdには
# num_ctxの記述が無く、決定の記録はROADMAP.mdの「判断の記録 — num_ctxを8192にする」)。
# 4096ではOllamaの入力上限が2050トークンで、指示文(約770)を除くと観測とツール結果に使える量が
# 約900トークンしかなく、実走行が1〜2ステップで止まった。8192なら入力上限は6012トークン以上。
NUM_CTX = int(os.environ.get("HUGINN_NUM_CTX", "8192"))

LOG_DIR = os.environ.get("HUGINN_LOG_DIR", os.path.join(os.path.dirname(__file__), "logs"))

# Phase 3: ss出力をそのままcontextへ投入すると§13のcontext肥大化につながるため、
# state/件数で絞る(実機で147行観測、多くはESTAB/LISTEN以外のノイズだった)。
OBSERVE_STATE_FILTER = {"ESTAB", "LISTEN"}
OBSERVE_CONNECTION_LIMIT = int(os.environ.get("HUGINN_OBSERVE_CONNECTION_LIMIT", "50"))

# Phase 5: Agent Loopの停止条件。num_ctx 8192のjudge()は1回約230秒(実測)かかるため、
# 5ステップ×余裕を見込んだ既定値にしている。
LOOP_MAX_STEPS = int(os.environ.get("HUGINN_LOOP_MAX_STEPS", "5"))
LOOP_TIMEOUT_SEC = float(os.environ.get("HUGINN_LOOP_TIMEOUT_SEC", "1800"))
# R0-4: 調査全体の期限(LOOP_TIMEOUT_SEC)に対し、残時間がこの値に満たない操作は開始しない。
# モデル呼び出しは実測で約75〜130秒(num_ctx 4096)、約230秒(8192)のCPU推論のため、下限を180秒とする
# (残りがこれ未満なら、始めても期限内に終わらない可能性が高い)。ローカルのツールは
# サブプロセス上限(15秒)より短い数秒を最低限とする。
MODEL_CALL_MIN_SEC = float(os.environ.get("HUGINN_MODEL_CALL_MIN_SEC", "180"))
TOOL_CALL_MIN_SEC = float(os.environ.get("HUGINN_TOOL_CALL_MIN_SEC", "5"))

# R0-4: 1回のツール結果がモデルのプロンプト予算(PROMPT_TOKEN_BUDGET)を単独で超えないための上限。
# 実機ではlist_processesが400件超になり、全件を返すと最新の結果ごと文脈から落ちる。
# 切り詰めた結果には truncated / omitted_count を付け、完全な結果と区別できるようにする。
TOOL_OUTPUT_MAX_ITEMS = int(os.environ.get("HUGINN_TOOL_OUTPUT_MAX_ITEMS", "40"))
TOOL_OUTPUT_MAX_CHARS = int(os.environ.get("HUGINN_TOOL_OUTPUT_MAX_CHARS", "3000"))
TOOL_OUTPUT_MAX_LINE_CHARS = int(os.environ.get("HUGINN_TOOL_OUTPUT_MAX_LINE_CHARS", "300"))

# Phase 6: RAGの検索対象(read-only、複数コーパスを横断検索する)。埋め込みモデル/ベクトルDBは
# 導入せず、どちらも数十〜百数十ファイル・数MB規模のためキーワード検索で十分と判断した。
RAG_CORPORA = [
    # ひろのTHM学習メモ。2026-09-18時点で78ファイル・約2.5MB。
    {"name": "thm", "root": os.path.expanduser("~/projects/thm"), "glob": "**/translations/*.md"},
    # ai-security-audit(別プロジェクト、ペンテスト/監査ツール)の過去調査レポート。
    # 2026-09-18時点で77ファイル・約200KB。read-only、Huginn側からは一切書き込まない。
    {
        "name": "ai-security-audit",
        "root": os.path.expanduser("~/projects/ai-security-audit/reports"),
        "glob": "**/*.md",
    },
    # loki-incident-response(別プロジェクト)の過去Incident記録。2026-09-21時点で
    # 2ファイル・約28KB。read-only、Huginn側からは一切書き込まない。原因欄の
    # 「仮説」と「確認済み」の区別、恒久対策の実装状況等はテキストとしてそのまま
    # 検索対象になるが、Huginn側でその区別を解釈・検証する仕組み(R1のケース管理・
    # R3の記憶検索)はまだ実装していない。
    {
        "name": "loki-incident-response-incidents",
        "root": os.path.expanduser("~/projects/loki-incident-response/incidents"),
        "glob": "**/*.md",
    },
    # 同上、Playbook(事前手順書)。2026-09-21時点で3ファイル・約16KB。
    {
        "name": "loki-incident-response-playbooks",
        "root": os.path.expanduser("~/projects/loki-incident-response/playbooks"),
        "glob": "**/*.md",
    },
]
RAG_TOP_N = int(os.environ.get("HUGINN_RAG_TOP_N", "3"))
# 1文書からLLMのcontextへ渡すsnippetの最大文字数。
RAG_SNIPPET_CHARS = 300

# (旧LOOP_TOKEN_BUDGETは廃止。プロンプトの上限はPROMPT_TOKEN_BUDGET/context_budget.pyで扱う。)

# R1: ケース・証拠の保存先(ローカルSQLite)。ログ(LOG_DIR)とは別に、利用者のデータとして
# ホーム配下の専用ディレクトリ(0700)に置く。ファイルは0600で作成する。
DB_PATH = os.environ.get(
    "HUGINN_DB_PATH", os.path.join(os.path.expanduser("~"), ".local", "share", "huginn", "huginn.db")
)

# R1: モデルへの要求・応答の全文をlogs/に書くか。秘密情報を含み得るため既定は無効(メタデータのみ記録)。
# 有効にした場合も redaction.redact_text を通す。
LOG_FULL_REQUESTS = os.environ.get("HUGINN_LOG_FULL_REQUESTS", "0") == "1"

# R0-5: モデルに送るプロンプトの上限(トークン)。未指定ならOllamaが入力を黙って切り詰める上限
# (num_ctxの約半分)の9割。context_budget.pyが送信前にこの範囲へ収める。
_prompt_budget = os.environ.get("HUGINN_PROMPT_TOKEN_BUDGET")
PROMPT_TOKEN_BUDGET = int(_prompt_budget) if _prompt_budget else None

# R2: Nmap XMLの最大要素数。超えたら途中で解析を止めて拒否する。
NMAP_MAX_ELEMENTS = int(os.environ.get("HUGINN_NMAP_MAX_ELEMENTS", "50000"))

# R1: 取り込むJSONファイルの最大サイズ(バイト)。これを超える入力は読まずに拒否する。
IMPORT_MAX_BYTES = int(os.environ.get("HUGINN_IMPORT_MAX_BYTES", str(5 * 1024 * 1024)))

# R2: ケースについての質問で、1つの証拠をプロンプトに入れるときの最大文字数。超える分は先頭だけを渡し、
# 短縮したことを示す。履歴として送る直近の発言数。
CASE_EVIDENCE_MAX_CHARS = int(os.environ.get("HUGINN_CASE_EVIDENCE_MAX_CHARS", "1500"))
CASE_HISTORY_MESSAGES = int(os.environ.get("HUGINN_CASE_HISTORY_MESSAGES", "10"))


# --- 生成設定・観測の表現・記憶(docs/HANDOFF_LOCAL_AI_EVOLUTION.md) ---


def _optional(name, cast, default=None):
    """環境変数が無ければ既定値。空文字または"model"なら未指定(None。モデル側の既定値に任せる)。"""
    value = os.environ.get(name)
    if value is None:
        return default
    return None if value.strip() in ("", "model") else cast(value)


# 生成設定。未指定(None)の項目は要求に含めず、Ollama側のモデル既定値が使われる
# (qwen3.5:4bの既定は temperature 1 / top_k 20 / top_p 0.95 / presence_penalty 1.5)。
# 温度0・seed 42を既定にしたのは2026-11-11の比較による(evaluation/results/)。モデル既定(温度1)は同じ12問で
# 3回の結果が9〜11問と揺れ、温度0は2回とも同じ11問だった。温度0でも長い出力の文面は実行ごとに変わることがある。
# モデル既定に戻すには HUGINN_TEMPERATURE=model HUGINN_SEED=model。
TEMPERATURE = _optional("HUGINN_TEMPERATURE", float, 0.0)
SEED = _optional("HUGINN_SEED", int, 42)
TOP_P = _optional("HUGINN_TOP_P", float)
TOP_K = _optional("HUGINN_TOP_K", int)
PRESENCE_PENALTY = _optional("HUGINN_PRESENCE_PENALTY", float)
# モデルをメモリに保持する時間(例 "30m")。未指定ならOllamaの既定(5分)。
KEEP_ALIVE = os.environ.get("HUGINN_KEEP_ALIVE") or None


def generation_options() -> dict:
    """明示された生成設定だけを返す(Ollamaの`options`にそのまま入れる名前)。"""
    values = {
        "temperature": TEMPERATURE, "seed": SEED, "top_p": TOP_P, "top_k": TOP_K,
        "presence_penalty": PRESENCE_PENALTY,
    }
    return {name: value for name, value in values.items() if value is not None}


# モデルに渡す観測の表現。"legacy"は従来どおり(接続ごとに鍵名と`raw`を持つ)。"compact"は接続を
# 「列名を1回＋行」の表にし、`raw`と`start_time`を渡さない(証拠・検証用の履歴・台帳は変えない)。
VIEW_FORMAT = os.environ.get("HUGINN_VIEW_FORMAT", "legacy")

# 記憶(利用者の訂正の再利用)。"0"で照合も提示もしない。
MEMORY_ENABLED = os.environ.get("HUGINN_MEMORY", "1") == "1"
# 記憶の有効期間(日)。過ぎた記憶は「要再確認」として保留し、モデルに渡さない。
MEMORY_TTL_DAYS = int(os.environ.get("HUGINN_MEMORY_TTL_DAYS", "180"))
# 1回の判断でモデルに渡す記憶カードの最大数。
MEMORY_MAX_CARDS = int(os.environ.get("HUGINN_MEMORY_MAX_CARDS", "3"))
# 再開時にモデルへ渡す「前回までの発見」の上限(種類ごとの件数、1件の文字数)。
PRIOR_FINDINGS_MAX_ITEMS = int(os.environ.get("HUGINN_PRIOR_FINDINGS_MAX_ITEMS", "5"))
PRIOR_FINDINGS_MAX_CHARS = int(os.environ.get("HUGINN_PRIOR_FINDINGS_MAX_CHARS", "160"))
