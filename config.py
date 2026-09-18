"""Huginn runtime configuration (Phase 1: Ollama API client)."""

import os

OLLAMA_URL = os.environ.get("HUGINN_OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("HUGINN_MODEL", "qwen3.5:4b")

# CPU推論が基本運用のため、モデルロード込み・schema制約付き生成でも余裕を持たせる。
# 実測: 351 tokenのschema制約付き応答で約50秒(eval約7 tok/s)。
REQUEST_TIMEOUT = float(os.environ.get("HUGINN_REQUEST_TIMEOUT", "240"))

# HUGINN_CONCEPT.md §11の基本設定に合わせる。
NUM_CTX = int(os.environ.get("HUGINN_NUM_CTX", "4096"))

LOG_DIR = os.environ.get("HUGINN_LOG_DIR", os.path.join(os.path.dirname(__file__), "logs"))

# Phase 3: ss出力をそのままcontextへ投入すると§13のcontext肥大化につながるため、
# state/件数で絞る(実機で147行観測、多くはESTAB/LISTEN以外のノイズだった)。
OBSERVE_STATE_FILTER = {"ESTAB", "LISTEN"}
OBSERVE_CONNECTION_LIMIT = int(os.environ.get("HUGINN_OBSERVE_CONNECTION_LIMIT", "50"))

# Phase 5: Agent Loopの停止条件。judge()は1回30〜130秒かかるため、
# 5ステップ×余裕を見込んだ既定値にしている。
LOOP_MAX_STEPS = int(os.environ.get("HUGINN_LOOP_MAX_STEPS", "5"))
LOOP_TIMEOUT_SEC = float(os.environ.get("HUGINN_LOOP_TIMEOUT_SEC", "600"))

# Phase 6: RAGの検索対象。ひろのTHM学習メモ(read-only)。2026-09-18時点で78ファイル・約2.5MB
# ---埋め込みモデル/ベクトルDBを新規導入するほどの規模ではないため、キーワード検索で十分と判断した。
RAG_CORPUS_ROOT = os.path.expanduser(os.environ.get("HUGINN_RAG_CORPUS_ROOT", "~/projects/thm"))
RAG_CORPUS_GLOB = "**/translations/*.md"
RAG_TOP_N = int(os.environ.get("HUGINN_RAG_TOP_N", "3"))
# 1文書からLLMのcontextへ渡すsnippetの最大文字数。
RAG_SNIPPET_CHARS = 300

# ループ全体のcontext肥大化を防ぐための概算トークン予算(num_ctxの6割。JSON+日本語混在なので
# 「文字数//3」を1トークンの粗い目安として使う)。超えたら古いtool_results/referenceから間引く。
LOOP_TOKEN_BUDGET = int(NUM_CTX * 0.6)
