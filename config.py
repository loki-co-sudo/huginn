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
