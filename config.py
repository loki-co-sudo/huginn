"""Huginn runtime configuration (Phase 1: Ollama API client)."""

import os

OLLAMA_URL = os.environ.get("HUGINN_OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("HUGINN_MODEL", "qwen3.5:4b")

# CPU推論が基本運用のため、モデルロード込みでも余裕を持たせる。
REQUEST_TIMEOUT = float(os.environ.get("HUGINN_REQUEST_TIMEOUT", "120"))

# HUGINN_CONCEPT.md §11の基本設定に合わせる。
NUM_CTX = int(os.environ.get("HUGINN_NUM_CTX", "4096"))

LOG_DIR = os.environ.get("HUGINN_LOG_DIR", os.path.join(os.path.dirname(__file__), "logs"))
