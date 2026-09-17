"""Phase 1スモーク実行: Ollama APIへ1回問い合わせJSONとしてparseする(HUGINN_CONCEPT.md 16章)。"""

import json
import sys

from ollama_client import OllamaClient, OllamaClientError
from prompts import SYSTEM_PROMPT


def main():
    prompt = (
        'Respond with a JSON object containing exactly two keys: '
        '"status" (the string "ok") and "message" (a short greeting '
        "confirming you are Huginn)."
    )
    client = OllamaClient()

    try:
        result = client.chat(SYSTEM_PROMPT, prompt)
    except OllamaClientError as exc:
        print(f"[huginn] request failed: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result.parsed, ensure_ascii=False, indent=2))
    print(
        f"[huginn] model={result.model} "
        f"load={result.load_duration_ns / 1e9:.2f}s "
        f"prompt_eval={result.prompt_eval_count}tok/"
        f"{result.prompt_eval_duration_ns / 1e9:.2f}s "
        f"eval={result.eval_count}tok/{result.eval_duration_ns / 1e9:.2f}s "
        f"total={result.total_duration_ns / 1e9:.2f}s",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
