"""Phase 2スモーク実行: fixtureの観測テキストをHuginnに分析させschema validationする(HUGINN_CONCEPT.md 16章)。"""

import json
import sys

from analysis import AnalysisValidationError, analyze
from ollama_client import OllamaClient, OllamaClientError

FIXTURE_PATH = "fixtures/sample_connections.txt"


def main():
    with open(FIXTURE_PATH, encoding="utf-8") as f:
        sample = f.read()

    client = OllamaClient()

    try:
        result = analyze(sample, client=client)
    except OllamaClientError as exc:
        print(f"[huginn] request failed: {exc}", file=sys.stderr)
        return 1
    except AnalysisValidationError as exc:
        print(f"[huginn] schema validation failed: {exc}", file=sys.stderr)
        print(f"[huginn] raw content: {exc.raw_content}", file=sys.stderr)
        return 1

    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
