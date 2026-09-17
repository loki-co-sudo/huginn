"""Phase 3スモーク実行: --liveで実機の`ss`接続情報を、既定はfixtureをjudge()で分析する(HUGINN_CONCEPT.md 16章)。"""

import argparse
import json
import sys

from analysis import AnalysisValidationError, judge
from observe import build_observation, collect_connections, parse_ss_output
from ollama_client import OllamaClient, OllamaClientError

FIXTURE_PATH = "fixtures/sample_connections.txt"


def _load_observation(live: bool) -> dict:
    if live:
        connections = collect_connections()
    else:
        with open(FIXTURE_PATH, encoding="utf-8") as f:
            connections = parse_ss_output(f.read())
    return build_observation(connections)


def main():
    parser = argparse.ArgumentParser(description="Huginn Phase 3 smoke entry point")
    parser.add_argument(
        "--live", action="store_true", help="fixtureではなく実機の`ss -tunapH`を取得して分析する"
    )
    args = parser.parse_args()

    observation = _load_observation(args.live)
    client = OllamaClient()

    try:
        result = judge(observation, client=client)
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
