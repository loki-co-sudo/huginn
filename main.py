"""Phase 4スモーク実行: judge()の提案(next_action)を検証して表示する。実行はしない --- `--inspect-pid`で人間が明示的に実行、`--inspect-pid-sudo`は確認プロンプト+sudo認証を経て権限昇格ありで実行する(HUGINN_CONCEPT.md 16章)。"""

import argparse
import json
import sys

from actions import (
    ActionValidationError,
    NoAction,
    inspect_process,
    inspect_process_sudo,
    validate_next_action,
)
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


def _run_analysis(live: bool) -> int:
    observation = _load_observation(live)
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

    try:
        validated = validate_next_action(result["next_action"], observation)
    except ActionValidationError as exc:
        print(f"[huginn] proposed next_action rejected by controller: {exc}", file=sys.stderr)
        return 0

    if isinstance(validated, NoAction):
        print("[huginn] no further action proposed", file=sys.stderr)
    else:
        print(
            f"[huginn] validated proposal: {validated['action']}(pid={validated['pid']}) "
            f"-- not executed. Run with --inspect-pid {validated['pid']} to execute it yourself.",
            file=sys.stderr,
        )
    return 0


def _run_sudo_inspection(pid: int) -> int:
    if not sys.stdin.isatty():
        print(
            "[huginn] --inspect-pid-sudo requires an interactive terminal for approval; refusing",
            file=sys.stderr,
        )
        return 1

    print(
        f"[huginn] pid={pid} をsudo権限で調査します(/procの読み取りのみですが権限昇格を伴います)。",
        file=sys.stderr,
    )
    answer = input("続行しますか？ [y/N]: ").strip().lower()
    if answer != "y":
        print("[huginn] キャンセルしました", file=sys.stderr)
        return 0

    print(json.dumps(inspect_process_sudo(pid), ensure_ascii=False, indent=2))
    return 0


def main():
    parser = argparse.ArgumentParser(description="Huginn Phase 4 smoke entry point")
    parser.add_argument(
        "--live", action="store_true", help="fixtureではなく実機の`ss -tunapH`を取得して分析する"
    )
    parser.add_argument(
        "--inspect-pid",
        type=int,
        metavar="PID",
        help="judge()を介さず、inspect_process(pid)を人間の判断で直接実行する",
    )
    parser.add_argument(
        "--inspect-pid-sudo",
        type=int,
        metavar="PID",
        help="確認プロンプト+sudo認証を経て、権限昇格ありでinspect_process相当を実行する(LLMからは提案できない)",
    )
    args = parser.parse_args()

    if args.inspect_pid is not None:
        print(json.dumps(inspect_process(args.inspect_pid), ensure_ascii=False, indent=2))
        return 0

    if args.inspect_pid_sudo is not None:
        return _run_sudo_inspection(args.inspect_pid_sudo)

    return _run_analysis(args.live)


if __name__ == "__main__":
    raise SystemExit(main())
