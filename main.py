"""Phase 5スモーク実行: 単発のjudge()提案表示に加え、`--loop`で自動反復するAgent Loopを動かす(HUGINN_CONCEPT.md 16章)。"""

import argparse
import json
import sys

from actions import (
    ActionValidationError,
    NoAction,
    inspect_process,
    inspect_process_sudo,
    inspect_service,
    list_processes,
    list_services,
    read_logs,
    validate_next_action,
)
from analysis import AnalysisValidationError, judge
from loop import run_loop
from observe import build_observation, collect_connections, parse_ss_output
from ollama_client import OllamaClient, OllamaClientError

FIXTURE_PATH = "fixtures/sample_connections.txt"


def _load_observation(live: bool) -> dict:
    if live:
        connections = collect_connections()
    else:
        with open(FIXTURE_PATH, encoding="utf-8") as f:
            connections = parse_ss_output(f.read())
    return build_observation(connections, live=live)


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
            f"[huginn] validated proposal: {validated['action']}({validated['args']}) "
            "-- not executed. Run it yourself via the matching --<action> flag.",
            file=sys.stderr,
        )
    return 0


def _run_loop(live: bool) -> int:
    observation = _load_observation(live)
    client = OllamaClient()

    loop_result = run_loop(observation, client=client)

    for step in loop_result.steps:
        if step.get("retrieved"):
            paths = ", ".join(d["path"] for d in step["retrieved"])
            print(f"[huginn] step {step['step']}: retrieved {paths}", file=sys.stderr)

    print(
        json.dumps(
            {
                "stop_reason": loop_result.stop_reason,
                "steps": loop_result.steps,
                "final_judgment": loop_result.final_judgment,
                "evidence": loop_result.evidence,
                "unanalyzed_evidence_ids": loop_result.unanalyzed_evidence_ids,
                "partial_evidence_ids": loop_result.partial_evidence_ids,
                "storage": loop_result.storage,
                "skipped_operation": loop_result.skipped_operation,
            },
            ensure_ascii=False,
            indent=2,
        )
    )

    print(f"[huginn] loop stopped: {loop_result.stop_reason} ({len(loop_result.steps)} step(s))", file=sys.stderr)
    if loop_result.partial_evidence_ids:
        print(
            f"[huginn] 入力の予算に収めるため一部のみモデルに渡した証拠: {', '.join(loop_result.partial_evidence_ids)}"
            "（記録は完全）",
            file=sys.stderr,
        )
    if loop_result.unanalyzed_evidence_ids:
        print(f"[huginn] 未分析の証拠: {', '.join(loop_result.unanalyzed_evidence_ids)}", file=sys.stderr)
    if loop_result.stop_reason == "approval_required":
        pending = loop_result.steps[-1]["pending_action"]
        print(f"[huginn] approval required for: {pending}", file=sys.stderr)

    if loop_result.skipped_operation:
        skipped = loop_result.skipped_operation
        print(
            f"[huginn] 残り時間不足で{skipped['operation']}を開始しなかった"
            f"(残り{skipped['remaining_sec']:.0f}秒 < 必要{skipped['required_sec']:.0f}秒)",
            file=sys.stderr,
        )
    if loop_result.stop_reason == "interrupted":
        return 130  # SIGINT(Ctrl+C)の慣例
    return 1 if loop_result.stop_reason in ("error", "context_overflow") else 0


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
    parser.add_argument(
        "--list-processes",
        action="store_true",
        help="judge()を介さず、list_processes()を人間の判断で直接実行する",
    )
    parser.add_argument(
        "--read-logs",
        choices=["recent", "errors", "kernel"],
        metavar="SOURCE",
        help="judge()を介さず、read_logs(source)を人間の判断で直接実行する(recent/errors/kernel)",
    )
    parser.add_argument(
        "--list-services",
        action="store_true",
        help="judge()を介さず、list_services()を人間の判断で直接実行する",
    )
    parser.add_argument(
        "--inspect-service",
        metavar="NAME",
        help="judge()を介さず、inspect_service(name)を人間の判断で直接実行する(例: loki-killswitch.service)",
    )
    parser.add_argument(
        "--loop",
        action="store_true",
        help="単発のjudge()ではなく、Agent Loop(Observe/Analyze/Decide/Executeの自動反復)を実行する",
    )
    args = parser.parse_args()

    if args.inspect_pid is not None:
        print(json.dumps(inspect_process(args.inspect_pid), ensure_ascii=False, indent=2))
        return 0

    if args.inspect_pid_sudo is not None:
        return _run_sudo_inspection(args.inspect_pid_sudo)

    if args.list_processes:
        print(json.dumps(list_processes(), ensure_ascii=False, indent=2))
        return 0

    if args.read_logs is not None:
        print(json.dumps(read_logs(args.read_logs), ensure_ascii=False, indent=2))
        return 0

    if args.list_services:
        print(json.dumps(list_services(), ensure_ascii=False, indent=2))
        return 0

    if args.inspect_service is not None:
        print(json.dumps(inspect_service(args.inspect_service), ensure_ascii=False, indent=2))
        return 0

    if args.loop:
        return _run_loop(args.live)

    return _run_analysis(args.live)


if __name__ == "__main__":
    raise SystemExit(main())
