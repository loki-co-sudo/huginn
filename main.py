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
import cases_cli
import config
from analysis import AnalysisValidationError, judge
from case_context import build_case_context
from case_recorder import CaseRecorder
from context_budget import ContextOverflow, fit_observation, prompt_token_budget
from loop import run_loop
from memory import MemoryMatcher
from observe import build_observation, collect_connections, parse_ss_output
from ollama_client import OllamaClient, OllamaClientError
from model_view import render_observation
from prompts import judgment_system_prompt
from redaction import REDACTION_VERSION
from sessions import general_ask
from storage import StorageError
import triage_judge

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

    view_format = config.VIEW_FORMAT
    system_prompt = judgment_system_prompt(view_format)

    def render(v):
        return render_observation(v, view_format)

    # --loopと同じく、送る前にOllamaの入力上限へ収める(収めないと先頭4トークン以外が黙って切り詰められる)。
    try:
        view, coverage = fit_observation(
            system_prompt, observation,
            budget=prompt_token_budget(getattr(client, "num_ctx", None)),
            render=render,
        )
    except ContextOverflow as exc:
        print(f"[huginn] context_overflow: {exc}", file=sys.stderr)
        return 1

    try:
        extra = {} if view_format == "legacy" else {"system_prompt": system_prompt}
        result = judge(render(view), client=client, **extra)
    except OllamaClientError as exc:
        print(f"[huginn] request failed: {exc}", file=sys.stderr)
        return 1
    except AnalysisValidationError as exc:
        print(f"[huginn] schema validation failed: {exc}", file=sys.stderr)
        print(f"[huginn] raw content: {exc.raw_content}", file=sys.stderr)
        return 1

    result["input_coverage"] = coverage
    if coverage["trimmed"]:
        print(
            f"[huginn] 入力の予算に収めるため一部のみモデルに渡しました"
            f"（省いた接続{coverage['connections_dropped']}件、参照資料{coverage['reference_dropped']}件）",
            file=sys.stderr,
        )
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


def _run_loop(live: bool, case_id: str = None, use_memory: bool = True) -> int:
    observation = _load_observation(live)
    recorder = None
    prior_actions = None
    store = None
    context = None
    memory = None
    if case_id:
        # --case を指定したときだけ保存する(指定が無ければDBに触れない)。
        try:
            store = cases_cli.open_store()
        except StorageError as exc:
            print(f"[huginn] データベースを開けません: {exc}", file=sys.stderr)
            return 2
        case = store.get_case(case_id)
        if case is None:
            store.close()
            print(f"[huginn] ケースが見つかりません: {case_id}", file=sys.stderr)
            return 2
        # 前回の異常終了を中断として確定してから、記録済みの操作(結果不明を含む)を重複拒否に使う。
        store.recover_interrupted_runs()
        # 重複として拒否するのは、結果不明の(途中で終わった)操作だけ。成功済みの観測は、時間をあけて
        # 同じ調査を再度行えるよう再取得を許す(同じ観測でも日時が違えば別の証拠として履歴に残る)。
        prior_actions = [
            a for a in store.executed_actions(case.id) if a.status in ("unknown", "started", "proposed", "validated")
        ]
        client = OllamaClient()
        recorder = CaseRecorder(
            store, case, model=getattr(client, "model", config.MODEL),
            config_version=(f"num_ctx={config.NUM_CTX};redaction={REDACTION_VERSION};view={config.VIEW_FORMAT};"
                            f"options={json.dumps(config.generation_options(), sort_keys=True)}"),
        )
        # ケースの目的と前回までの発見(保存済みの記録からコードが組み立てる)を、判断の入力に加える。
        try:
            context = build_case_context(store, case)
        except StorageError as exc:
            print(f"[huginn] 前回までの発見を読めませんでした（目的だけで続けます）: {exc}", file=sys.stderr)
            context = {"case": {"objective": case.objective}}
        # 記憶(利用者の訂正)は、対象と条件が今回の観測と一致したものだけをコードが選んで渡す。
        if use_memory and config.MEMORY_ENABLED:
            memory = MemoryMatcher(store, case.workspace_id)
    else:
        client = OllamaClient()

    try:
        loop_result = run_loop(
            observation, client=client, recorder=recorder, prior_actions=prior_actions, context=context, memory=memory,
        )
    finally:
        if store is not None:
            store.close()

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
                "memory": loop_result.memory,
            },
            ensure_ascii=False,
            indent=2,
        )
    )

    print(f"[huginn] loop stopped: {loop_result.stop_reason} ({len(loop_result.steps)} step(s))", file=sys.stderr)
    if loop_result.storage is not None:
        if loop_result.storage["saved"]:
            print(
                f"[huginn] ケースに保存しました: case={loop_result.storage['case_id']} run={loop_result.storage['run_id']}",
                file=sys.stderr,
            )
        else:
            print(f"[huginn] ケースに保存されませんでした: {loop_result.storage['error']}", file=sys.stderr)
    if loop_result.memory is not None:
        used = loop_result.memory
        print(
            f"[huginn] 記憶: モデルに渡した{len(used['shown'])}件（うち引用{len(used['cited'])}件）、"
            f"条件違いで渡さなかった{len(used['mismatch'])}件、保留{len(used['held'])}件",
            file=sys.stderr,
        )
        for entry in used["held"] + used["mismatch"]:
            print(f"[huginn]   記憶 {entry['memory_id'][:8]}: {'; '.join(entry.get('reasons', []))}", file=sys.stderr)
        if used.get("error"):
            print(f"[huginn] 記憶を照合できませんでした（記憶なしで判断しました）: {used['error']}", file=sys.stderr)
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


def _run_general_ask(question: str) -> int:
    result = general_ask(question, OllamaClient())
    if result["status"] != "answered":
        label = {
            "model_unavailable": "モデルに接続できません",
            "context_overflow": "質問が長すぎて入力の上限に収まりません（短くするか、HUGINN_NUM_CTXを上げてください）",
        }.get(result["status"], "モデルの応答が想定の形式ではありません")
        print(f"[huginn] {label}: {result['error']}", file=sys.stderr)
        return 1
    print("【一般知識】この回答は観測に基づきません。この端末の状態については何も確認していません。")
    if result["state_question"]:
        print(
            "\n※ 現在の端末の状態についての質問に見えます。この入口は端末を観測していません（観測していませんので、"
            "状態については答えられません）。実機を調べるには `--live --loop --case <CASE_ID>`、"
            "調べた証拠について尋ねるには `--case-ask <CASE_ID> --question ...` を使ってください。"
        )
    print(f"\n{result['answer']}")
    for caveat in result["caveats"]:
        print(f"\n注意: {caveat}")
    return 0


def _run_judge_findings() -> int:
    try:
        payload = json.loads(sys.stdin.read(config.IMPORT_MAX_BYTES))
        result = triage_judge.judge_findings(payload.get("findings") if isinstance(payload, dict) else None)
    except (OllamaClientError, ContextOverflow, ValueError) as exc:
        print(f"[huginn] 判定できませんでした: {type(exc).__name__}: {str(exc)[:500]}", file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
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
    parser.add_argument("--db", metavar="PATH", help="ケースのデータベースの場所(既定: ~/.local/share/huginn/huginn.db)")
    parser.add_argument("--case", metavar="CASE_ID", help="--loopの実行をこのケースに保存・再開する / --case-importの取り込み先")
    parser.add_argument("--case-new", metavar="OBJECTIVE", help="調査の目的を指定してケースを作る(IDを出力)")
    parser.add_argument("--scope", metavar="JSON", help="--case-newの対象範囲(JSONオブジェクト)")
    parser.add_argument("--case-list", action="store_true", help="ケースの一覧を表示する")
    parser.add_argument("--case-show", metavar="CASE_ID", help="ケースを日本語で表示する(モデル不要)")
    parser.add_argument("--case-export", metavar="CASE_ID", help="ケースをJSONで出力する")
    parser.add_argument("--case-import", metavar="FILE", help="観測JSONを証拠として取り込む(--caseが必要。モデル不要)")
    parser.add_argument("--case-import-nmap", metavar="FILE", help="保存済みのNmap XML(-oX)を証拠として取り込む(--caseが必要。実行はしない)")
    parser.add_argument("--ask", metavar="TEXT", help="ケースなしの一般相談(一般知識で回答。観測せず、DBに触れない)")
    parser.add_argument("--case-ask", metavar="CASE_ID", help="ケースの証拠について質問する(--questionが必要。回答は証拠の参照つき)")
    parser.add_argument("--question", metavar="TEXT", help="--case-askの質問")
    parser.add_argument("--case-delete", metavar="CASE_ID", help="ケースと配下の証拠・主張を削除する")
    parser.add_argument("--purge-expired", action="store_true", help="保持期間を過ぎた証拠を削除する")
    parser.add_argument("--case-feedback", metavar="CASE_ID",
                        help="主張を訂正・確認する(--claim と --type が必要。--yes が無ければ内容を表示するだけ)")
    parser.add_argument("--claim", metavar="REF", help="--case-feedbackの対象の主張(--case-showのC番号、例: C3)")
    parser.add_argument("--type", choices=["correct", "confirm", "false_positive", "unresolved"],
                        help="correct=訂正 / confirm=確認 / false_positive=誤検知 / unresolved=未解決(記憶は作らない)")
    parser.add_argument("--statement", metavar="TEXT", help="訂正・確認の内容(利用者の結論)")
    parser.add_argument("--verdict", choices=["benign", "suspicious", "malicious", "needs_investigation"],
                        help="対象についての判定(false_positiveの既定はbenign)")
    parser.add_argument("--target-pid", type=int, metavar="PID", help="訂正の対象: このケースで調べたプロセス")
    parser.add_argument("--target-listen", metavar="PORT[/PROTO]", help="訂正の対象: 待受(例: 8000/tcp)")
    parser.add_argument("--target-peer", metavar="ADDR:PORT", help="訂正の対象: 外部への発信の宛先")
    parser.add_argument("--yes", action="store_true", help="--case-feedbackの内容を確認済みとして保存する")
    parser.add_argument("--memory-list", action="store_true", help="記憶(利用者の訂正から作った結論)の一覧")
    parser.add_argument("--memory-show", metavar="ID", help="記憶の全ての版と履歴を表示する")
    parser.add_argument("--memory-disable", metavar="ID", help="記憶を無効化する(今後の判断に使わない)")
    parser.add_argument("--memory-enable", metavar="ID", help="無効化した記憶を有効に戻す")
    parser.add_argument("--memory-reconfirm", metavar="ID", help="記憶が今も正しいと確認し、期限を延ばす")
    parser.add_argument("--memory-delete", metavar="ID", help="記憶を全ての版ごと削除する")
    parser.add_argument("--judge-findings", action="store_true",
                        help="標準入力のJSON({\"findings\": [...]})を判定し、JSONで返す(他の検知ツール用。実行・保存はしない)")
    parser.add_argument("--no-memory", action="store_true", help="--loopで記憶を照合しない(記憶なしの比較用)")
    args = parser.parse_args()

    if args.db:
        config.DB_PATH = args.db
    if args.ask:
        return _run_general_ask(args.ask)
    if args.judge_findings:
        return _run_judge_findings()
    case_exit = cases_cli.run_case_command(args, client_factory=lambda: OllamaClient())
    if case_exit is not None:
        return case_exit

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
        return _run_loop(args.live, args.case, use_memory=not args.no_memory)

    return _run_analysis(args.live)


if __name__ == "__main__":
    raise SystemExit(main())
