"""R1: ケース操作のコマンド(作成・一覧・表示・出力・取り込み・削除・期限切れの削除)。モデルは使わない。"""

import json
import sys

import config
import redaction
from adapters.nmap_xml import NmapXmlAdapter
from feedback import FeedbackError, commit_feedback, plan_feedback
from sessions import ask_case
from importer import ObservationImportError, import_artifact_file, import_observation, load_observation_file
from models import SCHEMA_VERSION
from reporting import _time, render_case
from storage import Store, StorageError


def _fail(message: str) -> int:
    print(f"[huginn] {message}", file=sys.stderr)
    return 2


def _require_case(store, case_id):
    case = store.get_case(case_id)
    if case is None:
        print(f"[huginn] ケースが見つかりません: {case_id}", file=sys.stderr)
    return case


def open_store(path: str = None) -> Store:
    store = Store(path)
    store.open()
    return store


def new_case(store, objective: str, target_scope: dict = None) -> int:
    # 利用者が入力した文章にも秘密が入り得るため、保存前にマスクする。
    objective, _ = redaction.redact_untrusted(objective)
    workspace = store.ensure_default_workspace()
    case = store.create_case(workspace.id, objective, target_scope or {})
    print(case.id)
    return 0


def list_cases(store) -> int:
    cases = store.list_cases()
    if not cases:
        print("（ケースはありません）")
    for case in cases:
        runs = len(store.list_runs(case.id))
        print(f"{case.id}  {case.status}  実行{runs}回  {case.objective}")
    return 0


def show_case(store, case_id: str) -> int:
    if _require_case(store, case_id) is None:
        return 2
    print(render_case(store, case_id), end="")
    return 0


def export_case(store, case_id: str) -> int:
    case = _require_case(store, case_id)
    if case is None:
        return 2
    runs = store.list_runs(case_id)
    document = {
        "schema_version": SCHEMA_VERSION,
        "case": case.to_dict(),
        "runs": [r.to_dict() for r in runs],
        "evidence": [e.to_dict() for e in store.list_evidence(case_id=case_id)],
        "actions": [a.to_dict() for a in store.executed_actions(case_id)],
        "claims": [c.to_dict() for c in store.list_claims(case_id)],
    }
    print(json.dumps(document, ensure_ascii=False, indent=2))
    return 0


def import_file(store, case_id: str, path: str) -> int:
    case = _require_case(store, case_id)
    if case is None:
        return 2
    try:
        evidence, created = import_observation(store, case, load_observation_file(path))
    except ObservationImportError as exc:
        return _fail(f"取り込めません: {exc}")
    if created:
        print(f"取り込みました: 証拠 {evidence.id[:8]}（マスク {evidence.redaction_version}）")
    else:
        print(f"重複のため取り込みませんでした: 既存の証拠 {evidence.id[:8]}")
    return 0


def import_nmap(store, case_id: str, path: str) -> int:
    case = _require_case(store, case_id)
    if case is None:
        return 2
    try:
        evidence, created = import_artifact_file(store, case, NmapXmlAdapter(), path)
    except ObservationImportError as exc:
        return _fail(f"取り込めません: {exc}")
    if created:
        incomplete = any(e.coverage.get("truncated") for e in evidence)
        note = "（スキャンが完了していない可能性があり、一部のみとして保存）" if incomplete else ""
        print(f"取り込みました: Nmapの証拠{len(evidence)}件{note}")
    else:
        print(f"重複のため取り込みませんでした: 既存の証拠{len(evidence)}件")
    return 0


def ask(store, case_id: str, question: str, client) -> int:
    case = _require_case(store, case_id)
    if case is None:
        return 2
    result = ask_case(store, case, question, client)
    if result.status != "answered":
        messages = {
            "model_unavailable": "モデルに接続できません",
            "invalid_response": "モデルの応答が想定の形式ではありません",
            "context_overflow": "ケースの内容が入力の上限に収まりません（HUGINN_NUM_CTXを上げるか、証拠を減らしてください）",
        }
        print(f"[huginn] {messages.get(result.status, result.status)}: {result.error}", file=sys.stderr)
        print("[huginn] 質問は保存しました（回答は作っていません）", file=sys.stderr)
        return 1
    print(result.answer)
    if result.insufficient_evidence:
        print("\n※ 証拠だけでは質問に答えきれないと回答しています。")
    ids = {v: k for k, v in result.references.items()}
    for claim in result.claims:
        refs = ", ".join(f"{ids.get(i, '?')}（証拠 {i[:8]}）" for i in claim.evidence_ids)
        print(f"\n- [モデルの仮説・未確認] {claim.statement}\n  根拠: {refs}")
    if result.rejected:
        print(f"\n根拠が不適切で採用しなかった主張: {len(result.rejected)}件")
        for item in result.rejected:
            print(f"  - {item['statement']}（{item['reason']}）")
    for check in result.suggested_next_checks:
        print(f"\n次の確認案: {check}")
    if result.coverage.get("trimmed"):
        c = result.coverage
        print(f"\n[入力の予算に収めるため省いたもの: 履歴{c['history_dropped']}件、過去の主張{c['claims_dropped']}件、"
              f"証拠{c['evidence_dropped']}件]", file=sys.stderr)
    return 0


def delete_case(store, case_id: str) -> int:
    if _require_case(store, case_id) is None:
        return 2
    store.delete_case(case_id)
    print(f"削除しました: {case_id}（会話・証拠・主張を削除。監査には内容を含まない削除記録だけを残します）")
    return 0


def purge_expired(store) -> int:
    store.purge_expired()
    counts = store.last_purge
    print(f"保持期間を過ぎた証拠を{counts['evidence']}件、会話を{counts['messages']}件削除しました")
    return 0


def give_feedback(store, args) -> int:
    """主張への訂正・確認。--yesが無ければ、保存する内容を表示するだけで保存しない。"""
    case = _require_case(store, args.case_feedback)
    if case is None:
        return 2
    spec = {}
    if args.target_pid is not None:
        spec["pid"] = args.target_pid
    if args.target_listen:
        spec["listen"] = args.target_listen
    if args.target_peer:
        spec["peer"] = args.target_peer
    if len(spec) > 1:
        return _fail("対象は --target-pid / --target-listen / --target-peer のどれか1つで指定してください")
    try:
        plan = plan_feedback(store, case, args.claim, args.type, args.statement, args.verdict, spec)
    except FeedbackError as exc:
        return _fail(f"訂正を受け付けられません: {exc}")
    for line in plan.preview():
        print(line)
    if not args.yes:
        print("\nまだ保存していません。この内容でよければ、同じコマンドに --yes を付けて実行してください。")
        return 0
    try:
        record, memory = commit_feedback(store, plan)
    except FeedbackError as exc:
        return _fail(f"訂正を保存できません: {exc}")
    print(f"\n保存しました: 訂正 {record.id[:8]}")
    if memory is not None:
        print(f"記憶 {memory.id[:8]} 版{memory.revision} を登録しました"
              "（次回、対象と条件が今回の観測と一致したときだけ使われます。証拠としては扱いません）")
    return 0


_MEMORY_STATUS_LABEL = {"confirmed": "有効", "superseded": "失効（新しい版あり）", "disabled": "無効化", "candidate": "候補"}


def _memory_line(memory, now) -> str:
    state = _MEMORY_STATUS_LABEL.get(memory.status, memory.status)
    if memory.status == "confirmed" and now > memory.valid_until:
        state = "期限切れ（要再確認）"
    key = ", ".join(f"{k}={v}" for k, v in memory.target_key.items())
    conditions = ", ".join(f"{k}={v}" for k, v in memory.conditions.items()) or "なし"
    return (f"{memory.id[:8]} 版{memory.revision}  {state}  [{memory.verdict}]  {memory.target_kind}: {key}  "
            f"条件: {conditions}\n    {memory.statement}\n    最終確認: {_time(memory.last_confirmed_at)}  "
            f"期限: {_time(memory.valid_until)}")


def list_memory(store) -> int:
    import time

    workspace = store.ensure_default_workspace()
    memories = store.list_memories(workspace.id, statuses=("confirmed", "disabled"))
    if not memories:
        print("（記憶はありません）")
    for memory in memories:
        print(_memory_line(memory, time.time()))
    return 0


def _resolve_memory(store, ref):
    memory_id = store.resolve_memory_id(ref)
    if memory_id is None:
        print(f"[huginn] 記憶を1つに決められません: {ref}（IDの先頭8文字以上で指定してください）", file=sys.stderr)
    return memory_id


def show_memory(store, ref) -> int:
    import time

    memory_id = _resolve_memory(store, ref)
    if memory_id is None:
        return 2
    for memory in store.memory_revisions(memory_id):
        print(_memory_line(memory, time.time()))
        available = [i for i in memory.source_evidence_ids if store.get_evidence(i) is not None]
        print(f"    元のケース: {memory.source_case_id or '-'}  元の証拠: {len(available)}/{len(memory.source_evidence_ids)}件が保存中"
              + ("" if len(available) == len(memory.source_evidence_ids) else "（失効した証拠は現在の判断の根拠に使いません）"))
    print("履歴:")
    for event in store.memory_events(memory_id):
        print(f"  {_time(event['created_at'])}  版{event['revision']}  {event['event']}")
    return 0


def change_memory(store, ref, action) -> int:
    memory_id = _resolve_memory(store, ref)
    if memory_id is None:
        return 2
    if action == "disable":
        store.set_memory_status(memory_id, "disabled")
        print(f"無効化しました: {memory_id[:8]}（今後の判断には使いません。--memory-enable で戻せます）")
    elif action == "enable":
        store.set_memory_status(memory_id, "confirmed")
        print(f"有効に戻しました: {memory_id[:8]}")
    elif action == "reconfirm":
        store.reconfirm_memory(memory_id)
        print(f"再確認しました: {memory_id[:8]}（期限を{config.MEMORY_TTL_DAYS}日延長）")
    else:
        store.delete_memory(memory_id)
        print(f"削除しました: {memory_id[:8]}（全ての版を削除。内容を含まない削除記録だけを残します）")
    return 0


_MEMORY_FLAGS = ("memory_show", "memory_disable", "memory_enable", "memory_reconfirm", "memory_delete")


def run_case_command(args, client_factory=None) -> int:
    """case系のフラグがあれば実行して終了コードを返す。無ければNone。"""
    if not (args.case_new or args.case_list or args.case_show or args.case_export
            or args.case_import or args.case_import_nmap or args.case_ask or args.case_delete
            or args.purge_expired or args.case_feedback or args.memory_list
            or any(getattr(args, flag) for flag in _MEMORY_FLAGS)):
        return None
    if args.case_feedback and not (args.claim and args.type):
        return _fail("--case-feedback には --claim と --type が必要です")
    if (args.case_import or args.case_import_nmap) and not args.case:
        return _fail("--case-import / --case-import-nmap には --case CASE_ID が必要です")
    if args.case_ask and not args.question:
        return _fail("--case-ask には --question TEXT が必要です")
    try:
        store = open_store()
    except StorageError as exc:
        return _fail(f"データベースを開けません: {exc}")
    try:
        if args.case_new:
            scope = json.loads(args.scope) if args.scope else {}
            return new_case(store, args.case_new, scope)
        if args.case_list:
            return list_cases(store)
        if args.case_show:
            return show_case(store, args.case_show)
        if args.case_export:
            return export_case(store, args.case_export)
        if args.case_import:
            return import_file(store, args.case, args.case_import)
        if args.case_import_nmap:
            return import_nmap(store, args.case, args.case_import_nmap)
        if args.case_ask:
            return ask(store, args.case_ask, args.question, client_factory())
        if args.case_delete:
            return delete_case(store, args.case_delete)
        if args.case_feedback:
            return give_feedback(store, args)
        if args.memory_list:
            return list_memory(store)
        if args.memory_show:
            return show_memory(store, args.memory_show)
        for flag in _MEMORY_FLAGS[1:]:
            if getattr(args, flag):
                return change_memory(store, getattr(args, flag), flag[len("memory_"):])
        return purge_expired(store)
    except (StorageError, json.JSONDecodeError) as exc:
        return _fail(f"失敗しました: {exc}")
    finally:
        store.close()
