"""R1: ケース操作のコマンド(作成・一覧・表示・出力・取り込み・削除・期限切れの削除)。モデルは使わない。"""

import json
import sys

import redaction
from adapters.nmap_xml import NmapXmlAdapter
from sessions import ask_case
from importer import ObservationImportError, import_artifact_file, import_observation, load_observation_file
from models import SCHEMA_VERSION
from reporting import render_case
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


def run_case_command(args, client_factory=None) -> int:
    """case系のフラグがあれば実行して終了コードを返す。無ければNone。"""
    if not (args.case_new or args.case_list or args.case_show or args.case_export
            or args.case_import or args.case_import_nmap or args.case_ask or args.case_delete
            or args.purge_expired):
        return None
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
        return purge_expired(store)
    except (StorageError, json.JSONDecodeError) as exc:
        return _fail(f"失敗しました: {exc}")
    finally:
        store.close()
