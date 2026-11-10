"""R1: ケースを「事実・該当なし・取得失敗・仮説・確認済み・未確認の操作・次の確認・証拠」に分けて日本語で表示する。

モデルなしで読める。取得失敗と「該当なし」(観測は成功して対象が無かった)を混ぜず、中断した実行や結果不明の
操作を成功と表示しない。仮説は常に「未確認」で、確認済みの結論とは別の節に置く。
"""

from datetime import datetime

_STATUS_LABEL = {
    "unavailable": "取得できなかった",
    "permission_denied": "権限不足",
    "timeout": "時間切れ",
    "error": "エラー",
}
_ORIGIN_LABEL = {"model": "モデル", "user": "利用者", "system": "システム"}
_OPEN_ACTION = ("started", "proposed", "validated", "unknown")
_FEEDBACK_LABEL = {"correct": "訂正", "confirm": "確認", "false_positive": "誤検知", "unresolved": "未解決"}
_DECISION_LABEL = {"applicable": "適用可", "mismatch": "条件違い（適用しない）", "hold": "保留（適用しない）"}


def _time(ts) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else "-"


def _short(identifier) -> str:
    return (identifier or "")[:8]


def _nmap_summary(evidence, content) -> str:
    if evidence.source == "nmap_scan":
        parts = [f"nmap {content.get('scanner_version')}", f"終了={content.get('exit')}",
                 f"稼働{content.get('hosts_up')}/{content.get('hosts_total')}台"]
        if not content.get("complete"):
            parts.append("完了の印(runstats)が無い")
        if content.get("errormsg"):
            parts.append(f"エラー: {content['errormsg']}")
        return ", ".join(parts)
    ports = []
    for port in content.get("ports", []):
        if port.get("state") != "open":
            continue
        service = port.get("service") or {}
        label = service.get("name") or "?"
        label += "(推定)" if service.get("estimated") else "(検出)"
        ports.append(f"{port.get('port')}/{port.get('protocol')} {label}")
    text = f"{content.get('address')} {content.get('state')}"
    if ports:
        text += "、開放: " + ", ".join(ports)
    return text + "（サービス名はツールの報告で、開放ポートは脆弱性の判定ではない）"


def _summary(evidence) -> str:
    content = evidence.content if isinstance(evidence.content, dict) else {}
    if evidence.source in ("nmap_scan", "nmap_host"):
        base = _nmap_summary(evidence, content)
        if evidence.coverage.get("truncated"):
            base += "、一部のみ（スキャンが完了していない可能性）"
        return base
    parts = []
    for key in ("pid", "comm", "service_name", "source", "command", "line_count", "count", "total_count"):
        if key in content:
            parts.append(f"{key}={content[key]}")
    raw = content.get("status")
    if raw and raw != "ok":
        parts.append(f"status={raw}")
    if evidence.coverage.get("truncated"):
        parts.append(f"一部のみ（省略{evidence.coverage.get('omitted_count', 0)}件）")
    return ", ".join(parts) or "（内容は証拠一覧を参照）"


def _line(evidence) -> str:
    return f"- 証拠 {_short(evidence.id)} {evidence.source}: {_summary(evidence)}（{_time(evidence.observed_at)}）"


def render_case(store, case_id: str) -> str:
    case = store.get_case(case_id)
    if case is None:
        raise KeyError(case_id)
    runs = store.list_runs(case_id)
    evidence = store.list_evidence(case_id=case_id)
    claims = store.list_claims(case_id)
    actions = store.executed_actions(case_id)

    facts = [e for e in evidence if e.status == "ok" and e.coverage.get("found", True)]
    not_found = [e for e in evidence if e.status == "ok" and not e.coverage.get("found", True)]
    failed = [e for e in evidence if e.status != "ok"]
    unverified = [c for c in claims if c.verification_status == "unverified"]
    confirmed = [c for c in claims if c.verification_status == "confirmed"]
    dropped = [c for c in claims if c.verification_status in ("invalidated", "rejected")]
    open_actions = [a for a in actions if a.status in _OPEN_ACTION]
    interrupted_runs = [r for r in runs if r.status == "interrupted"]
    partial = [e for e in facts if e.coverage.get("truncated")]

    number = {claim.id: f"C{index}" for index, claim in enumerate(claims, 1)}
    feedback = store.list_feedback(case_id)
    memory_uses = store.list_memory_uses(case_id=case_id)

    out = [f"# ケース: {case.objective}", ""]
    out.append(f"ID: {case.id}　状態: {case.status}　作成: {_time(case.created_at)}　実行: {len(runs)}回")
    out.append(f"対象範囲: {case.target_scope or '（指定なし）'}")

    def section(title, lines, note=None):
        out.extend(["", f"## {title}"])
        if note:
            out.append(note)
        out.extend(lines or ["（なし）"])

    section("事実（取得できた観測）", [_line(e) for e in facts],
            "ツールが報告した観測です。ツールの出力をHuginnの確定診断とはみなしません。")
    section("該当なし（観測は成功し、対象が存在しなかった）",
            [f"- 証拠 {_short(e.id)} {e.source}: {_summary(e)}" for e in not_found])
    section("取得できなかったもの（失敗。該当なしとは別）", [
        f"- 証拠 {_short(e.id)} {e.source}: {_STATUS_LABEL.get(e.status, e.status)} — {_summary(e)}" for e in failed
    ])
    section("仮説（未確認）", [
        f"- {number[c.id]} [{_ORIGIN_LABEL.get(c.origin, c.origin)}の仮説・未確認] {c.statement}"
        f"（根拠の証拠: {', '.join(_short(i) for i in c.evidence_ids) or 'なし'}）" for c in unverified
    ])
    section("確認済みの結論",
            [f"- {number[c.id]} [{_ORIGIN_LABEL.get(c.origin, c.origin)}] {c.statement}" for c in confirmed])
    section("失効・却下された主張", [
        f"- {number[c.id]} ({'失効' if c.verification_status == 'invalidated' else '却下'}) {c.statement}"
        for c in dropped
    ])
    section("訂正・確認の履歴（利用者の入力。観測ではありません）", [
        f"- [{_time(f.created_at)}] {_FEEDBACK_LABEL.get(f.type, f.type)}: {number.get(f.claim_id, '(削除済みの主張)')}"
        + (f" → {f.statement}" if f.statement else "")
        + (f"（記憶 {_short(f.memory_id)} 版{f.memory_revision}）" if f.memory_id else "")
        for f in feedback
    ])
    section("この調査で照合した記憶（記憶は証拠ではありません）", [
        f"- 記憶 {_short(u['memory_id'])} 版{u['revision']}: {_DECISION_LABEL.get(u['decision'], u['decision'])}"
        + ("、モデルに渡した" if u["shown"] else "、モデルには渡していない")
        + ("、回答で引用された" if u["cited"] else "")
        + (f"（{'; '.join(u['reasons'])}）" if u["reasons"] else "")
        + f"　実行 {_short(u['run_id'])}"
        for u in memory_uses
    ])

    unknown_lines = [
        f"- 操作 {a.tool} {a.canonical_args}: 結果不明（{a.status}）。再実行していません。実行 {_short(a.run_id)}"
        for a in open_actions
    ] + [
        f"- 実行 {_short(r.id)}: 中断された実行（{_time(r.started_at)}開始、理由: {r.stop_reason or '-'}）"
        for r in interrupted_runs
    ]
    section("未確認・結果不明の操作", unknown_lines)

    checks = []
    if unverified:
        checks.append(f"- 未確認の仮説が{len(unverified)}件あります。根拠の証拠を確認し、利用者が確認済み・却下を判断してください"
                      "（`--case-feedback <ケースID> --claim C番号 --type ...`）。")
    if open_actions or interrupted_runs:
        checks.append("- 結果不明の操作があります。状態を実機で確認してから、必要なら手動で再度調査してください（自動では再実行しません）。")
    if partial:
        checks.append(f"- 一部のみ取得できた証拠が{len(partial)}件あります。省略された範囲は未確認です。")
    if failed:
        checks.append(f"- 取得できなかった項目が{len(failed)}件あります。原因（権限・コマンド・時間）を解消して再取得してください。")
    section("次の確認（状態から機械的に導いた項目。モデルの提案ではありません）", checks)

    evidence_ids = {e.id for e in evidence}
    conversation = []
    for message in store.list_messages(case_id):
        who = "利用者" if message.role == "user" else "Huginn（モデル。証拠ではない）"
        line = f"- [{who} {_time(message.created_at)}] {message.content}"
        if message.role == "assistant":
            refs = [(_short(i) if i in evidence_ids else f"{_short(i)}(削除済み)") for i in message.referenced_ids]
            line += f"\n    根拠の証拠: {', '.join(refs) if refs else 'なし'}"
            rejected = message.meta.get("rejected_claims", 0)
            if rejected:
                line += f"\n    根拠が不適切で採用しなかった主張: {rejected}件"
            if message.meta.get("insufficient_evidence"):
                line += "\n    証拠が不足していると回答"
            for check in message.meta.get("suggested_next_checks", []):
                line += f"\n    次の確認案: {check}"
        conversation.append(line)
    section("会話", conversation)

    section("証拠一覧", [
        f"- {_short(e.id)}　{e.source}　{e.status}　{_time(e.observed_at)}　hash:{e.content_hash[:8]}　マスク:{e.redaction_version}"
        for e in evidence
    ])
    return "\n".join(out) + "\n"
