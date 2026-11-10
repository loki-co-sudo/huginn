"""ケースの目的と、前回までの発見を、次の判断の入力(context)に組み立てる。

保存済みの記録からコードが組み立てる(モデルに要約させない)。観測した事実、取得できなかったもの、利用者の結論、
却下された仮説、未確認の仮説、済んだ調査、結果不明の操作を別々の欄に分け、モデルの過去の推測を事実の欄に
入れない。件数と長さに上限を置き、省いた件数を示す。これは証拠ではなく、権限・対象台帳・重複判定には使わない。
"""

from datetime import datetime, timezone

import config
from reporting import _summary

_OPEN_ACTION = ("started", "proposed", "validated", "unknown")
_FAILURE_LABEL = {
    "unavailable": "could not be read",
    "permission_denied": "permission denied",
    "timeout": "timed out",
    "error": "error",
}


def _when(timestamp) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%MZ") if timestamp else "-"


def _clip(text: str) -> str:
    limit = config.PRIOR_FINDINGS_MAX_CHARS
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _newest(items: list, omitted: dict, name: str) -> list:
    """新しいものを上限まで残す。重複する文章は1つにまとめる。"""
    unique = list(dict.fromkeys(reversed(items)))
    kept = unique[: config.PRIOR_FINDINGS_MAX_ITEMS]
    if len(unique) > len(kept):
        omitted[name] = len(unique) - len(kept)
    return kept


def build_case_context(store, case) -> dict:
    """run_loop(context=...)に渡す辞書を返す。前回までの実行が無ければ目的だけ。"""
    context = {"case": {"objective": case.objective}}
    if case.target_scope:
        context["case"]["target_scope"] = case.target_scope

    runs = [run for run in store.list_runs(case.id) if run.status != "running"]
    if not runs:
        return context
    evidence = store.list_evidence(case_id=case.id)
    claims = store.list_claims(case.id)
    actions = store.executed_actions(case.id)
    omitted = {}

    observed, unavailable = [], []
    for item in evidence:
        line = f"{item.source} at {_when(item.observed_at)}: {_summary(item)}"
        if item.status == "ok" and item.coverage.get("found", True):
            observed.append(_clip(line))
        elif item.status == "ok":
            unavailable.append(_clip(f"{item.source} at {_when(item.observed_at)}: target did not exist"))
        else:
            unavailable.append(_clip(f"{item.source} at {_when(item.observed_at)}: "
                                     f"{_FAILURE_LABEL.get(item.status, item.status)}"))

    def statements(predicate):
        return [_clip(claim.statement) for claim in claims if predicate(claim)]

    def action_line(action):
        args = {k: v for k, v in action.canonical_args.items() if not k.startswith("expected_")}
        return _clip(f"{action.tool} {args} at {_when(action.started_at)}")

    last = runs[-1]
    findings = {
        "runs": {"count": len(runs), "last_ended": _when(last.ended_at), "last_stop_reason": last.stop_reason},
        "observed": _newest(observed, omitted, "observed"),
        "unavailable": _newest(unavailable, omitted, "unavailable"),
        "user_conclusions": _newest(
            statements(lambda c: c.origin == "user" and c.verification_status == "confirmed"), omitted,
            "user_conclusions"),
        "rejected_hypotheses": _newest(
            statements(lambda c: c.verification_status == "rejected"), omitted, "rejected_hypotheses"),
        "unverified_hypotheses": _newest(
            statements(lambda c: c.origin == "model" and c.verification_status == "unverified"), omitted,
            "unverified_hypotheses"),
        "completed_checks": _newest(
            [action_line(a) for a in actions if a.status == "succeeded"], omitted, "completed_checks"),
        "open_items": _newest(
            [action_line(a) + " (result unknown; not re-run)" for a in actions if a.status in _OPEN_ACTION],
            omitted, "open_items"),
    }
    if omitted:
        findings["omitted_older_items"] = omitted
    context["prior_findings"] = findings
    return context
