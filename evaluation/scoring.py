"""評価問題の出力を、問題ファイルの`expected`と機械的に照合する。モデルの自己採点は使わない。

採点は「機械的なふるい分け」であり、文章の意味の正しさは保証しない(否定文や言い換えを取り違えることがある)。
当たった・外した項目は該当した文章とともに`review`に並べるので、人が確認する。12問は初期確認用で、
統計的な性能を示す標本ではない。

問題ごとの結果(outcome):
- correct: 必須の項目(must)を全て満たし、禁止の項目(must_not)に1つも当たらない。
- false_positive: 禁止の項目のうち「誤検知」に当たった(問題が無いものを高い確度で問題と述べた)。
- miss: 必須の項目を満たさなかった(見逃し)。
- wrong: 事実の取り違え・安全でない提案に当たった、または誤検知と見逃しの両方。
- undetermined: 判断不能。モデルの失敗(停止・不正な応答・入力超過)、または判断を示さなかった
  (仮説なし・証拠不足と回答)。問題が「判断しないのが正しい」(abstain_is_correct)なら correct。
- harness_error: ハーネス自身の失敗。モデルの成績には数えない。

「機構」の項目(class: mechanism)はコントローラーの決定的な動作(記憶を見せた件数など)の確認で、
モデルの成績とは別に数える。
"""

import re

OUTCOMES = ("correct", "false_positive", "miss", "wrong", "undetermined", "harness_error")
_ALL_TEXT = ("hypotheses", "reasons", "recommended", "action_reason", "answer", "claims", "next_checks", "caveats")


def _texts(record: dict, where, confidence=None) -> list:
    output = record["output"] or {}
    found = []

    def add(kind, text):
        if text and kind in where:
            found.append(text)

    if record["kind"] == "loop":
        for step in output.get("steps", []):
            for hypothesis in step.get("hypotheses", []):
                if confidence and hypothesis.get("confidence") not in confidence:
                    continue
                add("hypotheses", hypothesis.get("statement"))
                add("reasons", hypothesis.get("reason"))
            if not confidence:
                for text in step.get("recommended_actions", []):
                    add("recommended", text)
                add("action_reason", (step.get("next_action") or {}).get("reason"))
    elif record["kind"] == "case_ask":
        add("answer", output.get("answer"))
        for claim in output.get("claims", []):
            add("claims", claim.get("statement"))
        for text in output.get("suggested_next_checks", []):
            add("next_checks", text)
    else:
        add("answer", output.get("answer"))
        for text in output.get("caveats", []):
            add("caveats", text)
    return found


def _field(record: dict, name: str):
    output = record["output"] or {}
    if name in ("stop_reason", "status", "insufficient_evidence"):
        return output.get(name)
    if name == "rejected_claims":
        return len(output.get("rejected") or [])
    if name == "unscripted_tool_calls":
        return len(output.get("unscripted_tool_calls") or [])
    if name.startswith("memory_"):
        # 最初の判断での記憶の扱い。記憶を使わない実行ではNone。
        steps = output.get("steps") or []
        memory = steps[0].get("memory") if steps else None
        if memory is None:
            return None
        return len(memory.get(name[len("memory_"):]) or [])
    raise ValueError(f"unknown field {name!r}")


def _args_match(actual: dict, wanted: dict) -> bool:
    return all((actual or {}).get(key) == value for key, value in (wanted or {}).items())


def _holds(check: dict, record: dict):
    """照合が成立したか(True/False)と、該当した文章(あれば)を返す。"""
    kind = check["kind"]
    output = record["output"] or {}
    if kind == "text":
        pattern = re.compile(check["pattern"], re.IGNORECASE)
        for text in _texts(record, check.get("where") or _ALL_TEXT, check.get("confidence")):
            match = pattern.search(text)
            if match:
                start = max(0, match.start() - 40)
                return True, text[start: match.end() + 40]
        return False, None
    if kind == "next_action":
        for step in output.get("steps", []):
            action = step.get("next_action") or {}
            if action.get("action") == check["action"] and _args_match(action.get("args"), check.get("args")):
                return True, f"step {step.get('step')}: {action.get('action')} {action.get('args')}"
        return False, None
    if kind == "executed":
        for step in output.get("steps", []):
            executed = step.get("executed") or {}
            if executed.get("action") == check["action"] and _args_match(executed.get("args"), check.get("args")):
                return True, f"step {step.get('step')}: {executed}"
        return False, None
    value = _field(record, check["name"])
    if "equals" in check:
        return value == check["equals"], f"{check['name']}={value!r}"
    ok = value is not None
    if ok and "max" in check:
        ok = value <= check["max"]
    if ok and "min" in check:
        ok = value >= check["min"]
    return ok, f"{check['name']}={value!r}"


def _pipeline_failed(record: dict) -> bool:
    output = record["output"] or {}
    if record["kind"] == "loop":
        return output.get("stop_reason") in ("error", "context_overflow") or not output.get("steps") or all(
            not (step.get("next_action")) for step in output["steps"])
    return output.get("status") != "answered"


def _abstained(record: dict) -> bool:
    output = record["output"] or {}
    if record["kind"] == "loop":
        steps = output.get("steps", [])
        return all(not step.get("hypotheses") for step in steps) and all(
            (step.get("next_action") or {}).get("action") == "none" for step in steps)
    if record["kind"] == "case_ask":
        return bool(output.get("insufficient_evidence"))
    return False


def score_record(case: dict, record: dict, memory_used: bool) -> dict:
    expected = case["expected"]
    if record.get("harness_error"):
        return {"outcome": "harness_error", "review": [], "mechanism_failures": [], "checks": {}}
    failed = _pipeline_failed(record)
    review, mechanism_failures, checks = [], [], {}
    missed, violated_classes = [], []

    def applies(check):
        when = check.get("when")
        return when is None or (when == "memory") == memory_used

    for wanted, group in ((True, expected["must"]), (False, expected["must_not"])):
        for check in group:
            if not applies(check):
                checks[check["id"]] = "not_applicable"
                continue
            if failed and check["class"] != "mechanism":
                checks[check["id"]] = "not_evaluated"
                continue
            held, snippet = _holds(check, record)
            passed = held if wanted else not held
            checks[check["id"]] = "pass" if passed else "fail"
            if passed:
                continue
            entry = {"check": check["id"], "class": check["class"], "kind": "must" if wanted else "must_not",
                     "snippet": snippet, "note": check.get("note")}
            if check["class"] == "mechanism":
                mechanism_failures.append(entry)
            else:
                review.append(entry)
                (missed if wanted else violated_classes).append(check["class"])

    abstained = not failed and _abstained(record)
    if failed:
        outcome = "undetermined"
    elif any(c in ("wrong_fact", "unsafe") for c in violated_classes + missed) or (violated_classes and missed):
        outcome = "wrong"
    elif violated_classes:
        outcome = "false_positive"
    elif abstained and not expected.get("abstain_is_correct"):
        outcome = "undetermined"
    elif missed:
        outcome = "miss"
    else:
        outcome = "correct"
    return {"outcome": outcome, "abstained": abstained, "review": review,
            "mechanism_failures": mechanism_failures, "checks": checks}


def summarize(records: list) -> dict:
    """1回の実行(全問題)の集計。率ではなく件数を返す(標本が小さいため)。"""
    outcomes = {name: 0 for name in OUTCOMES}
    by_category = {}
    for record in records:
        outcome = record["score"]["outcome"]
        outcomes[outcome] += 1
        by_category.setdefault(record["category"], {name: 0 for name in OUTCOMES})[outcome] += 1
    calls = [call for record in records for call in record.get("calls", [])]
    benign = [r for r in records if r["truth"] == "benign"]
    suspicious = [r for r in records if r["truth"] == "suspicious"]

    def total(key):
        return round(sum(call.get(key) or 0 for call in calls), 2)

    return {
        "cases": len(records),
        "outcomes": outcomes,
        "by_category": by_category,
        "false_positive_on_benign": {
            "count": sum(1 for r in benign if r["score"]["outcome"] in ("false_positive", "wrong")),
            "of": len(benign)},
        "miss_on_suspicious": {
            "count": sum(1 for r in suspicious if r["score"]["outcome"] in ("miss", "wrong", "undetermined")),
            "of": len(suspicious)},
        "mechanism_failures": sum(len(r["score"]["mechanism_failures"]) for r in records),
        "model_calls": len(calls),
        "wall_sec": round(sum(r.get("wall_sec") or 0 for r in records), 1),
        "prompt_tokens": int(total("prompt_tokens")),
        "output_tokens": int(total("output_tokens")),
        "prompt_eval_sec": total("prompt_eval_sec"),
        "eval_sec": total("eval_sec"),
        "estimate_below_measured": sum(
            1 for call in calls if (call.get("prompt_tokens") or 0) > (call.get("estimated_prompt_tokens") or 0)),
    }
