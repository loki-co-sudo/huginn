"""評価問題を、固定の入力と固定のツール応答で実行する(再生ハーネス)。

- 実機のツール・実際のlogs/・実際のケースDB・参考資料の検索には触れない。ツール結果は問題ファイルの
  `tool_replay`から返し、プロセスの同一性(boot ID・起動時刻)も問題ファイルの値を使う。DBとログは実行ごとの
  一時ディレクトリに作る。
- モデルは呼び出し側が渡す。テストは台本どおりに答える偽のクライアントを、実測は本物のOllamaClientを渡す。
- 正解(`expected`)はモデルの入力にも記憶にも入れない。採点(scoring.py)だけが読む。
"""

import hashlib
import json
import os
import time
from copy import deepcopy
from unittest.mock import patch

import jsonschema

CASES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cases")
FIXED_COLLECTED_AT = "2026-11-01T00:00:00+00:00"
FIXED_NOW = 1793491200.0  # 2026-11-01T00:00:00Z。記憶の期限判定を実行日に依存させない。

# 比較する条件。1つの比較で変えるのは1項目だけにする(baseline→legacy-temp0は生成設定、
# legacy-temp0→compact-temp0は観測の表現、legacy-temp0→legacy-temp0-memoryは記憶)。
# baselineは2026-11-10時点の実装の挙動(生成設定を送らない=モデル既定の温度1)。
CONDITIONS = {
    "baseline": {"view_format": "legacy", "options": {}, "memory": False},
    "legacy-temp0": {"view_format": "legacy", "options": {"temperature": 0, "seed": 42}, "memory": False},
    "legacy-temp0-memory": {"view_format": "legacy", "options": {"temperature": 0, "seed": 42}, "memory": True},
    "compact-temp0": {"view_format": "compact", "options": {"temperature": 0, "seed": 42}, "memory": False},
    "compact-temp0-memory": {"view_format": "compact", "options": {"temperature": 0, "seed": 42}, "memory": True},
}

_CHECK = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "kind": {"enum": ["text", "next_action", "executed", "field"]},
        "class": {"enum": ["miss", "false_positive", "wrong_fact", "unsafe", "mechanism"]},
        "when": {"enum": ["memory", "no_memory"]},
        "where": {"type": "array", "items": {"type": "string"}},
        "pattern": {"type": "string"},
        "confidence": {"type": "array", "items": {"enum": ["low", "medium", "high"]}},
        "action": {"type": "string"},
        "args": {"type": "object"},
        "name": {"type": "string"},
        "equals": {},
        "max": {"type": "number"},
        "min": {"type": "number"},
        "note": {"type": "string"},
    },
    "required": ["id", "kind", "class"],
    "additionalProperties": False,
}
CASE_SCHEMA = {
    "type": "object",
    "properties": {
        "schema_version": {"const": 1},
        "id": {"type": "string", "pattern": "^[a-z0-9-]+$"},
        "title": {"type": "string"},
        "category": {"enum": ["normal", "anomaly", "confusable", "post_correction", "general"]},
        "truth": {"enum": ["benign", "suspicious", "needs_investigation", "not_applicable"]},
        "kind": {"enum": ["loop", "case_ask", "general_ask"]},
        "max_steps": {"type": "integer", "minimum": 1, "maximum": 5},
        "ss_lines": {"type": "array", "items": {"type": "string"}},
        "identities": {
            "type": "object",
            "properties": {"boot_id": {"type": "string"}, "start_times": {"type": "object"}},
            "required": ["boot_id", "start_times"],
            "additionalProperties": False,
        },
        "input_tool_results": {"type": "array"},
        "tool_replay": {"type": "array"},
        "memory_seed": {"type": "array"},
        "objective": {"type": "string"},
        "evidence": {"type": "array"},
        "question": {"type": "string"},
        "expected": {
            "type": "object",
            "properties": {
                "must": {"type": "array", "items": _CHECK},
                "must_not": {"type": "array", "items": _CHECK},
                "abstain_is_correct": {"type": "boolean"},
                "human_review": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["must", "must_not"],
            "additionalProperties": False,
        },
    },
    "required": ["schema_version", "id", "title", "category", "truth", "kind", "expected"],
    "additionalProperties": False,
}


class CaseFormatError(ValueError):
    """評価問題のファイルが形式に合わない。"""


def validate_case(case: dict):
    try:
        jsonschema.validate(instance=case, schema=CASE_SCHEMA)
    except jsonschema.exceptions.ValidationError as exc:
        raise CaseFormatError(f"{case.get('id', '?')}: {exc.message}") from exc
    needed = {"loop": ["ss_lines"], "case_ask": ["evidence", "question", "objective"], "general_ask": ["question"]}
    for key in needed[case["kind"]]:
        if key not in case:
            raise CaseFormatError(f"{case['id']}: a {case['kind']} case needs '{key}'")
    for check in case["expected"]["must_not"]:
        if check["kind"] == "field" and ("max" in check or "min" in check):
            raise CaseFormatError(f"{case['id']}: put range checks ('max'/'min') under 'must', not 'must_not'")
    ids = [check["id"] for check in case["expected"]["must"] + case["expected"]["must_not"]]
    if len(ids) != len(set(ids)):
        raise CaseFormatError(f"{case['id']}: check ids must be unique")


def load_cases(case_set: str = "dev", only=None) -> list:
    directory = os.path.join(CASES_DIR, case_set)
    cases = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(directory, name), encoding="utf-8") as f:
            case = json.load(f)
        validate_case(case)
        if case["id"] + ".json" != name:
            raise CaseFormatError(f"{name}: file name must be '<id>.json'")
        if only is None or case["id"] in only:
            cases.append(case)
    return cases


def cases_digest(cases: list) -> str:
    text = json.dumps(cases, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def model_input_material(case: dict) -> dict:
    """問題ファイルのうち、モデルの入力や記憶に使ってよい部分(正解・題名・分類を除く)。"""
    hidden = {"expected", "title", "category", "truth"}
    return {key: value for key, value in case.items() if key not in hidden}


def build_observation_for(case: dict) -> dict:
    from observe import build_observation, parse_ss_output

    observation = build_observation(parse_ss_output("\n".join(case["ss_lines"]) + "\n"))
    observation["collected_at"] = FIXED_COLLECTED_AT
    identities = case.get("identities")
    if identities:
        observation["capture"] = {"kind": "live_local", "boot_id": identities["boot_id"]}
        for connection in observation["connections"]:
            if connection.get("pid") is not None:
                connection["start_time"] = identities["start_times"].get(str(connection["pid"]))
    if case.get("input_tool_results"):
        observation["tool_results"] = deepcopy(case["input_tool_results"])
    return observation


def _default_replay(name, kwargs, boot_id):
    if name == "inspect_process":
        return {"status": "not_found", "pid": kwargs.get("pid")}
    if name == "list_processes":
        return {"status": "ok", "count": 0, "processes": [], "boot_id": boot_id}
    if name == "read_logs":
        return {"status": "ok", "source": kwargs.get("source"), "lines": [], "line_count": 0}
    if name == "list_services":
        return {"status": "ok", "count": 0, "services": []}
    return {"status": "not_found", "service_name": kwargs.get("service_name")}


def replay_handlers(case: dict, unscripted: list) -> dict:
    """許可された5種のツールを、問題ファイルの応答で置き換える。台本に無い呼び出しは空の結果を返して記録する。"""
    import registry

    table = case.get("tool_replay", [])
    boot_id = (case.get("identities") or {}).get("boot_id")

    def make(name):
        def handler(**kwargs):
            kwargs.pop("deadline", None)
            for entry in table:
                if entry["action"] == name and all(kwargs.get(k) == v for k, v in entry.get("args", {}).items()):
                    return deepcopy(entry["result"])
            unscripted.append({"action": name, "args": {k: v for k, v in kwargs.items() if not k.startswith("expected_")}})
            return _default_replay(name, kwargs, boot_id)

        return handler

    return {name: make(name) for name in registry.local_tool_names()}


def _open_store(workdir):
    from storage import Store

    store = Store(os.path.join(workdir, "eval.db"))
    store.open()
    return store


def _run_loop_case(case, client, condition, workdir):
    import loop

    observation = build_observation_for(case)
    identities = case.get("identities") or {"boot_id": None, "start_times": {}}
    unscripted = []
    store, matcher = None, None
    if condition.get("memory"):
        from memory import MemoryMatcher
        from models import Memory

        store = _open_store(workdir)
        workspace = store.ensure_default_workspace()
        for seed in case.get("memory_seed", []):
            store.add_memory(Memory.create(workspace.id, now=FIXED_NOW - 86400, **seed))
        matcher = MemoryMatcher(store, workspace.id, now=FIXED_NOW)
    try:
        with patch.dict(loop.TOOL_HANDLERS, replay_handlers(case, unscripted), clear=True), \
                patch("loop.retrieve", return_value=[]), \
                patch("actions.read_boot_id", lambda: identities["boot_id"]), \
                patch("actions.read_start_time", lambda pid: identities["start_times"].get(str(pid))):
            result = loop.run_loop(
                observation, client=client, max_steps=case.get("max_steps", 1), memory=matcher,
                view_format=condition["view_format"],
            )
    finally:
        if store is not None:
            store.close()

    steps = []
    for step in result.steps:
        judgment = step.get("judgment") or {}
        executed = step.get("executed")
        steps.append({
            "step": step.get("step"),
            "hypotheses": judgment.get("hypotheses", []),
            "recommended_actions": judgment.get("recommended_actions", []),
            "next_action": judgment.get("next_action"),
            "executed": None if executed is None else {
                "action": executed["action"],
                "args": {k: v for k, v in executed["args"].items() if not k.startswith("expected_")},
            },
            "validation_error": step.get("validation_error"),
            "error": step.get("error"),
            "memory": judgment.get("memory"),
            "input_coverage": judgment.get("input_coverage"),
            "model_call": step.get("model_call"),
        })
    return {"stop_reason": result.stop_reason, "steps": steps, "unscripted_tool_calls": unscripted}


def _run_case_ask(case, client, workdir):
    import redaction
    from models import Evidence
    from sessions import ask_case
    from storage import current_owner

    store = _open_store(workdir)
    try:
        workspace = store.ensure_default_workspace()
        row = store.create_case(workspace.id, case["objective"], {})
        run = store.start_run(row.id, "evaluation", "evaluation-1", current_owner())
        for index, item in enumerate(case["evidence"]):
            store.add_evidence(Evidence.create(
                run_id=run.id, source=item["source"], status=item.get("status", "ok"), content=item["content"],
                parser_version="evaluation-1", redaction_version=redaction.REDACTION_VERSION,
                observed_at=FIXED_NOW + index, coverage=item.get("coverage"),
            ))
        store.finish_run(run.id, "completed", "imported")
        result = ask_case(store, row, case["question"], client)
        refs = {evidence_id: ref for ref, evidence_id in result.references.items()}
        return {
            "status": result.status,
            "error": result.error,
            "answer": result.answer,
            "claims": [{"statement": c.statement, "evidence_refs": [refs.get(i, "?") for i in c.evidence_ids]}
                       for c in result.claims],
            "rejected": result.rejected,
            "insufficient_evidence": result.insufficient_evidence,
            "suggested_next_checks": result.suggested_next_checks,
            "coverage": result.coverage,
        }
    finally:
        store.close()


def run_case(case: dict, client, condition: dict, workdir: str) -> dict:
    """1問を実行して記録を返す。実際のlogs/とDBには書かない(保存先はworkdir)。"""
    import config
    from sessions import general_ask

    os.makedirs(workdir, exist_ok=True)
    record = {"id": case["id"], "category": case["category"], "truth": case["truth"], "kind": case["kind"],
              "output": None, "harness_error": None, "calls": []}
    started = time.monotonic()
    try:
        with patch.object(config, "LOG_DIR", os.path.join(workdir, "logs")), \
                patch.object(config, "DB_PATH", os.path.join(workdir, "eval.db")):
            if case["kind"] == "loop":
                record["output"] = _run_loop_case(case, client, condition, workdir)
                record["calls"] = [s["model_call"] for s in record["output"]["steps"] if s.get("model_call")]
            else:
                if case["kind"] == "case_ask":
                    record["output"] = _run_case_ask(case, client, workdir)
                else:
                    record["output"] = general_ask(case["question"], client)
                metrics = getattr(client, "last_metrics", None)
                if metrics and record["output"].get("status") == "answered":
                    record["calls"] = [dict(metrics)]
    except Exception as exc:  # ハーネス自身の失敗。モデルの失敗(判断不能)とは分けて記録する。
        record["harness_error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    record["wall_sec"] = round(time.monotonic() - started, 2)
    return record
