"""Run bounded local investigations with validation history separate from model context."""

import json
import os
import time
from copy import deepcopy
from dataclasses import dataclass, field

import config
from actions import (
    RISK,
    ActionValidationError,
    NoAction,
    inspect_process,
    inspect_service,
    list_processes,
    list_services,
    read_logs,
    validate_next_action,
)
from analysis import AnalysisValidationError, judge
from context_budget import ContextOverflow, fit_observation, prompt_token_budget
from ollama_client import OllamaClient, OllamaClientError
from prompts import JUDGMENT_SYSTEM_PROMPT
from redaction import redact_text, redact_tool_result
from retrieve import retrieve

_clock = time.monotonic

TOOL_HANDLERS = {
    "inspect_process": inspect_process,
    "list_processes": list_processes,
    "read_logs": read_logs,
    "list_services": list_services,
    "inspect_service": inspect_service,
}


def _describe(exc: Exception) -> str:
    return f"{type(exc).__name__}: {str(exc)[:300]}"


@dataclass
class LoopResult:
    observation: dict
    steps: list = field(default_factory=list)
    stop_reason: str = "max_steps"
    final_judgment: dict = None
    evidence: dict = field(default_factory=dict)
    unanalyzed_evidence_ids: list = field(default_factory=list)
    # モデルの入力に一部しか入らなかった証拠ID(入力の予算に収めるために接続一覧の末尾などを省いた場合)。
    partial_evidence_ids: list = field(default_factory=list)
    # recorderを渡したときだけ入る {"saved", "case_id", "run_id", "error"}。saved=Falseなら保存されていない。
    storage: dict = None
    # 残時間不足で開始しなかった操作 {"operation", "remaining_sec", "required_sec"}。stop_reason=="timeout"のときだけ入る。
    skipped_operation: dict = None


def run_loop(
    observation: dict,
    client: OllamaClient = None,
    max_steps: int = None,
    timeout_sec: float = None,
    recorder=None,
    prior_actions=None,
) -> LoopResult:
    client = client or OllamaClient()
    max_steps = config.LOOP_MAX_STEPS if max_steps is None else max_steps
    timeout_sec = config.LOOP_TIMEOUT_SEC if timeout_sec is None else timeout_sec

    observation = deepcopy(observation)
    observation.setdefault("tool_results", [])

    # Validation history is independent of the model context budget.
    validation_observation = deepcopy(observation)

    loop_result = LoopResult(observation=observation)
    # prior_actions: 再開時に過去の実行で記録済みの操作(結果不明のものを含む)。重複拒否にだけ使い、
    # モデルの文脈にも証拠にも入れない。結果不明の操作は勝手に再実行しない。
    for prior in prior_actions or []:
        validation_observation["tool_results"].append(
            {"action": prior.tool, "args": prior.canonical_args, "result": {"status": f"prior_{prior.status}"}}
        )

    # IDs are local to this run. Preserve full evidence outside trimmed context.
    loop_result.evidence["initial"] = {
        key: deepcopy(value) for key, value in observation.items()
        if key not in {"tool_results", "reference"}
    }
    # observation["tool_results"]と同じ並びの証拠ID。モデルに見せる量を減らしても記録は完全に残す。
    tool_result_ids = []
    for index, entry in enumerate(observation["tool_results"], 1):
        evidence_id = f"input-tool-{index}"
        tool_result_ids.append(evidence_id)
        loop_result.evidence[evidence_id] = deepcopy(entry)
    if recorder is not None:
        recorder.start(loop_result.evidence)
    evaluated_ids = set()
    initial_seen_whole = False
    initial_seen_partly = False
    deadline = _clock() + timeout_sec

    step_num = 0
    step_record = None
    current_action_id = None  # 保存先の操作ID(recorderあり、ツール実行中のみ)
    in_flight = None  # 開始したが完了していない操作。中断時に「実行済みでも未実行でもない」と記録する。
    try:
        for step_num in range(1, max_steps + 1):
            step_record = None
            remaining = deadline - _clock()
            if remaining < config.MODEL_CALL_MIN_SEC:
                loop_result.stop_reason = "timeout"
                loop_result.skipped_operation = {
                    "operation": "judge",
                    "remaining_sec": remaining,
                    "required_sec": config.MODEL_CALL_MIN_SEC,
                }
                break

            # Ollamaは長すぎる入力を黙って切り詰める(指示文の大半が失われる)ため、送る前に予算へ収める。
            try:
                view, coverage = fit_observation(
                    JUDGMENT_SYSTEM_PROMPT, observation,
                    budget=prompt_token_budget(getattr(client, "num_ctx", None)),
                )
            except ContextOverflow as exc:
                loop_result.steps.append({"step": step_num, "error": f"context_overflow: {exc}"})
                loop_result.stop_reason = "context_overflow"
                break

            in_flight = {"operation": "judge"}
            try:
                judgment = judge(view, client=client, timeout=remaining)
            except OllamaClientError as exc:
                loop_result.steps.append({"step": step_num, "error": f"ollama_error: {exc}"})
                loop_result.stop_reason = "error"
                break
            except AnalysisValidationError as exc:
                loop_result.steps.append({"step": step_num, "error": f"validation_error: {exc}"})
                loop_result.stop_reason = "error"
                break

            in_flight = None
            # Record successful model inputs, not a claim of semantic correctness.
            kept = len(view["tool_results"])
            shown_ids = tool_result_ids[len(tool_result_ids) - kept:] if kept else []
            judgment["evaluated_evidence_ids"] = ["initial", *shown_ids]
            judgment["input_coverage"] = coverage
            if recorder is not None:
                recorder.record_judgment(judgment)
            evaluated_ids.update(judgment["evaluated_evidence_ids"])
            if coverage["connections_dropped"]:
                initial_seen_partly = True
            else:
                initial_seen_whole = True
            loop_result.final_judgment = judgment
            step_record = {"step": step_num, "judgment": judgment}

            query_text = " ".join(h.get("statement", "") for h in judgment.get("hypotheses", []))
            try:
                retrieved = retrieve(query_text) if query_text.strip() else []
            except Exception as exc:
                # 参照資料が読めなくても調査は続ける。ただし「資料なし」と区別できるよう記録する。
                retrieved = []
                step_record["retrieval_error"] = _describe(exc)
            observation["reference"] = [
                {"path": d.path, "corpus": d.corpus, "snippet": d.snippet} for d in retrieved
            ]
            if retrieved:
                step_record["retrieved"] = [{"path": d.path, "score": round(d.score, 2)} for d in retrieved]

            try:
                validated = validate_next_action(judgment["next_action"], validation_observation)
            except ActionValidationError as exc:
                step_record["validation_error"] = str(exc)
                loop_result.steps.append(step_record)
                loop_result.stop_reason = "rejected"
                break

            if isinstance(validated, NoAction):
                loop_result.steps.append(step_record)
                loop_result.stop_reason = "no_action"
                break

            if RISK.get(validated["action"]) != "read_only_local":
                step_record["pending_action"] = validated
                loop_result.steps.append(step_record)
                loop_result.stop_reason = "approval_required"
                break

            remaining = deadline - _clock()
            if remaining < config.TOOL_CALL_MIN_SEC:
                step_record["skipped_action"] = validated
                loop_result.steps.append(step_record)
                loop_result.stop_reason = "timeout"
                loop_result.skipped_operation = {
                    "operation": validated["action"],
                    "remaining_sec": remaining,
                    "required_sec": config.TOOL_CALL_MIN_SEC,
                }
                break

            handler = TOOL_HANDLERS[validated["action"]]
            tool_error = None
            action_id = recorder.begin_action(validated["action"], validated["args"]) if recorder is not None else None
            current_action_id = action_id
            in_flight = {"operation": validated["action"], "args": validated["args"]}
            try:
                result = handler(**validated["args"], deadline=deadline)
            except Exception as exc:
                # ハンドラが想定外の例外を出した。成功や「異常なし」にはせず、証拠に失敗として残して止める。
                tool_error = {"type": type(exc).__name__, "message": redact_text(str(exc)[:300])}
                result = {"status": "tool_error", **tool_error}
            # ツール結果は受け取った時点で一度だけ伏せる。証拠とモデルへの入力が同じ内容になり、
            # PID・起動時刻などの識別子(台帳が依存する値)は変わらない。
            result, _ = redact_tool_result(result)
            in_flight = None
            observation["tool_results"].append(
                {"step": step_num, "action": validated["action"], "args": validated["args"], "result": result}
            )
            evidence_id = f"tool-{step_num}"
            tool_result_ids.append(evidence_id)
            loop_result.evidence[evidence_id] = deepcopy(observation["tool_results"][-1])
            step_record["evidence_id"] = evidence_id
            if recorder is not None:
                recorder.finish_action(
                    current_action_id, evidence_id, validated["action"], validated["args"], result,
                    failed=tool_error is not None,
                )
                current_action_id = None
            validation_observation["tool_results"].append(
                deepcopy(observation["tool_results"][-1])
            )
            if tool_error is None:
                step_record["executed"] = {
                    "action": validated["action"],
                    "args": validated["args"],
                    "result": result,
                }
            else:
                step_record["tool_error"] = tool_error
            loop_result.steps.append(step_record)
            if tool_error is not None:
                loop_result.stop_reason = "error"
                break
    except KeyboardInterrupt:
        # 中断された操作は結果が無いので証拠にも「実行済み」にも入れず、中断された事実だけを残す。
        record = step_record if in_flight and in_flight["operation"] != "judge" and step_record else {"step": step_num}
        record["interrupted"] = in_flight or {"operation": "between_operations"}
        if recorder is not None:
            recorder.abort_action(current_action_id)
        loop_result.steps.append(record)
        loop_result.stop_reason = "interrupted"
    except Exception as exc:
        # 想定外の例外でも、取得済みの証拠・判断と停止理由を返し、実行記録を残す。
        loop_result.steps.append({"step": step_num, "error": f"unexpected_error: {_describe(exc)}"})
        loop_result.stop_reason = "error"

    if recorder is not None:
        recorder.finish(loop_result.stop_reason)
        loop_result.storage = recorder.summary()
    if initial_seen_partly and not initial_seen_whole:
        loop_result.partial_evidence_ids = ["initial"]
    loop_result.unanalyzed_evidence_ids = [
        evidence_id for evidence_id in loop_result.evidence
        if evidence_id not in evaluated_ids
    ]
    _log_loop_run(loop_result)
    return loop_result


def _log_loop_run(loop_result: LoopResult):
    os.makedirs(config.LOG_DIR, exist_ok=True)
    record = {
        "timestamp": time.time(),
        "stop_reason": loop_result.stop_reason,
        "step_count": len(loop_result.steps),
    }
    log_path = os.path.join(config.LOG_DIR, "loop_runs.jsonl")
    with open(log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")
