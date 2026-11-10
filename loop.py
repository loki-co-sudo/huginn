"""Run bounded local investigations with validation history separate from model context."""

import json
import os
import time
from copy import deepcopy
from dataclasses import dataclass, field

import config
import registry
from actions import (
    RISK,
    ActionValidationError,
    NoAction,
    validate_next_action,
)
from analysis import AnalysisValidationError, judge
from context_budget import ContextOverflow, fit_observation, prompt_token_budget
from model_view import render_observation
from ollama_client import OllamaClient, OllamaClientError
from prompts import judgment_system_prompt
from schema import JUDGMENT_SCHEMA_WITH_MEMORY
from redaction import redact_text, redact_tool_result
from retrieve import retrieve

_clock = time.monotonic

# 登録元はregistry.py。テストはこの辞書を差し替える(patch.dict)ので、モジュールの値として持つ。
TOOL_HANDLERS = registry.local_handlers()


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
    # 記憶を照合した実行だけ入る。最後の判断での {"shown", "cited", "held", "mismatch", ...}(memory.MatchSet.summary)。
    memory: dict = None


def run_loop(
    observation: dict,
    client: OllamaClient = None,
    max_steps: int = None,
    timeout_sec: float = None,
    recorder=None,
    prior_actions=None,
    context: dict = None,
    memory=None,
    view_format: str = None,
) -> LoopResult:
    """context: モデルに渡す追加の入力 {"case", "prior_findings"}(case_context.build_case_context)。実行中は不変。
    memory: 記憶の照合役(memory.MemoryMatcher)。Noneなら記憶を使わない。照合はコードが行い、モデルには
    適用できると判定したカードだけを渡す。どちらも証拠ではなく、権限・対象台帳・重複判定には影響しない。"""
    client = client or OllamaClient()
    max_steps = config.LOOP_MAX_STEPS if max_steps is None else max_steps
    timeout_sec = config.LOOP_TIMEOUT_SEC if timeout_sec is None else timeout_sec
    view_format = config.VIEW_FORMAT if view_format is None else view_format
    context = context or None
    system_prompt = judgment_system_prompt(view_format, with_context=bool(context), with_memory=memory is not None)
    # 既定の組み合わせではjudge()に追加の引数を渡さない(従来の呼び出しと同じ)。
    judge_extra = {}
    if view_format != "legacy" or context or memory is not None:
        judge_extra["system_prompt"] = system_prompt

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

            # 記憶の照合はコードが行う。照合に失敗しても調査は続け、記憶なしとして判断させる。
            match_set, cards, memory_error = None, None, None
            if memory is not None:
                try:
                    match_set = memory.match(observation)
                    cards = match_set.cards
                except Exception as exc:
                    cards, memory_error = [], _describe(exc)

            def render(v, _cards=cards):
                return render_observation(v, view_format, context, _cards)

            # Ollamaは長すぎる入力を黙って切り詰める(指示文の大半が失われる)ため、送る前に予算へ収める。
            try:
                view, coverage = fit_observation(
                    system_prompt, observation,
                    budget=prompt_token_budget(getattr(client, "num_ctx", None)),
                    render=render,
                )
            except ContextOverflow as exc:
                view = None
                if context and "prior_findings" in context:
                    # 前回までの発見を入れると収まらない。目的だけを残して、もう一度収める(発見は省いたと示す)。
                    context = {key: value for key, value in context.items() if key != "prior_findings"}
                    try:
                        view, coverage = fit_observation(
                            system_prompt, observation,
                            budget=prompt_token_budget(getattr(client, "num_ctx", None)), render=render,
                        )
                        coverage["trimmed"] = True
                        coverage["prior_findings_dropped"] = True
                    except ContextOverflow as again:
                        exc = again
                if view is None:
                    loop_result.steps.append({"step": step_num, "error": f"context_overflow: {exc}"})
                    loop_result.stop_reason = "context_overflow"
                    break

            in_flight = {"operation": "judge"}
            try:
                # 記憶カードを見せるときだけ、各仮説に使ったカードのIDを挙げさせる版のスキーマにする。
                step_extra = dict(judge_extra, schema=JUDGMENT_SCHEMA_WITH_MEMORY) if cards else judge_extra
                judgment = judge(render(view), client=client, timeout=remaining, **step_extra)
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
            if memory is not None:
                judgment["memory"] = _settle_memory_refs(judgment, match_set, memory_error)
                loop_result.memory = judgment["memory"]
                if recorder is not None and match_set is not None:
                    recorder.record_memory_use(match_set, judgment["memory"]["cited"])
            if recorder is not None:
                recorder.record_judgment(judgment)
            evaluated_ids.update(judgment["evaluated_evidence_ids"])
            if coverage["connections_dropped"]:
                initial_seen_partly = True
            else:
                initial_seen_whole = True
            loop_result.final_judgment = judgment
            step_record = {"step": step_num, "judgment": judgment}
            metrics = getattr(client, "last_metrics", None)
            if metrics:
                step_record["model_call"] = dict(metrics)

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


def _settle_memory_refs(judgment: dict, match_set, memory_error) -> dict:
    """モデルが挙げた記憶カードのIDを検証する。見せていないIDは取り除き、件数を残す(黙って捨てない)。
    返り値は、この判断での記憶の使われ方(見せた・引用された・保留・条件違い)。"""
    summary = match_set.summary() if match_set is not None else {
        "shown": [], "held": [], "mismatch": [], "not_shown_over_limit": []}
    shown_ids = {entry["card_id"] for entry in summary["shown"]}
    cited, invalid = [], 0
    for hypothesis in judgment.get("hypotheses", []):
        refs = hypothesis.get("memory_refs") or []
        valid = [ref for ref in refs if ref in shown_ids]
        invalid += len(refs) - len(valid)
        hypothesis["memory_refs"] = valid
        cited.extend(ref for ref in valid if ref not in cited)
    summary["cited"] = cited
    summary["invalid_refs"] = invalid
    if memory_error:
        summary["error"] = memory_error
    return summary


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
