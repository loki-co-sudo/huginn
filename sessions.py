"""R2: ケースについての質問と回答(会話をケースに紐づける)。

- ツール結果は決定的に取り込み済みの証拠で、モデルには整理・仮説・次の確認の説明だけをさせる。モデルの文章は
  メッセージと「未確認の主張」にだけ保存し、証拠にはしない。
- 回答の主張は、プロンプトで**実際に見せた**証拠の参照名(E1, E2, ...)だけを根拠にできる。見せていない・存在しない・
  空の参照を含む主張は採用せず、理由と件数を記録する(黙って捨てない)。
- 質問とモデルの文章は保存前にマスクする。モデル停止・不正応答・入力が収まらない場合は、質問だけ残して明示的に報告する。
"""

import json
from dataclasses import dataclass, field

import jsonschema

import config
import redaction
from context_budget import ContextOverflow, fit_case_view, prompt_token_budget
from models import Claim, Message
from ollama_client import OllamaClientError, OllamaPromptTooLongError
from prompts import ASK_SYSTEM_PROMPT, GENERAL_ASK_SYSTEM_PROMPT
from schema import ASK_SCHEMA, GENERAL_ASK_SCHEMA


@dataclass
class AskResult:
    status: str  # answered | model_unavailable | invalid_response | context_overflow
    answer: str = None
    claims: list = field(default_factory=list)  # 採用した主張(Claim)
    rejected: list = field(default_factory=list)  # [{"statement", "reason"}]
    references: dict = field(default_factory=dict)  # 見せた参照名 -> 証拠ID
    suggested_next_checks: list = field(default_factory=list)
    insufficient_evidence: bool = False
    coverage: dict = field(default_factory=dict)
    error: str = None
    question_message: Message = None
    answer_message: Message = None


def _evidence_item(ref, evidence):
    text = json.dumps(evidence.content, ensure_ascii=False)
    content = evidence.content
    if len(text) > config.CASE_EVIDENCE_MAX_CHARS:
        content = {"content_shortened": True, "preview": text[: config.CASE_EVIDENCE_MAX_CHARS]}
    return {
        "ref": ref,
        "source": evidence.source,
        "status": evidence.status,
        "found": evidence.coverage.get("found", True),
        "partial": bool(evidence.coverage.get("truncated")),
        "observed_at": evidence.observed_at,
        "content": content,
    }


def build_view(store, case, question, history):
    evidence = store.list_evidence(case_id=case.id)
    refs = {f"E{i}": e for i, e in enumerate(evidence, 1)}  # 古い順に番号を振る(省くときも番号は変えない)
    return {
        "question": question,
        "case": {"objective": case.objective, "target_scope": case.target_scope},
        "evidence": [_evidence_item(ref, e) for ref, e in refs.items()],
        "claims": [{"statement": c.statement, "origin": c.origin, "verification_status": c.verification_status}
                   for c in store.list_claims(case.id)],
        "history": [{"role": m.role, "content": m.content} for m in history],
    }, refs


def ask_case(store, case, question: str, client) -> AskResult:
    masked_question, _ = redaction.redact_untrusted(question)
    previous = store.list_messages(case.id)[-config.CASE_HISTORY_MESSAGES:]
    question_message = store.add_message(Message.create(case.id, "user", masked_question))
    result = AskResult(status="answered", question_message=question_message)

    view, all_refs = build_view(store, case, masked_question, previous)
    try:
        view, coverage = fit_case_view(
            ASK_SYSTEM_PROMPT, view, budget=prompt_token_budget(getattr(client, "num_ctx", None))
        )
    except ContextOverflow as exc:
        result.status, result.error = "context_overflow", str(exc)
        return result
    result.coverage = coverage
    shown = {item["ref"]: all_refs[item["ref"]].id for item in view["evidence"]}
    result.references = shown

    try:
        chat = client.chat(ASK_SYSTEM_PROMPT, json.dumps(view, ensure_ascii=False), format=ASK_SCHEMA)
    except OllamaPromptTooLongError as exc:
        # 接続の失敗ではない。送る前の最後の砦が、入力の上限超えを検出した。
        result.status, result.error = "context_overflow", str(exc)
        return result
    except OllamaClientError as exc:
        result.status, result.error = "model_unavailable", str(exc)
        return result
    try:
        jsonschema.validate(instance=chat.parsed, schema=ASK_SCHEMA)
    except jsonschema.exceptions.ValidationError as exc:
        result.status, result.error = "invalid_response", f"response failed schema validation: {exc.message}"
        return result
    parsed = chat.parsed

    accepted, rejected = [], []
    for raw in parsed["claims"]:
        statement = redaction.redact_text(raw["statement"])
        refs = raw["evidence_refs"]
        if not refs:
            rejected.append({"statement": statement, "reason": "根拠となる証拠の参照が無い"})
            continue
        unknown = [r for r in refs if r not in shown]
        if unknown:
            rejected.append({"statement": statement, "reason": f"見せていない（または存在しない）証拠を参照している: {', '.join(unknown)}"})
            continue
        evidence_ids = list(dict.fromkeys(shown[r] for r in refs))
        accepted.append(store.add_claim(Claim.from_model_hypothesis(case.id, statement, evidence_ids)))

    referenced = list(dict.fromkeys(i for claim in accepted for i in claim.evidence_ids))
    answer = redaction.redact_text(parsed["answer"]) or "（回答なし）"
    checks = [redaction.redact_text(c) for c in parsed["suggested_next_checks"]]
    meta = {
        "rejected_claims": len(rejected),
        "rejected": rejected,
        "suggested_next_checks": checks,
        "insufficient_evidence": parsed["insufficient_evidence"],
        "coverage": coverage,
        "model": getattr(chat, "model", None),
    }
    result.answer_message = store.add_message(Message.create(case.id, "assistant", answer, referenced, meta))
    result.answer, result.claims, result.rejected = answer, accepted, rejected
    result.suggested_next_checks = checks
    result.insufficient_evidence = parsed["insufficient_evidence"]
    return result


_STATE_WORDS = ("この端末", "このpc", "このマシン", "このパソコン", "今の", "いま", "現在の", "今動いて", "今開いて",
                "私のpc", "うちの", "localhost", "my machine", "this machine", "right now", "currently")


def asks_about_current_state(question: str) -> bool:
    """現在の端末の状態を尋ねているように見えるか(語句による簡易判定)。"""
    lowered = question.lower()
    return any(word in lowered for word in _STATE_WORDS)


def general_ask(question: str, client) -> dict:
    """ケースなしの一般相談。DBに触れず、観測もしない。返り値は{"status", "answer", "caveats", "state_question", "error"}。"""
    masked, _ = redaction.redact_untrusted(question)
    out = {"status": "answered", "answer": None, "caveats": [], "error": None,
           "state_question": asks_about_current_state(question)}
    user_prompt = json.dumps({"question": masked}, ensure_ascii=False)
    try:
        chat = client.chat(GENERAL_ASK_SYSTEM_PROMPT, user_prompt, format=GENERAL_ASK_SCHEMA)
        jsonschema.validate(instance=chat.parsed, schema=GENERAL_ASK_SCHEMA)
    except OllamaPromptTooLongError as exc:
        out.update(status="context_overflow", error=str(exc))
        return out
    except OllamaClientError as exc:
        out.update(status="model_unavailable", error=str(exc))
        return out
    except jsonschema.exceptions.ValidationError as exc:
        out.update(status="invalid_response", error=f"response failed schema validation: {exc.message}")
        return out
    out["answer"] = redaction.redact_text(chat.parsed["answer"])
    out["caveats"] = [redaction.redact_text(c) for c in chat.parsed["caveats"]]
    return out
