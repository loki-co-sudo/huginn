"""利用者の訂正・確認を受け取り、対象と適用条件つきの記憶にする。

対象(何についての訂正か)は利用者が指定し、対象キーと適用条件はケースの証拠からコードが作る。モデルの文章からは
作らない。保存の前に、作られる鍵と条件を表示して確認を取る(広すぎる記憶を作らないため)。

訂正は「利用者がそう述べた」という記録であり、観測ではない。記憶は次回、対象と条件が今回の観測と一致したとき
だけモデルに渡され、そのときも証拠としては扱われない(memory.py)。
"""

from dataclasses import dataclass, field

import config
import redaction
from memory import bind_scope
from models import (
    MEMORY_CONDITION_FIELDS,
    MEMORY_VERDICTS,
    Claim,
    Feedback,
    Memory,
    ModelError,
)

_OBSERVATION_SOURCES = ("initial_observation", "import")
_PROCESS_SOURCES = ("inspect_process", "input_tool_result")


class FeedbackError(ValueError):
    """訂正を受け付けられない(主張・対象が見つからない、必要な項目が無い)。"""


@dataclass
class Target:
    kind: str
    key: dict
    conditions: dict
    evidence_ids: list
    unknown_conditions: list = field(default_factory=list)


@dataclass
class FeedbackPlan:
    """保存前の計画。preview()を利用者に見せ、承認されたらcommit()で保存する。"""

    case: object
    claim: object
    claim_ref: str
    type: str
    statement: str
    verdict: str
    target: Target = None
    supersedes: Memory = None

    def preview(self) -> list:
        lines = [f"主張 {self.claim_ref}: {self.claim.statement}", f"種類: {self.type}"]
        if self.statement:
            lines.append(f"訂正・確認の内容: {self.statement}")
        if self.target is None:
            lines.append("記憶は作りません（未解決として記録するだけ）。")
            return lines
        lines.append(f"判定: {self.verdict}")
        lines.append(f"対象の種類: {self.target.kind}")
        lines.append("対象キー（全て一致したときだけ照合の対象になる）: "
                     + ", ".join(f"{k}={v}" for k, v in self.target.key.items()))
        lines.append("適用条件（全て今回の観測で確認できたときだけ適用する）: "
                     + (", ".join(f"{k}={v}" for k, v in self.target.conditions.items()) or "なし"))
        if self.target.unknown_conditions:
            lines.append("注意: 次の項目は証拠に無いため、条件に入りません（その分、広い記憶になります）: "
                         + ", ".join(self.target.unknown_conditions))
        lines.append(f"根拠にする証拠: {', '.join(i[:8] for i in self.target.evidence_ids)}")
        if self.supersedes is not None:
            lines.append(f"同じ対象・条件の記憶 {self.supersedes.id[:8]} 版{self.supersedes.revision} を、"
                         "新しい版で置き換えます（旧版は失効として残ります）。")
        lines.append(f"有効期間: {config.MEMORY_TTL_DAYS}日（過ぎると再確認するまで適用されません）")
        return lines


def resolve_claim(store, case_id, ref: str):
    """`C3`(--case-showの番号)またはIDの先頭から主張を1つ決める。"""
    claims = store.list_claims(case_id)
    if ref and ref[:1] in ("C", "c") and ref[1:].isdigit():
        index = int(ref[1:])
        if 1 <= index <= len(claims):
            return claims[index - 1], f"C{index}"
        raise FeedbackError(f"主張 {ref} はありません（このケースの主張は{len(claims)}件）")
    found = [(i, c) for i, c in enumerate(claims, 1) if ref and len(ref) >= 8 and c.id.startswith(ref)]
    if len(found) != 1:
        raise FeedbackError(f"主張 {ref!r} を1つに決められません（C番号か、IDの先頭8文字以上で指定してください）")
    return found[0][1], f"C{found[0][0]}"


def _observations(store, case_id):
    """接続一覧を持つ証拠を新しい順に返す。"""
    found = []
    for evidence in reversed(store.list_evidence(case_id=case_id)):
        content = evidence.content if isinstance(evidence.content, dict) else {}
        if evidence.source in _OBSERVATION_SOURCES and evidence.status == "ok" and isinstance(content.get("connections"), list):
            found.append(evidence)
    return found


def _inspection(store, case_id, pid, run_id=None):
    """そのPIDのinspect_processの成功結果のうち最新のもの。run_idを渡すと同じ実行の結果だけを使う
    (別の実行ではPIDが再利用されている可能性があるため)。"""
    for evidence in reversed(store.list_evidence(case_id=case_id)):
        content = evidence.content if isinstance(evidence.content, dict) else {}
        if evidence.source not in _PROCESS_SOURCES or evidence.status != "ok":
            continue
        if content.get("status") == "ok" and content.get("pid") == pid and "comm" in content:
            if run_id is None or evidence.run_id == run_id:
                return evidence
    return None


def _owner_conditions(store, case_id, pid, run_id, target):
    inspection = _inspection(store, case_id, pid, run_id) if pid is not None else None
    content = inspection.content if inspection is not None else {}
    for name in ("uid", "exe"):
        if content.get(name) is not None:
            target.conditions[name] = content[name]
        else:
            target.unknown_conditions.append(name)
    if inspection is not None:
        target.evidence_ids.append(inspection.id)


def resolve_target(store, case, spec: dict) -> Target:
    """利用者の指定({"pid"} / {"listen"} / {"peer"})を、ケースの証拠から対象キーと適用条件にする。"""
    if "pid" in spec:
        evidence = _inspection(store, case.id, spec["pid"])
        if evidence is None:
            raise FeedbackError(f"PID {spec['pid']} を調べた結果(inspect_process)が、このケースの証拠にありません")
        content = evidence.content
        if not content.get("comm") or not content.get("exe"):
            raise FeedbackError("実行ファイルのパスが証拠に無いため、プロセスを対象にした記憶は作れません")
        target = Target("process", {"comm": content["comm"], "exe": content["exe"]}, {}, [evidence.id])
        if content.get("uid") is not None:
            target.conditions["uid"] = content["uid"]
        else:
            target.unknown_conditions.append("uid")
        return target

    if "listen" in spec:
        port, _, proto = str(spec["listen"]).partition("/")
        for evidence in _observations(store, case.id):
            for connection in evidence.content["connections"]:
                if connection.get("state") == "LISTEN" and str(connection.get("local_port")) == port and (
                        not proto or connection.get("proto") == proto):
                    if not connection.get("process_name"):
                        raise FeedbackError("待受プロセスの名前が証拠に無いため、記憶は作れません")
                    target = Target(
                        "listener",
                        {"proto": connection.get("proto"), "port": port, "process_name": connection["process_name"]},
                        {"bind_scope": bind_scope(connection.get("local_addr"))}, [evidence.id])
                    _owner_conditions(store, case.id, connection.get("pid"), evidence.run_id, target)
                    return target
        raise FeedbackError(f"ポート {spec['listen']} の待受が、このケースの証拠にありません")

    if "peer" in spec:
        address, _, port = str(spec["peer"]).rpartition(":")
        address = address.strip("[]")
        for evidence in _observations(store, case.id):
            for connection in evidence.content["connections"]:
                if connection.get("state") == "ESTAB" and str(connection.get("peer_port")) == port and (
                        connection.get("peer_addr") == address):
                    if not connection.get("process_name"):
                        raise FeedbackError("通信しているプロセスの名前が証拠に無いため、記憶は作れません")
                    target = Target(
                        "outbound",
                        {"process_name": connection["process_name"], "peer_addr": address, "peer_port": port},
                        {}, [evidence.id])
                    _owner_conditions(store, case.id, connection.get("pid"), evidence.run_id, target)
                    return target
        raise FeedbackError(f"宛先 {spec['peer']} への接続が、このケースの証拠にありません")

    raise FeedbackError("対象を指定してください（--target-pid / --target-listen / --target-peer）")


def plan_feedback(store, case, claim_ref: str, type: str, statement: str = None, verdict: str = None,
                  target_spec: dict = None) -> FeedbackPlan:
    claim, ref = resolve_claim(store, case.id, claim_ref)
    if statement:
        statement, _ = redaction.redact_untrusted(statement)
    if type == "unresolved":
        return FeedbackPlan(case, claim, ref, type, statement, None)
    if type == "false_positive":
        verdict = verdict or "benign"
    if type == "confirm":
        statement = statement or claim.statement
    if not statement:
        raise FeedbackError("訂正の内容（--statement）が必要です")
    if verdict not in MEMORY_VERDICTS:
        raise FeedbackError(f"判定（--verdict）を {' / '.join(MEMORY_VERDICTS)} から指定してください")
    target = resolve_target(store, case, target_spec or {})
    allowed = MEMORY_CONDITION_FIELDS[target.kind]
    target.conditions = {k: v for k, v in target.conditions.items() if k in allowed}
    target.unknown_conditions = [k for k in target.unknown_conditions if k in allowed]
    probe = Memory.create(case.workspace_id, target.kind, target.key, target.conditions, statement, verdict)
    supersedes = store.find_active_memory(case.workspace_id, probe.target_key_hash, probe.conditions_hash)
    return FeedbackPlan(case, claim, ref, type, statement, verdict, target, supersedes)


def commit_feedback(store, plan: FeedbackPlan, now=None):
    """計画を1つの取引で保存する。返り値は(訂正の記録, 作った記憶またはNone)。"""
    if plan.target is None:
        return store.apply_feedback(Feedback.create(plan.case.id, plan.claim.id, plan.type, plan.statement,
                                                    created_at=now)), None
    try:
        memory = Memory.create(
            plan.case.workspace_id, plan.target.kind, plan.target.key, plan.target.conditions, plan.statement,
            plan.verdict, source_case_id=plan.case.id, source_claim_id=plan.claim.id,
            source_evidence_ids=plan.target.evidence_ids, now=now, ttl_days=config.MEMORY_TTL_DAYS,
            memory_id=plan.supersedes.id if plan.supersedes else None,
            revision=plan.supersedes.revision + 1 if plan.supersedes else 1,
            supersedes_revision=plan.supersedes.revision if plan.supersedes else None,
        )
    except ModelError as exc:
        raise FeedbackError(str(exc)) from exc
    user_claim = Claim.create(plan.case.id, "conclusion", plan.statement, plan.target.evidence_ids, origin="user",
                              verification_status="confirmed", memory_refs=[f"{memory.id}@{memory.revision}"])
    record = Feedback.create(plan.case.id, plan.claim.id, plan.type, plan.statement, plan.verdict,
                             plan.target.evidence_ids, memory_id=memory.id, memory_revision=memory.revision,
                             created_at=now)
    # 「訂正」「誤検知」はモデルの主張を却下する。「確認」は主張を残し、利用者の結論を別に保存する
    # (モデル由来の主張は確認済みにできない)。
    reject = plan.claim.id if plan.type in ("correct", "false_positive") and plan.claim.origin == "model" else None
    store.apply_feedback(record, reject_claim_id=reject, user_claim=user_claim, memory=memory,
                         supersede=plan.supersedes)
    return record, memory
