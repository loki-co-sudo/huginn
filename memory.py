"""記憶(利用者の訂正)の照合。適用してよいかはコードが決め、モデルには適用できるものだけを短いカードで渡す。

- 記憶があることと、今の状況に適用できることは別。対象キーが一致し、適用条件が全て今回の観測で確認できたとき
  だけ「適用可」(applicable)にする。
- 条件が1つでも違えば「条件違い」(mismatch)。今回の観測に条件の項目が無い(未確認)、期限切れ、同じ対象に
  食い違う結論があるときは「保留」(hold)。どちらもモデルには渡さず、記録と利用者への表示だけに使う。
- 照合に使うのは今回の実行の観測だけ(接続一覧と、この実行で得たinspect_processの結果)。過去の実行の観測は
  PIDの再利用や状態の変化があり得るので使わない。
- カードは証拠ではない。主張の根拠(証拠ID)にはならず、カードを理由に主張が確認済みになることもない。
"""

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

import config
from models import MEMORY_CONDITION_FIELDS, MEMORY_TARGET_KEY_FIELDS, _normalize

_ANY_ADDRESSES = {"0.0.0.0", "::", "*", "[::]"}


def bind_scope(address) -> str:
    """待受アドレスの範囲: loopback(この端末の中だけ) / any(全てのアドレス) / specific(特定のアドレス)。"""
    if address is None:
        return None
    address = str(address)
    if address in _ANY_ADDRESSES:
        return "any"
    if address.startswith("127.") or address == "::1":
        return "loopback"
    return "specific"


def _inspected_processes(observation: dict) -> dict:
    """この実行で成功したinspect_processの結果(pid -> 結果)。同じPIDは新しい結果を使う。"""
    found = {}
    for record in observation.get("tool_results", []):
        result = record.get("result") or {}
        if record.get("action") == "inspect_process" and result.get("status") == "ok" and result.get("pid") is not None:
            found[result["pid"]] = result
    return found


def subjects_from_observation(observation: dict) -> list:
    """今回の観測から、記憶と照合できる対象を取り出す。値が分からない項目はNoneのまま残す(推測で埋めない)。"""
    connections = [c for c in observation.get("connections", []) if isinstance(c, dict)]
    inspected = _inspected_processes(observation)
    listening = {(c.get("proto"), str(c.get("local_port"))) for c in connections if c.get("state") == "LISTEN"}
    subjects, seen = [], set()

    def add(kind, key, attrs, ref):
        identity = json.dumps([kind, key, attrs], sort_keys=True, ensure_ascii=False)
        if identity in seen:
            return
        seen.add(identity)
        subjects.append({"kind": kind, "key": key, "attrs": attrs, "ref": ref})

    for connection in connections:
        pid = connection.get("pid")
        process = inspected.get(pid) or {}
        owner = {"uid": process.get("uid"), "exe": process.get("exe")}
        if connection.get("state") == "LISTEN":
            add("listener",
                {"proto": connection.get("proto"), "port": connection.get("local_port"),
                 "process_name": connection.get("process_name")},
                {"bind_scope": bind_scope(connection.get("local_addr")), **owner},
                {"pid": pid, "local": f"{connection.get('local_addr')}:{connection.get('local_port')}"})
        elif connection.get("state") == "ESTAB" and (connection.get("proto"), str(connection.get("local_port"))) not in listening:
            # ローカル側が待受ポートでない確立済みの接続を、外部への発信として扱う。
            add("outbound",
                {"process_name": connection.get("process_name"), "peer_addr": connection.get("peer_addr"),
                 "peer_port": connection.get("peer_port")},
                owner,
                {"pid": pid, "peer": f"{connection.get('peer_addr')}:{connection.get('peer_port')}"})
    for pid, process in inspected.items():
        add("process", {"comm": process.get("comm"), "exe": process.get("exe")}, {"uid": process.get("uid")},
            {"pid": pid})
    return subjects


@dataclass
class Match:
    memory: object
    subject: dict
    decision: str  # applicable | mismatch | hold
    reasons: list = field(default_factory=list)
    card_id: str = None  # モデルに見せたときだけ入る(M1, M2, ...)


def evaluate(memory, subject: dict, now: float):
    """1つの記憶と1つの対象を照合する。対象キーが違えばNone(無関係)。"""
    if memory.target_kind != subject["kind"]:
        return None
    unknown_key = []
    for name in MEMORY_TARGET_KEY_FIELDS[memory.target_kind]:
        value = subject["key"].get(name)
        if value is None:
            unknown_key.append(name)
        elif _normalize(value) != memory.target_key[name]:
            return None
    if unknown_key:
        return Match(memory, subject, "hold", [f"対象の{name}が今回の観測で分からない" for name in unknown_key])
    different, unknown = [], []
    for name in MEMORY_CONDITION_FIELDS[memory.target_kind]:
        if name not in memory.conditions:
            continue
        value = subject["attrs"].get(name)
        if value is None:
            unknown.append(f"条件の{name}が今回の観測で未確認")
        elif _normalize(value) != memory.conditions[name]:
            different.append(f"{name}が違う(記憶: {memory.conditions[name]}、今回: {_normalize(value)})")
    if different:
        return Match(memory, subject, "mismatch", different)
    if now > memory.valid_until:
        return Match(memory, subject, "hold", ["有効期間を過ぎている(利用者の再確認が必要)"])
    if unknown:
        return Match(memory, subject, "hold", unknown)
    return Match(memory, subject, "applicable")


def _date(timestamp: float) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d")


@dataclass
class MatchSet:
    matches: list
    cards: list
    over_limit: list = field(default_factory=list)

    def summary(self) -> dict:
        def entry(match, with_reasons=True):
            item = {"memory_id": match.memory.id, "revision": match.memory.revision}
            if match.card_id:
                item["card_id"] = match.card_id
            if with_reasons and match.reasons:
                item["reasons"] = match.reasons
            return item

        return {
            "shown": [entry(m, False) for m in self.matches if m.card_id],
            "held": [entry(m) for m in self.matches if m.decision == "hold"],
            "mismatch": [entry(m) for m in self.matches if m.decision == "mismatch"],
            "not_shown_over_limit": [entry(m, False) for m in self.over_limit],
        }


def match_memories(memories: list, observation: dict, now: float = None, max_cards: int = None,
                   evidence_available=None) -> MatchSet:
    """有効な記憶を今回の観測と照合し、適用できるものだけをカードにする。

    evidence_available(ids) -> bool: 元の証拠がまだ保存されているか(無ければカードに「失効」と示す)。
    """
    now = time.time() if now is None else now
    max_cards = config.MEMORY_MAX_CARDS if max_cards is None else max_cards
    subjects = subjects_from_observation(observation)
    matches = []
    for memory in memories:
        if memory.status != "confirmed":
            continue
        for subject in subjects:
            match = evaluate(memory, subject, now)
            if match is not None:
                matches.append(match)

    # 同じ対象に、結論の食い違う記憶が同時に適用できるなら、どちらも保留にする(最新を優先しない)。
    by_subject = {}
    for match in matches:
        if match.decision == "applicable":
            by_subject.setdefault(json.dumps([match.subject["kind"], match.subject["key"], match.subject["attrs"]],
                                             sort_keys=True, ensure_ascii=False), []).append(match)
    for group in by_subject.values():
        if len({m.memory.verdict for m in group}) > 1:
            for match in group:
                others = ", ".join(o.memory.id[:8] for o in group if o is not match)
                match.decision = "hold"
                match.reasons = [f"同じ対象に結論の食い違う記憶がある({others})"]

    applicable = sorted((m for m in matches if m.decision == "applicable"),
                        key=lambda m: m.memory.last_confirmed_at, reverse=True)
    cards, over_limit = [], applicable[max_cards:]
    for number, match in enumerate(applicable[:max_cards], 1):
        match.card_id = f"M{number}"
        memory = match.memory
        retained = True if evidence_available is None else bool(evidence_available(memory.source_evidence_ids))
        card = {
            "id": match.card_id,
            "target": {"kind": memory.target_kind, **memory.target_key},
            "conclusion": memory.statement,
            "verdict": memory.verdict,
            "confirmed_by": "user",
            "last_confirmed": _date(memory.last_confirmed_at),
            "matched_on": {**memory.target_key, **memory.conditions},
            "applies_to": match.subject["ref"],
            "source_evidence": "retained" if retained else "expired",
        }
        if not retained:
            card["note"] = "The evidence behind this conclusion is no longer stored. Its only basis is the user's statement."
        cards.append(card)
    return MatchSet(matches=matches, cards=cards, over_limit=over_limit)


class MemoryMatcher:
    """保存された記憶を、案件境界(workspace)と状態で絞ってから照合する。run_loopに渡す。"""

    def __init__(self, store, workspace_id, now=None, max_cards=None):
        self.store = store
        self.workspace_id = workspace_id
        self.now = now
        self.max_cards = max_cards

    def _evidence_available(self, evidence_ids) -> bool:
        return bool(evidence_ids) and all(self.store.get_evidence(i) is not None for i in evidence_ids)

    def match(self, observation: dict) -> MatchSet:
        memories = self.store.list_memories(self.workspace_id, statuses=("confirmed",))
        return match_memories(memories, observation, now=self.now, max_cards=self.max_cards,
                              evidence_available=self._evidence_available)
