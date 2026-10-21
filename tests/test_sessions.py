import json

import pytest

import models
import redaction
from adapters.nmap_xml import NmapXmlAdapter
from importer import import_artifact_file
from models import Evidence, Message, ModelError
from ollama_client import ChatResult, OllamaConnectionError
from reporting import render_case
from sessions import ask_case
from storage import Store

OWNER = {"pid": 99999999, "boot_id": "old-boot", "start_time": "1"}


class AskClient:
    """プロンプトを見て答えを組み立てる偽のクライアント。"""

    def __init__(self, respond):
        self.respond = respond
        self.prompts = []

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        view = json.loads(user_prompt)
        self.prompts.append(view)
        parsed = self.respond(view)
        return ChatResult(parsed=parsed, raw_content="<scripted>", model="m", total_duration_ns=0,
                          load_duration_ns=0, prompt_eval_count=0, prompt_eval_duration_ns=0,
                          eval_count=0, eval_duration_ns=0)


def _answer(claims=(), answer="回答です", checks=(), insufficient=False):
    return {"answer": answer, "claims": list(claims), "suggested_next_checks": list(checks),
            "insufficient_evidence": insufficient}


def _claim(statement, refs, confidence="medium"):
    return {"statement": statement, "evidence_refs": list(refs), "confidence": confidence}


def _ref_for(view, source):
    return next(e["ref"] for e in view["evidence"] if e["source"] == source)


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db" / "huginn.db"))
    s.open()
    yield s
    s.close()


@pytest.fixture
def case(store):
    ws = store.ensure_default_workspace()
    return store.create_case(ws.id, "社内LAN上の不審なホストの調査", {"host": "192.0.2.10"})


def _local_evidence(store, case, content=None, observed_at=1000.0):
    run = store.start_run(case.id, "m", "c", OWNER)
    ev = Evidence.create(run_id=run.id, source="inspect_process", status="ok",
                         content=content or {"status": "ok", "pid": 7788, "comm": "python3"},
                         parser_version="p1", redaction_version=redaction.REDACTION_VERSION, observed_at=observed_at)
    return store.add_evidence(ev)


# --- 受け入れ条件: ローカル観測とNmapが同じケースに入り、回答の根拠を追え、再開後も対応が保たれる ---

def test_an_answer_cites_local_and_nmap_evidence_and_survives_a_reopen(store, case, tmp_path):
    local = _local_evidence(store, case)
    import_artifact_file(store, case, NmapXmlAdapter(), "fixtures/nmap_sample.xml")

    def respond(view):
        return _answer(
            [_claim("192.0.2.10でsshが稼働し、PID 7788のpythonも動いている", [_ref_for(view, "nmap_host"), _ref_for(view, "inspect_process")])],
            answer="192.0.2.10ではsshが開いています。", checks=["7788の通信先を確認する"])

    client = AskClient(respond)
    result = ask_case(store, case, "このホストで何が動いていますか？", client)

    assert result.status == "answered" and len(result.claims) == 1 and result.rejected == []
    claim = store.list_claims(case.id)[0]
    assert (claim.origin, claim.verification_status, claim.kind) == ("model", "unverified", "hypothesis")
    assert local.id in claim.evidence_ids and len(claim.evidence_ids) == 2

    # 再開: 開き直しても、メッセージが参照する証拠IDが実在し、レポートで根拠を追える。
    path = store.path
    store.close()
    reopened = Store(path)
    reopened.open()
    try:
        messages = reopened.list_messages(case.id)
        assert [m.role for m in messages] == ["user", "assistant"]
        assert set(messages[1].referenced_ids) == set(claim.evidence_ids)
        assert all(reopened.get_evidence(i) is not None for i in messages[1].referenced_ids)
        text = render_case(reopened, case.id)
        assert "## 会話" in text and "このホストで何が動いていますか" in text and "192.0.2.10ではsshが開いています" in text
        assert local.id[:8] in text.split("## 会話")[1].split("## ")[0]
    finally:
        reopened.close()
        store.open()  # fixtureのcloseが二重にならないよう戻す


def test_model_text_and_answers_never_become_evidence(store, case):
    _local_evidence(store, case)
    before = len(store.list_evidence(case_id=case.id))
    ask_case(store, case, "どう思いますか", AskClient(lambda v: _answer([_claim("仮説", [_ref_for(v, "inspect_process")])])))
    assert len(store.list_evidence(case_id=case.id)) == before


# --- 参照の検証: 見せた証拠だけを根拠にできる ---

def test_unknown_and_missing_references_are_rejected_and_counted(store, case):
    _local_evidence(store, case)

    def respond(view):
        ok = _ref_for(view, "inspect_process")
        return _answer([_claim("根拠あり", [ok]), _claim("存在しない参照", ["E99"]), _claim("根拠なし", []),
                        _claim("一部だけ存在", [ok, "E42"])])

    result = ask_case(store, case, "質問", AskClient(respond))
    assert [c.statement for c in result.claims] == ["根拠あり"]
    assert {r["statement"] for r in result.rejected} == {"存在しない参照", "根拠なし", "一部だけ存在"}
    assert all(r["reason"] for r in result.rejected)
    assistant = store.list_messages(case.id)[1]
    assert assistant.meta["rejected_claims"] == 3  # 黙って捨てない
    assert [c.statement for c in store.list_claims(case.id)] == ["根拠あり"]


def test_evidence_that_was_trimmed_out_of_the_prompt_cannot_ground_an_answer(store, case, monkeypatch):
    big = {"status": "ok", "lines": ["x" * 90] * 12}
    old = _local_evidence(store, case, content={**big, "tag": "old"}, observed_at=1000.0)
    _local_evidence(store, case, content={**big, "tag": "mid"}, observed_at=2000.0)
    _local_evidence(store, case, content={**big, "tag": "new"}, observed_at=3000.0)
    import context_budget, prompts

    probe = AskClient(lambda v: _answer())
    ask_case(store, case, "質問", probe)  # 予算に余裕がある場合の全件を確認
    full = probe.prompts[0]
    assert len(full["evidence"]) == 3
    # 最も古い証拠(E1)だけが入らない予算にする。
    without_oldest = {**full, "evidence": full["evidence"][1:], "history": []}
    budget = context_budget.system_prompt_tokens(prompts.ASK_SYSTEM_PROMPT) + context_budget.estimate_tokens(
        json.dumps(without_oldest, ensure_ascii=False)) + 40
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", budget)
    seen = {}

    def respond(view):
        seen["refs"] = [e["ref"] for e in view["evidence"]]
        return _answer([_claim("古い証拠を根拠にする", ["E1"])])  # E1は削られて見えていない

    result = ask_case(store, case, "質問", AskClient(respond))
    assert seen["refs"] == ["E2", "E3"]
    assert result.claims == [] and "見せていない" in result.rejected[0]["reason"]
    assert result.coverage["evidence_dropped"] == 1


# --- 失敗の扱い ---

def test_model_unavailable_returns_an_explicit_partial_result(store, case):
    _local_evidence(store, case)

    class Down:
        def chat(self, *a, **k):
            raise OllamaConnectionError("refused")

    result = ask_case(store, case, "質問です", Down())
    assert result.status == "model_unavailable" and "refused" in result.error and result.claims == []
    messages = store.list_messages(case.id)
    assert [m.role for m in messages] == ["user"]  # 質問は残り、回答は作らない
    assert store.list_claims(case.id) == []


def test_an_invalid_model_response_is_reported_not_stored_as_an_answer(store, case):
    _local_evidence(store, case)
    result = ask_case(store, case, "質問", AskClient(lambda v: {"answer": "scheme違反"}))
    assert result.status == "invalid_response" and result.error
    assert [m.role for m in store.list_messages(case.id)] == ["user"]


def test_when_nothing_fits_the_model_is_not_called(store, case, monkeypatch):
    _local_evidence(store, case)
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", 10)
    client = AskClient(lambda v: _answer())
    result = ask_case(store, case, "質問", client)
    assert result.status == "context_overflow" and client.prompts == []
    assert [m.role for m in store.list_messages(case.id)] == ["user"]


# --- マスクと履歴 ---

def test_the_question_is_masked_before_it_is_stored_and_sent(store, case):
    _local_evidence(store, case)
    client = AskClient(lambda v: _answer())
    ask_case(store, case, "password=hunter2 の意味は？", client)
    assert "hunter2" not in json.dumps(client.prompts)
    assert "hunter2" not in store.list_messages(case.id)[0].content


def test_the_model_answer_is_masked_before_it_is_stored(store, case):
    _local_evidence(store, case)
    ask_case(store, case, "質問", AskClient(lambda v: _answer([_claim("token=ghp_" + "e" * 36, [_ref_for(v, "inspect_process")])], answer="Authorization: Bearer abc.def-123_xyz")))
    blob = json.dumps([m.content for m in store.list_messages(case.id)] + [c.statement for c in store.list_claims(case.id)])
    assert "ghp_" not in blob and "abc.def-123_xyz" not in blob


def test_history_is_sent_and_dropped_first_when_the_budget_is_tight(store, case, monkeypatch):
    _local_evidence(store, case)
    first = AskClient(lambda v: _answer(answer="最初の回答"))
    ask_case(store, case, "最初の質問", first)
    second = AskClient(lambda v: _answer())
    ask_case(store, case, "二番目の質問", second)
    assert [h["content"] for h in second.prompts[0]["history"]] == ["最初の質問", "最初の回答"]

    import context_budget, prompts
    third = AskClient(lambda v: _answer())
    no_history = {**second.prompts[0], "history": [], "question": "三番目の質問"}
    budget = context_budget.system_prompt_tokens(prompts.ASK_SYSTEM_PROMPT) + context_budget.estimate_tokens(
        json.dumps(no_history, ensure_ascii=False)) + 5
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", budget)
    result = ask_case(store, case, "三番目の質問", third)
    assert result.status == "answered" and third.prompts[0]["history"] == []
    assert result.coverage["history_dropped"] == 4 and len(third.prompts[0]["evidence"]) == 1


# --- モデル ---

def test_message_validates_its_role_and_round_trips():
    msg = Message.create(case_id="c", role="user", content="質問", referenced_ids=["e1"], meta={"k": 1})
    assert Message.from_dict(json.loads(json.dumps(msg.to_dict()))) == msg
    with pytest.raises(ModelError):
        Message.create(case_id="c", role="system", content="x")
    with pytest.raises(ModelError):
        Message.create(case_id="c", role="user", content="")


# --- 長すぎる入力は「接続できない」ではなく、長すぎると報告する ---

def test_an_over_long_general_question_is_reported_as_too_long_not_as_a_connection_failure():
    from ollama_client import OllamaPromptTooLongError
    from sessions import general_ask

    class TooLong:
        def chat(self, *a, **k):
            raise OllamaPromptTooLongError(9000, 5529)

    result = general_ask("ログ" * 5000, TooLong())
    assert result["status"] == "context_overflow"
    assert "9000" in result["error"] and "5529" in result["error"]


def test_an_over_long_case_prompt_is_reported_as_overflow(store, case):
    from ollama_client import OllamaPromptTooLongError

    _local_evidence(store, case)

    class TooLong:
        def chat(self, *a, **k):
            raise OllamaPromptTooLongError(9000, 5529)

    result = ask_case(store, case, "質問", TooLong())
    assert result.status == "context_overflow" and "5529" in result.error
