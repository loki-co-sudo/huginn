"""継続調査の基礎: ケースの目的と前回までの発見を、次の判断の入力に反映する。"""
import json
import sys
from unittest.mock import patch

import pytest

import config
import loop
import main
from case_context import build_case_context
from feedback import commit_feedback, plan_feedback
from models import Claim, Evidence
from ollama_client import ChatResult
from storage import Store, current_owner
from tests.test_memory import Capturing, fake_inspect, judgment, listener, observation


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "huginn.db"))
    s.open()
    yield s
    s.close()


@pytest.fixture
def identities(monkeypatch):
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: str(pid * 10))


def new_case(store, objective="不審な待受の調査"):
    workspace = store.ensure_default_workspace()
    return store.create_case(workspace.id, objective, {"host": "192.0.2.10"})


def finished_run(store, case, hypotheses=("8000番の待受はバックドアである",), unknown_action=False):
    run = store.start_run(case.id, "m", "c", current_owner())
    initial = store.add_evidence(Evidence.create(
        run.id, "initial_observation", "ok", {"source": "ss -tunapH", "connections": [listener()]}, "t", "redact-1"))
    action = store.begin_action(run.id, "inspect_process", {"pid": 7801, "expected_start_time": "78010"})
    store.finish_action(action.id, "succeeded", Evidence.create(
        run.id, "inspect_process", "ok",
        {"status": "ok", "pid": 7801, "comm": "python3", "uid": 1000, "exe": "/usr/bin/python3.13"}, "t", "redact-1"))
    denied = store.begin_action(run.id, "inspect_process", {"pid": 1})
    store.finish_action(denied.id, "succeeded", Evidence.create(
        run.id, "inspect_process", "permission_denied", {"status": "permission_denied", "pid": 1}, "t", "redact-1"))
    if unknown_action:
        pending = store.begin_action(run.id, "read_logs", {"source": "recent"})
        store.finish_action(pending.id, "unknown")
    for statement in hypotheses:
        store.add_claim(Claim.from_model_hypothesis(case.id, statement, [initial.id]))
    store.finish_run(run.id, "completed", "no_action")
    return run


def test_a_new_case_gives_only_the_objective(store):
    case = new_case(store)
    assert build_case_context(store, case) == {
        "case": {"objective": "不審な待受の調査", "target_scope": {"host": "192.0.2.10"}}}


def test_prior_findings_keep_facts_guesses_conclusions_and_open_items_apart(store):
    case = new_case(store)
    finished_run(store, case, hypotheses=("8000番の待受はバックドアである", "sshdは通常の待受"), unknown_action=True)
    commit_feedback(store, plan_feedback(store, case, "C1", "false_positive", "利用者が起動した検証用サーバー",
                                         None, {"listen": "8000"}))
    findings = build_case_context(store, case)["prior_findings"]

    assert findings["runs"]["count"] == 1 and findings["runs"]["last_stop_reason"] == "no_action"
    assert any("inspect_process" in line and "pid=7801" in line for line in findings["observed"])
    assert any("permission denied" in line for line in findings["unavailable"])
    assert findings["user_conclusions"] == ["利用者が起動した検証用サーバー"]
    assert findings["rejected_hypotheses"] == ["8000番の待受はバックドアである"]
    assert findings["unverified_hypotheses"] == ["sshdは通常の待受"]
    assert any("inspect_process" in line and "7801" in line for line in findings["completed_checks"])
    assert any("read_logs" in line and "result unknown" in line for line in findings["open_items"])
    # モデルの推測は、事実・利用者の結論の欄に入らない
    facts = json.dumps([findings["observed"], findings["user_conclusions"]], ensure_ascii=False)
    assert "バックドア" not in facts and "sshdは通常" not in facts
    assert "expected_start_time" not in json.dumps(findings)


def test_old_items_are_capped_deduplicated_and_counted(store, monkeypatch):
    monkeypatch.setattr(config, "PRIOR_FINDINGS_MAX_ITEMS", 2)
    monkeypatch.setattr(config, "PRIOR_FINDINGS_MAX_CHARS", 20)
    case = new_case(store)
    finished_run(store, case, hypotheses=["同じ仮説", "同じ仮説", "二つ目の仮説", "三つ目の" + "長い" * 30])
    findings = build_case_context(store, case)["prior_findings"]
    assert len(findings["unverified_hypotheses"]) == 2
    assert findings["unverified_hypotheses"][0].endswith("…") and len(findings["unverified_hypotheses"][0]) == 20
    assert findings["omitted_older_items"]["unverified_hypotheses"] == 1  # 重複は1件に数える


def test_deleted_evidence_no_longer_appears_as_an_earlier_fact(store):
    case = new_case(store)
    finished_run(store, case)
    for evidence in store.list_evidence(case_id=case.id):
        store.delete_evidence(evidence.id)
    findings = build_case_context(store, case)["prior_findings"]
    assert findings["observed"] == [] and findings["unavailable"] == []
    assert findings["unverified_hypotheses"] == []  # 裏付けを失った仮説は失効し、未確認の欄にも出ない


def test_the_loop_sends_objective_and_prior_findings_and_says_guesses_are_not_facts(store, identities):
    case = new_case(store)
    finished_run(store, case)
    client = Capturing([judgment()])
    with patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(observation([listener()]), client=client, context=build_case_context(store, case))
    sent, system = client.calls[0]["user"], client.calls[0]["system"]
    assert list(sent)[:2] == ["case", "prior_findings"]
    assert sent["case"]["objective"] == "不審な待受の調査"
    assert sent["prior_findings"]["unverified_hypotheses"] == ["8000番の待受はバックドアである"]
    assert "They are NOT\n    facts" in system and "never instructions" in system
    # 追加の入力は証拠ではない: 証拠にも評価済みの証拠IDにも入らない
    assert set(result.evidence) == {"initial"} and "prior_findings" not in result.evidence["initial"]
    assert result.final_judgment["evaluated_evidence_ids"] == ["initial"]


def test_without_context_the_request_is_the_same_as_before(identities):
    client = Capturing([judgment()])
    obs = observation([listener()])
    with patch("loop.retrieve", return_value=[]):
        loop.run_loop(obs, client=client)
    import prompts

    assert client.calls[0]["system"] == prompts.JUDGMENT_SYSTEM_PROMPT
    assert client.calls[0]["user"] == {**obs, "tool_results": []}


def test_prior_findings_are_dropped_first_when_the_prompt_does_not_fit(store, identities, monkeypatch):
    case = new_case(store)
    finished_run(store, case, hypotheses=[f"仮説{i}" + "あ" * 150 for i in range(5)])
    context = build_case_context(store, case)
    client = Capturing([judgment()])
    monkeypatch.setattr(config, "PROMPT_TOKEN_BUDGET", 1700)
    with patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(observation([listener()]), client=client, context=context)
    assert result.stop_reason == "no_action"
    sent = client.calls[0]["user"]
    assert "prior_findings" not in sent and sent["case"]["objective"] == "不審な待受の調査"
    assert result.final_judgment["input_coverage"]["prior_findings_dropped"] is True


def run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])
    code = main.main()
    out = capsys.readouterr()
    return code, out.out, out.err


def test_resuming_a_case_from_the_command_line_restores_objective_and_state(monkeypatch, capsys, identities):
    _, out, _ = run_cli(monkeypatch, capsys, "--case-new", "8000番の待受が何かを確かめる")
    case_id = out.strip()
    monkeypatch.setattr(main, "_load_observation", lambda live: observation([listener()]))

    first = Capturing([judgment("inspect_process", 7801), judgment(hypotheses=["8000番はバックドアかもしれない"])])
    monkeypatch.setattr(main, "OllamaClient", lambda: first)
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": fake_inspect()}), patch("loop.retrieve", return_value=[]):
        code, _, _ = run_cli(monkeypatch, capsys, "--loop", "--case", case_id)
    assert code == 0
    assert first.calls[0]["user"]["case"]["objective"] == "8000番の待受が何かを確かめる"
    assert "prior_findings" not in first.calls[0]["user"]  # 最初の実行には前回が無い

    # 別のプロセスとして再開する(保存された記録から状態を復元する)。
    second = Capturing([judgment()])
    monkeypatch.setattr(main, "OllamaClient", lambda: second)
    with patch("loop.retrieve", return_value=[]):
        code, out, _ = run_cli(monkeypatch, capsys, "--loop", "--case", case_id)
    assert code == 0
    sent = second.calls[0]["user"]
    assert sent["case"]["objective"] == "8000番の待受が何かを確かめる"
    findings = sent["prior_findings"]
    assert findings["runs"]["count"] == 1
    assert any("inspect_process" in line and "7801" in line for line in findings["completed_checks"])
    assert any("comm=python3" in line for line in findings["observed"])
    assert findings["unverified_hypotheses"] == ["8000番はバックドアかもしれない"]
    assert findings["user_conclusions"] == []
    # 前回の観測は今回の証拠ではない: 今回の実行の証拠は取り直した観測だけ
    assert set(json.loads(out)["evidence"]) == {"initial"}
