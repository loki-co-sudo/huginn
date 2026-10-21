import pytest

import models
from models import Claim, Evidence
from reporting import render_case
from storage import Store

OWNER = {"pid": 99999999, "boot_id": "old-boot", "start_time": "1"}


@pytest.fixture
def store(tmp_path):
    s = Store(str(tmp_path / "db" / "huginn.db"))
    s.open()
    yield s
    s.close()


def _ev(store, run, source, result, **kw):
    status, coverage = models.evidence_status_for(result)
    ev = Evidence.create(run_id=run.id, source=source, status=status, content=result,
                         parser_version="p1", redaction_version="redact-1", coverage=coverage, **kw)
    return store.add_evidence(ev)


@pytest.fixture
def case_with_everything(store):
    ws = store.ensure_default_workspace()
    case = store.create_case(ws.id, "不審な通信の調査", {"host": "localhost"})
    run = store.start_run(case.id, "qwen3.5:4b", "cfg-1", OWNER)
    ok = _ev(store, run, "inspect_process", {"status": "ok", "pid": 7788, "comm": "python3"})
    gone = _ev(store, run, "inspect_process", {"status": "not_found", "pid": 4242})
    missing = _ev(store, run, "read_logs", {"status": "command_not_found", "command": "journalctl"})
    denied = _ev(store, run, "inspect_process", {"status": "permission_denied", "pid": 1})
    partial = _ev(store, run, "list_processes", {"status": "ok", "count": 442, "processes": [], "truncated": True, "omitted_count": 402})
    store.add_claim(Claim.from_model_hypothesis(case.id, "7788が外部と通信している", [ok.id]))
    store.add_claim(Claim.create(case.id, "conclusion", "sshdは正常", [ok.id], origin="user", verification_status="confirmed"))
    store.begin_action(run.id, "inspect_process", {"pid": 612})  # 開始したが終わっていない
    store.recover_interrupted_runs()  # 実行プロセスは居ない -> interrupted / unknown
    return case, run, {"ok": ok, "gone": gone, "missing": missing, "denied": denied, "partial": partial}


def test_report_has_the_sections_in_japanese(store, case_with_everything):
    case, _, _ = case_with_everything
    text = render_case(store, case.id)
    for heading in ("事実", "該当なし", "取得できなかったもの", "仮説（未確認）", "確認済みの結論", "未確認・結果不明の操作", "次の確認", "証拠一覧"):
        assert heading in text, heading
    assert "不審な通信の調査" in text


def test_not_found_is_shown_apart_from_failures(store, case_with_everything):
    case, _, ev = case_with_everything
    text = render_case(store, case.id)
    nf_section = text.split("## 該当なし")[1].split("## ")[0]
    fail_section = text.split("## 取得できなかったもの")[1].split("## ")[0]
    assert ev["gone"].id[:8] in nf_section and ev["gone"].id[:8] not in fail_section
    assert ev["missing"].id[:8] in fail_section and "journalctl" in fail_section
    assert ev["denied"].id[:8] in fail_section and "権限" in fail_section
    assert ev["ok"].id[:8] not in fail_section and ev["ok"].id[:8] not in nf_section


def test_truncated_evidence_is_flagged_as_partial(store, case_with_everything):
    case, _, ev = case_with_everything
    text = render_case(store, case.id)
    facts = text.split("## 事実")[1].split("## ")[0]
    assert ev["partial"].id[:8] in facts and "402" in facts and "一部" in facts


def test_hypotheses_are_unverified_and_confirmed_conclusions_are_separate(store, case_with_everything):
    case, _, _ = case_with_everything
    text = render_case(store, case.id)
    hyp = text.split("## 仮説（未確認）")[1].split("## ")[0]
    conf = text.split("## 確認済みの結論")[1].split("## ")[0]
    assert "7788が外部と通信している" in hyp and "モデル" in hyp
    assert "sshdは正常" in conf and "sshdは正常" not in hyp


def test_interrupted_runs_and_unknown_actions_are_not_shown_as_success(store, case_with_everything):
    case, run, _ = case_with_everything
    text = render_case(store, case.id)
    section = text.split("## 未確認・結果不明の操作")[1].split("## ")[0]
    assert "inspect_process" in section and "結果不明" in section and "再実行していません" in section
    assert run.id[:8] in section and "中断" in section


def test_next_checks_are_derived_from_the_state(store, case_with_everything):
    case, _, _ = case_with_everything
    nxt = render_case(store, case.id).split("## 次の確認")[1].split("## ")[0]
    assert "仮説" in nxt and "結果不明" in nxt and "一部" in nxt


def test_an_empty_case_renders_without_errors(store):
    ws = store.ensure_default_workspace()
    case = store.create_case(ws.id, "空のケース", {})
    text = render_case(store, case.id)
    assert "空のケース" in text and "（なし）" in text


def test_unknown_case_raises(store):
    with pytest.raises(KeyError):
        render_case(store, "no-such-case")
