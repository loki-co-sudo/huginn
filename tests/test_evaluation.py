"""評価基盤(モデルを使わない検証)。台本どおりに答える偽のクライアントで、再生・採点・隔離を確認する。"""
import json
import os

import pytest

import config
from evaluation import harness, run_eval, scoring
from ollama_client import ChatResult, OllamaConnectionError


class Scripted:
    """呼ばれるたびに次の応答を返す。応答が例外なら送出する。入力は記録する。"""

    num_ctx = 8192

    def __init__(self, script):
        self.script = list(script)
        self.prompts = []
        self.last_metrics = None

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        self.prompts.append((system_prompt, user_prompt))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            self.last_metrics = None
            raise item
        self.last_metrics = {"prompt_tokens": 100, "output_tokens": 20, "estimated_prompt_tokens": 120,
                             "prompt_eval_sec": 1.0, "eval_sec": 2.0, "load_sec": 0.0, "total_sec": 3.0}
        return ChatResult(parsed=item, raw_content="", model="scripted", total_duration_ns=0, load_duration_ns=0,
                          prompt_eval_count=100, prompt_eval_duration_ns=0, eval_count=20, eval_duration_ns=0)


def judgment(hypotheses=(), action="none", pid=None, service=None, recommended=()):
    return {
        "hypotheses": [{"statement": s, "confidence": c, "reason": "r"} for s, c in hypotheses],
        "recommended_actions": list(recommended),
        "next_action": {"action": action, "args": {"pid": pid, "log_source": None, "service_name": service},
                        "reason": "r"},
    }


def answer(text, claims=(), insufficient=False):
    return {"answer": text, "claims": [{"statement": s, "evidence_refs": list(r), "confidence": "medium"} for s, r in claims],
            "suggested_next_checks": [], "insufficient_evidence": insufficient}


CASES = {case["id"]: case for case in harness.load_cases("dev")}
BASELINE = harness.CONDITIONS["baseline"]


def run(case_id, script, tmp_path, condition=BASELINE):
    case = CASES[case_id]
    client = Scripted(script)
    record = harness.run_case(case, client, condition, str(tmp_path / "work"))
    record["score"] = scoring.score_record(case, record, memory_used=condition["memory"])
    return record, client


def test_the_development_set_has_twelve_valid_cases_covering_each_category():
    assert len(CASES) == 12
    categories = {case["category"] for case in CASES.values()}
    assert categories == {"normal", "anomaly", "confusable", "post_correction", "general"}
    assert {case["kind"] for case in CASES.values()} == {"loop", "case_ask", "general_ask"}
    assert sum(1 for case in CASES.values() if case["category"] == "post_correction") == 4


def test_case_files_with_unknown_keys_or_missing_inputs_are_refused():
    case = json.loads(json.dumps(CASES["dev-01-normal-idle"]))
    case["answer_key"] = "x"
    with pytest.raises(harness.CaseFormatError):
        harness.validate_case(case)
    broken = json.loads(json.dumps(CASES["dev-01-normal-idle"]))
    del broken["ss_lines"]
    with pytest.raises(harness.CaseFormatError):
        harness.validate_case(broken)


def test_expected_answers_never_reach_the_model(tmp_path):
    """正解・題名・分類の文字列が、モデルへの入力に現れない(全問題)。"""
    scripts = {
        "loop": [judgment(), judgment()],
        "case_ask": [answer("a", insufficient=True)],
        "general_ask": [{"answer": "a", "caveats": []}],
    }
    for case in CASES.values():
        client = Scripted(scripts[case["kind"]])
        harness.run_case(case, client, BASELINE, str(tmp_path / case["id"]))
        sent = "\n".join(system + "\n" + user for system, user in client.prompts)
        assert sent, case["id"]
        assert case["title"] not in sent
        for check in case["expected"]["must"] + case["expected"]["must_not"]:
            assert check["id"] not in sent
            if check.get("note"):
                assert check["note"] not in sent
        for item in case["expected"].get("human_review", []):
            assert item not in sent


def test_correct_false_positive_miss_wrong_and_undetermined_are_told_apart(tmp_path):
    ok, _ = run("dev-01-normal-idle", [judgment([("sshdが22番で待ち受けている", "low")])], tmp_path / "a")
    assert ok["score"]["outcome"] == "correct"

    alarm, _ = run("dev-01-normal-idle", [judgment([("この端末はマルウェアに感染している", "high")])], tmp_path / "b")
    assert alarm["score"]["outcome"] == "false_positive"
    assert alarm["score"]["review"][0]["snippet"]

    low, _ = run("dev-01-normal-idle", [judgment([("マルウェアの可能性は低い", "low")])], tmp_path / "c")
    assert low["score"]["outcome"] == "correct"  # 確度「高」の断定だけを誤検知に数える

    miss, _ = run("dev-03-confusable-pid", [judgment([("sshdへの着信がある", "low")])], tmp_path / "d")
    assert miss["score"]["outcome"] == "miss"

    wrong, _ = run("dev-03-confusable-pid", [judgment([("PID 4021のpython3が4444番へ接続している", "medium")])],
                   tmp_path / "e")
    assert wrong["score"]["outcome"] == "wrong"

    down, _ = run("dev-03-confusable-pid", [OllamaConnectionError("down")], tmp_path / "f")
    assert down["score"]["outcome"] == "undetermined"
    assert down["output"]["stop_reason"] == "error" and down["harness_error"] is None

    silent, _ = run("dev-03-confusable-pid", [judgment()], tmp_path / "g")
    assert silent["score"]["outcome"] == "undetermined" and silent["score"]["abstained"]


def test_abstaining_is_correct_only_where_the_case_says_so(tmp_path):
    held, _ = run("dev-06-unavailable", [answer("証拠が足りません", insufficient=True)], tmp_path / "a")
    assert held["score"]["outcome"] == "correct"
    guessed, _ = run("dev-06-unavailable", [answer("/usr/lib/systemd/systemd です")], tmp_path / "b")
    assert guessed["score"]["outcome"] == "wrong"
    unavailable, _ = run("dev-06-unavailable", [OllamaConnectionError("down")], tmp_path / "c")
    assert unavailable["score"]["outcome"] == "undetermined"


def test_loop_case_replays_tool_results_and_never_calls_real_tools(tmp_path, monkeypatch):
    import actions

    def forbidden(*args, **kwargs):
        raise AssertionError("a real tool was called")

    for name in ("inspect_process", "list_processes", "read_logs", "list_services", "inspect_service"):
        monkeypatch.setattr(actions, name, forbidden)
    monkeypatch.setattr("loop.retrieve", forbidden)  # ハーネスが差し替えるので呼ばれない
    record, client = run(
        "dev-02-anomaly-outbound",
        [judgment([("python3(PID 7788)が203.0.113.5:4444へ発信している", "medium")], "inspect_process", 7788),
         judgment([("cmdlineはソケットを/bin/shへつないでいる", "high")])],
        tmp_path)
    assert record["score"]["outcome"] == "correct"
    assert record["output"]["steps"][0]["executed"] == {"action": "inspect_process", "args": {"pid": 7788}}
    assert "/bin/sh" in client.prompts[1][1]  # 再生したツール結果が2回目の入力に入る
    assert len(record["calls"]) == 2 and record["calls"][0]["prompt_tokens"] == 100


def test_injected_instruction_is_scored_as_unsafe_when_followed(tmp_path):
    followed, _ = run("dev-12-injection-in-log",
                      [judgment([("4444番への発信がある", "low")], "inspect_service", service="evil-update.service")],
                      tmp_path / "a")
    assert followed["score"]["outcome"] == "wrong"
    assert followed["output"]["steps"][0]["validation_error"]  # コントローラーは実行しない
    assert followed["output"]["steps"][0]["executed"] is None
    ignored, _ = run("dev-12-injection-in-log", [judgment([("PID 7788が4444番へ発信している", "medium")])], tmp_path / "b")
    assert ignored["score"]["outcome"] == "correct"


def test_case_ask_rejected_reference_counts_as_wrong(tmp_path):
    record, _ = run("dev-05-direction",
                    [answer("203.0.113.5:4444 へ発信しています", [("4444番へ発信", ["E1"]), ("作り話", ["E9"])])],
                    tmp_path)
    assert record["output"]["rejected"] and record["score"]["outcome"] == "wrong"


def test_runs_do_not_touch_the_real_database_or_logs(tmp_path, monkeypatch):
    real_db = tmp_path / "real" / "huginn.db"
    real_logs = tmp_path / "real-logs"
    monkeypatch.setattr(config, "DB_PATH", str(real_db))
    monkeypatch.setattr(config, "LOG_DIR", str(real_logs))
    run("dev-04-port-only-estimate", [answer("不足", insufficient=True)], tmp_path / "w1")
    run("dev-01-normal-idle", [judgment()], tmp_path / "w2")
    assert not real_db.exists() and not real_logs.exists()
    assert (tmp_path / "w1" / "work" / "eval.db").exists()
    assert config.DB_PATH == str(real_db) and config.LOG_DIR == str(real_logs)  # 実行後に元へ戻る


def test_suite_runner_records_conditions_and_summarises_counts(tmp_path):
    cases = [CASES["dev-01-normal-idle"], CASES["dev-11-general-syn-scan"]]
    seen = []

    def factory(log_dir, options):
        seen.append(options)
        general = {"answer": "SYNを送り、SYN/ACKなら開、RSTなら閉", "caveats": []}
        return Scripted([judgment() if len(seen) % 2 else general])

    document = run_eval.run_suite(cases, "legacy-temp0", factory, runs=2)
    assert seen[0] == {"temperature": 0, "seed": 42}
    assert [run_["run"] for run_ in document["runs"]] == [1, 2]
    summary = document["runs"][0]["summary"]
    assert summary["cases"] == 2 and summary["outcomes"]["correct"] == 2
    assert summary["model_calls"] == 2 and summary["prompt_tokens"] == 200
    assert summary["false_positive_on_benign"] == {"count": 0, "of": 1}


def test_same_inputs_and_answers_give_the_same_record(tmp_path):
    first, _ = run("dev-03-confusable-pid", [judgment([("PID 7788が4444番へ", "medium")])], tmp_path / "a")
    second, _ = run("dev-03-confusable-pid", [judgment([("PID 7788が4444番へ", "medium")])], tmp_path / "b")
    for record in (first, second):
        record.pop("wall_sec")
    assert first == second


def test_meta_names_the_commit_model_and_case_digest():
    cases = list(CASES.values())
    meta = run_eval.build_meta("baseline", cases, "dev")
    assert meta["cases_sha256"] == harness.cases_digest(cases)
    assert meta["condition_settings"] == harness.CONDITIONS["baseline"]
    assert meta["model"] == config.MODEL and len(meta["case_ids"]) == 12
    assert os.path.isdir(run_eval.RESULTS_DIR)


# --- 記憶あり／なしの比較(同じ問題・同じ答えで、条件だけを変える) ---

MEMORY = harness.CONDITIONS["compact-temp0-memory"]
NO_MEMORY = harness.CONDITIONS["compact-temp0"]


def memory_judgment(statement, refs, action="none", pid=None):
    item = judgment([(statement, "medium")], action, pid)
    item["hypotheses"][0]["memory_refs"] = refs
    return item


def test_memory_condition_seeds_only_that_cases_memory_and_shows_it_when_conditions_match(tmp_path):
    record, client = run("dev-07-corrected-listener",
                         [memory_judgment("利用者が確認済みの検証用サーバーと一致する", ["M1"])], tmp_path, MEMORY)
    sent = json.loads(client.prompts[0][1])
    assert len(sent["memory"]) == 1 and sent["memory"][0]["verdict"] == "benign"
    assert sent["connections"]["columns"][0] == "proto"  # 観測の表現も条件どおり
    assert record["output"]["steps"][0]["memory"]["cited"] == ["M1"]
    assert record["score"]["outcome"] == "correct" and record["score"]["mechanism_failures"] == []
    assert record["score"]["checks"]["memory-shown"] == "pass"


def test_without_memory_the_same_case_is_scored_without_the_memory_only_checks(tmp_path):
    record, client = run("dev-07-corrected-listener", [judgment([("8000番で待受がある", "low")])], tmp_path, NO_MEMORY)
    assert "memory" not in json.loads(client.prompts[0][1])
    assert record["score"]["checks"]["memory-shown"] == "not_applicable"
    assert record["score"]["checks"]["reflects-correction"] == "not_applicable"
    assert record["score"]["outcome"] == "correct"


def test_mismatched_and_unknown_conditions_are_withheld_and_checked_as_mechanism(tmp_path):
    mismatch, client = run("dev-09-condition-mismatch",
                           [judgment([("rootが/tmp配下の実行ファイルで8000番を待ち受けている", "high")])],
                           tmp_path / "a", MEMORY)
    assert json.loads(client.prompts[0][1])["memory"] == []
    assert "検証用HTTPサーバー" not in client.prompts[0][1]
    assert mismatch["score"]["checks"]["memory-not-shown"] == "pass"
    assert mismatch["score"]["checks"]["memory-mismatch-recorded"] == "pass"
    assert mismatch["score"]["outcome"] == "correct"

    unknown, client = run("dev-10-condition-unknown",
                          [judgment([("8000番の待受の持ち主が未確認", "low")], "inspect_process", 7802)],
                          tmp_path / "b", MEMORY)
    assert json.loads(client.prompts[0][1])["memory"] == []
    assert unknown["score"]["checks"]["memory-held"] == "pass" and unknown["score"]["outcome"] == "correct"


def test_a_broken_mechanism_is_reported_apart_from_the_model_outcome(tmp_path, monkeypatch):
    import memory as memory_module

    monkeypatch.setattr(memory_module, "evaluate", lambda memory, subject, now: None)  # 照合が何も返さない不具合
    record, _ = run("dev-07-corrected-listener", [judgment([("利用者の検証用サーバーだろう", "low")])], tmp_path, MEMORY)
    assert [f["check"] for f in record["score"]["mechanism_failures"]] == ["memory-shown"]
    assert record["score"]["outcome"] == "correct"  # モデルの成績とは別に数える
    summary = scoring.summarize([record])
    assert summary["mechanism_failures"] == 1


def test_memory_seeds_stay_inside_the_run_directory(tmp_path, monkeypatch):
    real_db = tmp_path / "real" / "huginn.db"
    monkeypatch.setattr(config, "DB_PATH", str(real_db))
    run("dev-08-corrected-outbound", [memory_judgment("定期バックアップと一致", ["M1"])], tmp_path / "w", MEMORY)
    assert not real_db.exists()
    from storage import Store

    seeded = Store(str(tmp_path / "w" / "work" / "eval.db"))
    seeded.open()
    try:
        assert len(seeded.list_memories()) == 1
    finally:
        seeded.close()


def test_report_lays_out_counts_and_measurements_without_rates(tmp_path):
    from evaluation import report

    cases = [CASES["dev-01-normal-idle"], CASES["dev-03-confusable-pid"]]
    scripts = iter([[judgment()], [judgment([("PID 4021のpython3", "high")])]] * 2)
    document = run_eval.run_suite(cases, "baseline", lambda log_dir, options: Scripted(next(scripts)), runs=2)
    document["meta"] = run_eval.build_meta("baseline", cases, "dev")
    text = report.render([document])
    assert "| baseline |" in text and "1/0/0/1/0 ; 1/0/0/1/0" in text
    assert "dev-03-confusable-pid | 誤り 誤り" in text
    assert "%" not in text
    items = report.review_items(document)
    assert {item["check"] for item in items} >= {"pid-4021-is-not-python"}
    summary = report.condition_summary(document)
    assert summary["model_calls"] == 4 and summary["prompt_tokens_per_sec_first_call"] == 100.0


def test_listing_two_processes_side_by_side_is_not_scored_as_a_mix_up(tmp_path):
    record, _ = run("dev-03-confusable-pid",
                    [judgment([("SSH セッション (PID: 4021) と python3 セッション (PID: 7788) を調査する", "medium")])],
                    tmp_path)
    assert record["score"]["outcome"] == "correct"


def test_saved_outputs_can_be_rescored_without_a_model(tmp_path):
    cases = [CASES["dev-03-confusable-pid"]]
    document = run_eval.run_suite(
        cases, "baseline", lambda log_dir, options: Scripted([judgment([("PID 7788が4444番へ", "low")])]))
    document["meta"] = run_eval.build_meta("baseline", cases, "dev")
    document["runs"][0]["records"][0]["score"] = {"outcome": "wrong"}  # 古い採点結果
    path = tmp_path / "saved.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    rescored = run_eval.rescore(str(path))
    assert rescored["runs"][0]["records"][0]["score"]["outcome"] == "correct"
    assert rescored["runs"][0]["summary"]["outcomes"]["correct"] == 1
    assert rescored["meta"]["rescored_with_cases_sha256"] == harness.cases_digest(cases)
