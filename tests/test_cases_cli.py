import json
import os
import sys
from unittest.mock import patch

import pytest

import config
import loop
import main
from storage import Store
from tests.test_loop import OBSERVATION, ScriptedClient, _fake_inspect, _judgment


def run_cli(monkeypatch, capsys, *argv):
    monkeypatch.setattr(sys, "argv", ["main.py", *argv])
    code = main.main()
    out = capsys.readouterr()
    return code, out.out, out.err


def _new_case(monkeypatch, capsys, objective="不審な通信の調査"):
    code, out, _ = run_cli(monkeypatch, capsys, "--case-new", objective)
    assert code == 0
    return out.strip().splitlines()[-1]


def test_new_list_and_show_without_a_model(monkeypatch, capsys):
    case_id = _new_case(monkeypatch, capsys)
    code, out, _ = run_cli(monkeypatch, capsys, "--case-list")
    assert code == 0 and case_id in out and "不審な通信の調査" in out
    code, out, _ = run_cli(monkeypatch, capsys, "--case-show", case_id)
    assert code == 0 and "## 仮説（未確認）" in out and "不審な通信の調査" in out


def test_the_objective_is_masked_before_it_is_stored(monkeypatch, capsys):
    case_id = _new_case(monkeypatch, capsys, "調査 password=hunter2 を使う件")
    _, out, _ = run_cli(monkeypatch, capsys, "--case-show", case_id)
    assert "hunter2" not in out


def test_import_then_show_and_duplicate_import_is_reported(monkeypatch, capsys, tmp_path):
    case_id = _new_case(monkeypatch, capsys)
    obs = tmp_path / "obs.json"
    obs.write_text(json.dumps({"source": "ss -tunapH", "capture": {"kind": "fixture"}, "connections": [{"pid": 612, "process_name": "sshd"}]}), encoding="utf-8")
    code, out, err = run_cli(monkeypatch, capsys, "--case", case_id, "--case-import", str(obs))
    assert code == 0 and "取り込みました" in out
    code, out, err = run_cli(monkeypatch, capsys, "--case", case_id, "--case-import", str(obs))
    assert code == 0 and "重複" in out
    _, shown, _ = run_cli(monkeypatch, capsys, "--case-show", case_id)
    assert shown.count("import") >= 1 and "証拠一覧" in shown


def test_import_errors_are_reported_with_a_nonzero_exit_code(monkeypatch, capsys, tmp_path):
    case_id = _new_case(monkeypatch, capsys)
    bad = tmp_path / "bad.json"
    bad.write_text('{"connections": ', encoding="utf-8")
    code, _, err = run_cli(monkeypatch, capsys, "--case", case_id, "--case-import", str(bad))
    assert code == 2 and "JSON" in err
    code, _, err = run_cli(monkeypatch, capsys, "--case-import", str(bad))
    assert code == 2 and "--case" in err


def test_export_is_json_with_a_schema_version(monkeypatch, capsys):
    case_id = _new_case(monkeypatch, capsys)
    code, out, _ = run_cli(monkeypatch, capsys, "--case-export", case_id)
    data = json.loads(out)
    assert code == 0 and data["schema_version"] == 1 and data["case"]["id"] == case_id
    assert set(data) >= {"case", "runs", "evidence", "actions", "claims"}


def test_unknown_case_is_an_error(monkeypatch, capsys):
    for flag in ("--case-show", "--case-export", "--case-delete"):
        code, _, err = run_cli(monkeypatch, capsys, flag, "no-such-case")
        assert code == 2 and "見つかりません" in err


def test_delete_removes_the_case(monkeypatch, capsys):
    case_id = _new_case(monkeypatch, capsys)
    code, out, _ = run_cli(monkeypatch, capsys, "--case-delete", case_id)
    assert code == 0
    _, listing, _ = run_cli(monkeypatch, capsys, "--case-list")
    assert case_id not in listing


def test_purge_expired_runs_without_error(monkeypatch, capsys):
    _new_case(monkeypatch, capsys)
    code, out, _ = run_cli(monkeypatch, capsys, "--purge-expired")
    assert code == 0 and "0件" in out


def test_loop_without_a_case_never_touches_the_database(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)
    monkeypatch.setattr(main, "OllamaClient", lambda: ScriptedClient([_judgment("none")]))
    code, out, _ = run_cli(monkeypatch, capsys, "--loop")
    assert code == 0
    assert not os.path.exists(config.DB_PATH)
    assert json.loads(out)["storage"] is None


def test_loop_with_a_case_saves_and_a_later_run_may_observe_again(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: {612: "6120", 7788: "77880"}.get(pid))
    case_id = _new_case(monkeypatch, capsys)
    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)

    monkeypatch.setattr(main, "OllamaClient", lambda: ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")]))
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}), patch("loop.retrieve", return_value=[]):
        code, out, err = run_cli(monkeypatch, capsys, "--loop", "--case", case_id)
    assert code == 0 and json.loads(out)["storage"]["saved"] is True and "ケースに保存しました" in err

    # 意図した意味: 成功済みの観測は、再開した実行で再度取得できる(別の日時の証拠として履歴に残る)。
    # 重複として拒否するのは結果不明の操作だけ(下のテスト)。
    monkeypatch.setattr(main, "OllamaClient", lambda: ScriptedClient([_judgment("inspect_process", 7788), _judgment("none")]))
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": _fake_inspect}), patch("loop.retrieve", return_value=[]):
        code, out, _ = run_cli(monkeypatch, capsys, "--loop", "--case", case_id)
    assert json.loads(out)["stop_reason"] == "no_action"

    _, exported, _ = run_cli(monkeypatch, capsys, "--case-export", case_id)
    data = json.loads(exported)
    assert [a["status"] for a in data["actions"]] == ["succeeded", "succeeded"]
    assert len([e for e in data["evidence"] if e["source"] == "inspect_process"]) == 2


def test_loop_with_a_case_never_reruns_an_operation_whose_result_is_unknown(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("loop.config.LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: {612: "6120", 7788: "77880"}.get(pid))
    case_id = _new_case(monkeypatch, capsys)
    # 前回の実行が、inspect_processを開始した直後に落ちた状況(実行プロセスはもう居ない)。
    store = Store(config.DB_PATH)
    store.open()
    run = store.start_run(case_id, "m", "c", {"pid": 99999999, "boot_id": "old-boot", "start_time": "1"})
    store.begin_action(run.id, "inspect_process", {"pid": 7788, "expected_start_time": "77880", "expected_boot_id": "test-boot"})
    store.close()

    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)
    monkeypatch.setattr(main, "OllamaClient", lambda: ScriptedClient([_judgment("inspect_process", 7788)]))
    ran = []
    with patch.dict(loop.TOOL_HANDLERS, {"inspect_process": lambda **kw: ran.append(kw) or {"status": "ok"}}), patch(
        "loop.retrieve", return_value=[]
    ):
        code, out, _ = run_cli(monkeypatch, capsys, "--loop", "--case", case_id)
    assert json.loads(out)["stop_reason"] == "rejected" and ran == []  # 勝手に再実行しない

    _, shown, _ = run_cli(monkeypatch, capsys, "--case-show", case_id)
    assert "結果不明" in shown and "再実行していません" in shown


def test_loop_with_an_unknown_case_stops_before_calling_the_model(monkeypatch, capsys):
    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)
    monkeypatch.setattr(main, "OllamaClient", lambda: pytest.fail("the model must not be created"))
    code, _, err = run_cli(monkeypatch, capsys, "--loop", "--case", "no-such-case")
    assert code == 2 and "見つかりません" in err


def test_the_database_file_is_private(monkeypatch, capsys):
    _new_case(monkeypatch, capsys)
    assert oct(os.stat(config.DB_PATH).st_mode & 0o777) == "0o600"


# --- 単発の分析(--loopなし)も、送る前に予算へ収める ---

def test_one_shot_analysis_fits_the_prompt_and_reports_the_coverage(monkeypatch, capsys):
    big = {**OBSERVATION, "connections": OBSERVATION["connections"] + [{"pid": 2000 + i, "start_time": str(i)} for i in range(300)]}
    client = ScriptedClient([_judgment("none")])
    sent = []
    original = client.chat

    def spy(system_prompt, user_prompt, **kwargs):
        sent.append((system_prompt, user_prompt))
        return original(system_prompt, user_prompt, **kwargs)

    client.chat = spy
    monkeypatch.setattr(main, "_load_observation", lambda live: big)
    monkeypatch.setattr(main, "OllamaClient", lambda: client)
    code, out, err = run_cli(monkeypatch, capsys)
    assert code == 0
    import context_budget

    system, user = sent[0]
    assert context_budget.system_prompt_tokens(system) + context_budget.estimate_tokens(user) <= context_budget.prompt_token_budget()
    result = json.loads(out)
    assert result["input_coverage"]["connections_dropped"] > 0
    assert "一部のみ" in err


def test_one_shot_analysis_that_cannot_fit_never_calls_the_model(monkeypatch, capsys):
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", 10)
    client = ScriptedClient([_judgment("none")])
    monkeypatch.setattr(main, "_load_observation", lambda live: OBSERVATION)
    monkeypatch.setattr(main, "OllamaClient", lambda: client)
    code, _, err = run_cli(monkeypatch, capsys)
    assert code == 1 and client.calls == 0 and "context_overflow" in err


# --- Nmap XMLの取り込み ---

def test_import_nmap_then_show_dedupe_and_errors(monkeypatch, capsys, tmp_path):
    case_id = _new_case(monkeypatch, capsys)
    code, out, _ = run_cli(monkeypatch, capsys, "--case", case_id, "--case-import-nmap", "fixtures/nmap_sample.xml")
    assert code == 0 and "取り込みました" in out and "3件" in out
    code, out, _ = run_cli(monkeypatch, capsys, "--case", case_id, "--case-import-nmap", "fixtures/nmap_sample.xml")
    assert code == 0 and "重複" in out
    _, shown, _ = run_cli(monkeypatch, capsys, "--case-show", case_id)
    assert "192.0.2.10" in shown and "80/tcp http(推定)" in shown and "hunter2" not in shown

    bad = tmp_path / "cut.xml"
    bad.write_bytes(open("fixtures/nmap_sample.xml", "rb").read()[:300])
    code, _, err = run_cli(monkeypatch, capsys, "--case", case_id, "--case-import-nmap", str(bad))
    assert code == 2 and "XML" in err
    code, _, err = run_cli(monkeypatch, capsys, "--case-import-nmap", str(bad))
    assert code == 2 and "--case" in err


# --- ケースについての質問 ---

def _ask_client(respond):
    from ollama_client import ChatResult

    class C:
        model = "qwen3.5:4b"
        num_ctx = None

        def chat(self, system_prompt, user_prompt, format="json", timeout=None):
            return ChatResult(parsed=respond(json.loads(user_prompt)), raw_content="x", model="m", total_duration_ns=0,
                              load_duration_ns=0, prompt_eval_count=0, prompt_eval_duration_ns=0, eval_count=0,
                              eval_duration_ns=0)

    return C()


def test_case_ask_prints_the_answer_with_its_evidence_and_saves_the_conversation(monkeypatch, capsys):
    case_id = _new_case(monkeypatch, capsys)
    run_cli(monkeypatch, capsys, "--case", case_id, "--case-import-nmap", "fixtures/nmap_sample.xml")

    def respond(view):
        ref = next(e["ref"] for e in view["evidence"] if e["source"] == "nmap_host" and e["content"]["state"] == "up")
        return {"answer": "192.0.2.10ではsshが開いています。", "suggested_next_checks": ["80番の実体を確認する"],
                "insufficient_evidence": False,
                "claims": [{"statement": "sshが公開されている", "evidence_refs": [ref], "confidence": "medium"},
                           {"statement": "根拠のない主張", "evidence_refs": ["E99"], "confidence": "low"}]}

    monkeypatch.setattr(main, "OllamaClient", lambda: _ask_client(respond))
    code, out, err = run_cli(monkeypatch, capsys, "--case-ask", case_id, "--question", "何が動いていますか？")
    assert code == 0 and "192.0.2.10ではsshが開いています" in out
    assert "根拠" in out and "採用しなかった主張: 1件" in out and "80番の実体を確認する" in out

    _, shown, _ = run_cli(monkeypatch, capsys, "--case-show", case_id)
    assert "## 会話" in shown and "何が動いていますか" in shown and "sshが公開されている" in shown
    assert "根拠のない主張" not in shown.split("## 仮説（未確認）")[1].split("## ")[0]


def test_case_ask_reports_a_down_model_explicitly(monkeypatch, capsys):
    from ollama_client import OllamaConnectionError

    case_id = _new_case(monkeypatch, capsys)

    class Down:
        model = "m"
        num_ctx = None

        def chat(self, *a, **k):
            raise OllamaConnectionError("refused")

    monkeypatch.setattr(main, "OllamaClient", lambda: Down())
    code, out, err = run_cli(monkeypatch, capsys, "--case-ask", case_id, "--question", "質問")
    assert code == 1 and "モデルに接続できません" in err and "質問は保存しました" in err


def test_case_ask_needs_a_question_and_a_known_case(monkeypatch, capsys):
    case_id = _new_case(monkeypatch, capsys)
    code, _, err = run_cli(monkeypatch, capsys, "--case-ask", case_id)
    assert code == 2 and "--question" in err
    code, _, err = run_cli(monkeypatch, capsys, "--case-ask", "no-such-case", "--question", "q")
    assert code == 2 and "見つかりません" in err


# --- ケースなしの一般相談: DBに触れず、観測に基づかないことを明示する ---

def _general_client(answer="ポートスキャンはTCP接続の確立可否で開閉を判定します。", caveats=()):
    from ollama_client import ChatResult

    class C:
        model = "m"
        num_ctx = None
        seen = []

        def chat(self, system_prompt, user_prompt, format="json", timeout=None):
            C.seen.append(user_prompt)
            return ChatResult(parsed={"answer": answer, "caveats": list(caveats)}, raw_content="x", model="m",
                              total_duration_ns=0, load_duration_ns=0, prompt_eval_count=0,
                              prompt_eval_duration_ns=0, eval_count=0, eval_duration_ns=0)

    C.seen = []
    return C


def test_general_question_is_labelled_general_knowledge_and_never_touches_the_database(monkeypatch, capsys):
    client = _general_client()
    monkeypatch.setattr(main, "OllamaClient", lambda: client())
    code, out, err = run_cli(monkeypatch, capsys, "--ask", "nmapのSYNスキャンとは？ password=hunter2")
    assert code == 0 and "【一般知識】" in out and "観測に基づきません" in out
    assert "TCP接続" in out
    assert not os.path.exists(config.DB_PATH)
    assert "hunter2" not in "".join(client.seen)  # 質問はマスクして送る


def test_a_question_about_the_current_state_is_not_answered_from_general_knowledge(monkeypatch, capsys):
    client = _general_client(answer="一般論です")
    monkeypatch.setattr(main, "OllamaClient", lambda: client())
    code, out, err = run_cli(monkeypatch, capsys, "--ask", "今このPCで開いているポートは？")
    assert code == 0
    assert "現在の端末の状態" in out and "観測していません" in out and "--case-ask" in out
    assert not os.path.exists(config.DB_PATH)


def test_general_question_reports_a_down_model(monkeypatch, capsys):
    from ollama_client import OllamaConnectionError

    class Down:
        model = "m"
        num_ctx = None

        def chat(self, *a, **k):
            raise OllamaConnectionError("refused")

    monkeypatch.setattr(main, "OllamaClient", lambda: Down())
    code, _, err = run_cli(monkeypatch, capsys, "--ask", "質問")
    assert code == 1 and "モデルに接続できません" in err


def test_the_cli_says_the_question_is_too_long_for_a_general_ask(monkeypatch, capsys):
    from ollama_client import OllamaPromptTooLongError

    class TooLong:
        model = "m"
        num_ctx = None

        def chat(self, *a, **k):
            raise OllamaPromptTooLongError(9000, 5529)

    monkeypatch.setattr(main, "OllamaClient", lambda: TooLong())
    code, _, err = run_cli(monkeypatch, capsys, "--ask", "とても長い質問")
    assert code == 1 and "長すぎ" in err and "接続できません" not in err
