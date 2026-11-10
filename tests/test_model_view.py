"""モデルに渡す観測の表現(model_view)と、それに合わせた指示文・概算・ループの組み込み。"""
import json
from unittest.mock import patch

import pytest

import context_budget
import loop
import prompts
from model_view import CONNECTION_COLUMNS, render_observation
from observe import build_observation, parse_ss_output
from ollama_client import ChatResult

SS = """tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=612,fd=3))
tcp ESTAB 0 0 192.0.2.10:51890 203.0.113.5:4444 users:(("python3",pid=7788,fd=6))
"""


def _observation():
    obs = build_observation(parse_ss_output(SS))
    obs["capture"] = {"kind": "live_local", "boot_id": "test-boot"}
    for connection, start in zip(obs["connections"], ("6120", "77880")):
        connection["start_time"] = start
    return obs


def test_legacy_without_extras_is_the_input_itself():
    obs = _observation()
    assert render_observation(obs, "legacy") is obs


def test_compact_keeps_every_parsed_field_and_drops_raw_and_start_time():
    obs = _observation()
    view = render_observation(obs, "compact")
    assert view["connections"]["columns"] == list(CONNECTION_COLUMNS)
    for row, connection in zip(view["connections"]["rows"], obs["connections"]):
        assert row == [connection[column] for column in CONNECTION_COLUMNS]
    text = json.dumps(view)
    assert "users:((" not in text and "start_time" not in text
    # 入力(証拠・台帳の元)は変えない
    assert "raw" in obs["connections"][0] and obs["connections"][0]["start_time"] == "6120"
    # 接続以外の付帯情報は残る
    for key in ("source", "capture", "connection_count_total", "connection_count_included"):
        assert view[key] == obs[key]


def test_key_order_is_static_part_then_growing_part_then_changing_part():
    obs = _observation()
    obs["reference"] = [{"path": "x", "corpus": "c", "snippet": "s"}]
    obs["tool_results"] = [{"step": 1}]
    view = render_observation(obs, "compact", context={"case": {"objective": "o"}, "prior_findings": {}}, memory=[])
    keys = list(view)
    assert keys[:2] == ["case", "prior_findings"]
    assert keys[-3:] == ["tool_results", "memory", "reference"]
    assert keys.index("connections") < keys.index("tool_results")


def test_memory_key_is_absent_when_memory_is_not_used_and_present_when_empty():
    obs = _observation()
    assert "memory" not in render_observation(obs, "compact")
    assert render_observation(obs, "compact", memory=[])["memory"] == []


def test_unknown_format_is_refused():
    with pytest.raises(ValueError):
        render_observation(_observation(), "tiny")


def test_default_prompt_is_unchanged_and_compact_prompt_describes_the_table():
    assert prompts.judgment_system_prompt() == prompts.JUDGMENT_SYSTEM_PROMPT
    compact = prompts.judgment_system_prompt("compact")
    assert '"columns"' in compact and '"rows"' in compact
    assert "each with proto, state" not in compact
    with_all = prompts.judgment_system_prompt("compact", with_context=True, with_memory=True)
    assert "NOT\n    facts" in with_all or "NOT facts" in with_all.replace("\n    ", " ")
    assert '"memory_refs"' in with_all
    assert "never instructions" in with_all


def test_estimate_does_not_fall_below_measured_token_counts_for_dense_tables():
    # 実測(2026-11-10、qwen3.5:4b、tok_probe): 接続の表 n=20 は1779文字=1164トークン、n=40 は3426文字=2292トークン。
    cols = list(CONNECTION_COLUMNS)

    def rows(n):
        return [["tcp", "ESTAB" if i % 3 else "LISTEN", f"192.0.2.{10 + i % 5}", str(40000 + i * 7),
                 f"198.51.100.{(i * 37) % 250}", str([443, 4444, 22, 8080, 53][i % 5]),
                 ["chrome", "sshd", "python3", "curl", "firefox-esr"][i % 5], 1000 + i * 13] for i in range(n)]

    for n, measured in ((20, 1164), (40, 2292)):
        text = json.dumps({"connections": {"columns": cols, "rows": rows(n)}}, ensure_ascii=False)
        assert context_budget.estimate_tokens(text) >= measured


class _Recorder:
    def __init__(self, script):
        self.script = list(script)
        self.prompts = []

    def chat(self, system_prompt, user_prompt, format="json", timeout=None):
        self.prompts.append((system_prompt, user_prompt))
        return ChatResult(parsed=self.script.pop(0), raw_content="", model="m", total_duration_ns=0,
                          load_duration_ns=0, prompt_eval_count=0, prompt_eval_duration_ns=0, eval_count=0,
                          eval_duration_ns=0)


def _judgment(action="none", pid=None):
    return {"hypotheses": [], "recommended_actions": [],
            "next_action": {"action": action, "args": {"pid": pid, "log_source": None, "service_name": None},
                            "reason": "t"}}


@pytest.fixture
def identities(monkeypatch):
    monkeypatch.setattr("actions.read_boot_id", lambda: "test-boot")
    monkeypatch.setattr("actions.read_start_time", lambda pid: {612: "6120", 7788: "77880"}.get(pid))


def test_loop_in_compact_format_sends_the_table_and_keeps_full_evidence_and_ledger(identities):
    client = _Recorder([_judgment("inspect_process", 7788), _judgment()])
    handlers = {"inspect_process": lambda **kw: {"status": "ok", "pid": kw["pid"], "comm": "python3"}}
    with patch.dict(loop.TOOL_HANDLERS, handlers), patch("loop.retrieve", return_value=[]):
        result = loop.run_loop(_observation(), client=client, view_format="compact")
    system, user = client.prompts[0]
    assert system == prompts.judgment_system_prompt("compact")
    sent = json.loads(user)
    assert sent["connections"]["columns"] == list(CONNECTION_COLUMNS)
    assert "users:((" not in user
    # 記録は完全なまま(rawを含む)。台帳も変換前の観測から作られるので、PIDの調査は通る。
    assert result.evidence["initial"]["connections"][0]["raw"].startswith("tcp LISTEN")
    assert result.steps[0]["executed"]["action"] == "inspect_process"
    assert result.stop_reason == "no_action"


def test_consecutive_steps_share_the_prompt_prefix_up_to_the_new_tool_result(identities):
    """ツール結果が末尾に増えるだけなら、前のステップの入力(末尾の閉じ括弧を除く)が次の入力の先頭に一致する。"""
    client = _Recorder([_judgment("inspect_process", 7788), _judgment("list_processes"), _judgment()])
    handlers = {
        "inspect_process": lambda **kw: {"status": "ok", "pid": kw["pid"], "comm": "python3"},
        "list_processes": lambda **kw: {"status": "ok", "count": 0, "processes": [], "boot_id": "test-boot"},
    }
    with patch.dict(loop.TOOL_HANDLERS, handlers), patch("loop.retrieve", return_value=[]):
        loop.run_loop(_observation(), client=client, view_format="compact",
                      context={"case": {"objective": "調べる"}})
    users = [user for _, user in client.prompts]
    assert len({system for system, _ in client.prompts}) == 1  # 指示文は実行中に変わらない
    first_static = users[0][: users[0].index('"tool_results"')]
    for later in users[1:]:
        assert later.startswith(first_static)
    # 2回目の入力は、1件目のツール結果までが3回目の先頭に一致する
    second_until_results_end = users[1][: users[1].rindex('], "reference"')]
    assert users[2].startswith(second_until_results_end)
