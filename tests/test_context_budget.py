import json

import pytest

import context_budget
from context_budget import ContextOverflow, estimate_tokens, fit_observation, prompt_token_budget

SYSTEM = "s" * 400


def _obs(n_connections=0, tool_results=(), reference=()):
    return {
        "source": "ss",
        "capture": {"kind": "live_local", "boot_id": "b"},
        "connections": [{"pid": 100 + i, "start_time": str(i), "peer": f"10.0.0.{i}:443"} for i in range(n_connections)],
        "tool_results": [dict(r) for r in tool_results],
        "reference": [dict(r) for r in reference],
    }


def _tr(step, size=50):
    return {"step": step, "action": "read_logs", "args": {"source": "recent"}, "result": {"status": "ok", "lines": ["x" * size]}}


def _tokens(system, obs):
    return context_budget.system_prompt_tokens(system) + estimate_tokens(json.dumps(obs, ensure_ascii=False))


# --- 概算: 実測より多めに見積もる ---

def test_estimate_is_conservative_for_ascii_json_and_japanese():
    assert estimate_tokens("a" * 1900) >= 1000  # 観測JSONは実測で約1.93文字/トークン
    assert estimate_tokens("日本語" * 100) >= 300  # 全角は1文字1トークン以上
    assert estimate_tokens("") == 0


def test_estimates_are_above_and_close_to_the_measured_token_counts():
    # Ollamaで実測: 指示文3118文字=771トークン(散文)。観測JSON 16065文字=8311トークン、17419文字(+参照)=8781トークン。
    system = context_budget.system_prompt_tokens("s" * 3118)
    assert 771 <= system <= 771 * 1.4
    for chars, truth in [(16065, 8311), (17419, 8781)]:
        est = estimate_tokens("a" * chars)
        assert truth <= est <= truth * 1.25


def test_budget_is_derived_from_num_ctx_and_can_be_overridden(monkeypatch):
    monkeypatch.setattr("config.NUM_CTX", 4096)
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", None)
    # Ollamaは入力をnum_ctx-約2046(4096で2050)を超えると黙って切り詰める。その手前(9割)に収める。
    assert prompt_token_budget() == int((4096 - 2048) * 0.9) == 1843
    monkeypatch.setattr("config.NUM_CTX", 8192)
    assert prompt_token_budget() == int((8192 - 2048) * 0.9) == 5529
    monkeypatch.setattr("config.NUM_CTX", 1024)
    assert prompt_token_budget() == 0  # 負にならない(何も入らないのでContextOverflowになる)
    monkeypatch.setattr("config.PROMPT_TOKEN_BUDGET", 1234)
    assert prompt_token_budget() == 1234


# --- 収まるなら何も削らない ---

def test_an_observation_that_fits_is_returned_unchanged():
    obs = _obs(3, [_tr(1)], [{"path": "p", "corpus": "c", "snippet": "s"}])
    view, coverage = fit_observation(SYSTEM, obs, budget=5000)
    assert view == obs and view is not obs
    assert coverage == {"trimmed": False, "reference_dropped": 0, "tool_results_dropped": [], "connections_dropped": 0}


# --- 削る順序: reference -> 古いツール結果 -> 接続の末尾。最新のツール結果は残す ---

def test_reference_is_dropped_first():
    obs = _obs(2, [_tr(1)], [{"path": "p", "corpus": "c", "snippet": "z" * 800}])
    budget = _tokens(SYSTEM, {**obs, "reference": []}) + 5
    view, coverage = fit_observation(SYSTEM, obs, budget=budget)
    assert view["reference"] == [] and coverage["reference_dropped"] == 1
    assert len(view["tool_results"]) == 1 and len(view["connections"]) == 2


def test_older_tool_results_go_before_connections_and_the_newest_is_kept():
    obs = _obs(4, [_tr(1, 600), _tr(2, 600), _tr(3, 60)])
    budget = _tokens(SYSTEM, {**obs, "tool_results": [obs["tool_results"][2]]}) + 5
    view, coverage = fit_observation(SYSTEM, obs, budget=budget)
    assert [r["step"] for r in view["tool_results"]] == [3]
    assert coverage["tool_results_dropped"] == [1, 2]
    assert len(view["connections"]) == 4 and coverage["connections_dropped"] == 0


def test_connections_are_trimmed_from_the_tail_when_still_over():
    obs = _obs(40, [_tr(1, 60)])
    budget = _tokens(SYSTEM, _obs(10, [_tr(1, 60)])) + 5
    view, coverage = fit_observation(SYSTEM, obs, budget=budget)
    assert len(view["tool_results"]) == 1  # 最新のツール結果は削らない
    assert 0 < len(view["connections"]) < 40
    assert view["connections"] == obs["connections"][: len(view["connections"])]  # 先頭から残す
    assert coverage["connections_dropped"] == 40 - len(view["connections"])
    assert _tokens(SYSTEM, view) <= budget


def test_the_result_always_fits_the_budget_when_it_returns():
    for n in (0, 5, 60):
        for k in (0, 2, 5):
            obs = _obs(n, [_tr(i + 1, 80) for i in range(k)], [{"path": "p", "corpus": "c", "snippet": "r" * 300}])
            budget = 400
            try:
                view, _ = fit_observation(SYSTEM, obs, budget=budget)
            except ContextOverflow:
                continue
            assert _tokens(SYSTEM, view) <= budget


# --- 収まらないときは送らない ---

def test_overflow_when_the_system_prompt_and_newest_result_alone_do_not_fit():
    obs = _obs(0, [_tr(1, 5000)])
    with pytest.raises(ContextOverflow) as exc_info:
        fit_observation(SYSTEM, obs, budget=300)
    assert exc_info.value.required_tokens > exc_info.value.budget_tokens == 300


def test_overflow_when_the_system_prompt_alone_exceeds_the_budget():
    with pytest.raises(ContextOverflow):
        fit_observation("s" * 5000, _obs(0), budget=100)


def test_input_is_not_mutated():
    obs = _obs(30, [_tr(1, 400), _tr(2, 400)], [{"path": "p", "corpus": "c", "snippet": "r" * 500}])
    snapshot = json.dumps(obs, sort_keys=True)
    fit_observation(SYSTEM, obs, budget=600)
    assert json.dumps(obs, sort_keys=True) == snapshot
