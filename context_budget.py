"""モデルに送るプロンプトがOllamaの入力上限に収まるようにする(予算管理)。

Ollamaは入力が上限(num_ctx 4096で2050トークン)を超えると、先頭4トークンだけを残して黙って切り詰める
(2026-10-21にjournalの`truncating input prompt limit=2050`で確認)。切り詰められた入力では指示文の大半と
最新のツール結果が失われるため、送る前に自分で収める。収まらなければ送らず、呼び出し側が明示的に停止する。

トークン数はOllamaから事前に取得できず、`prompt_eval_count`は切り詰め後の値なので実行中の校正には使えない。
実測値(散文とJSONで別々)に対して多めになる式を使う。
"""

import json
import math
from copy import deepcopy

import config

# Ollamaの入力上限は実測で num_ctx - 約2046(4096で2050。8192では6012トークンが切り詰められず通った)。
# 出力などに確保される分とみて2048を引き、さらに9割以内に収める。実測は2点のみなので、式は経験則。
_OLLAMA_RESERVED_TOKENS = 2048
_SAFETY = 0.9


class ContextOverflow(Exception):
    """システムプロンプトと最新のツール結果だけでも予算に収まらず、プロンプトを作れない。"""

    def __init__(self, required_tokens, budget_tokens):
        self.required_tokens = required_tokens
        self.budget_tokens = budget_tokens
        super().__init__(
            f"prompt needs about {required_tokens} tokens but at most {budget_tokens} fit; "
            "raise HUGINN_NUM_CTX or shrink the observation"
        )


# 実測(2026-10-21、Ollamaのprompt_eval_count/journal): 観測のJSONは約1.93〜1.98文字/トークン、英語の指示文は約4.0
# 文字/トークン(指示文3118文字=771トークン)。それぞれ数%〜十数%多めに見積もる。チャットテンプレート分の余裕も足す。
_JSON_CHARS_PER_TOKEN = 1.8
_PROSE_CHARS_PER_TOKEN = 3.5
_TEMPLATE_OVERHEAD_TOKENS = 32


# 数字・記号の多い文字列(アドレスとポートが並ぶ表、PIDの一覧など)は、1.8文字/トークンより細かく分かれる。
# 実測(2026-11-10、qwen3.5:4b): 接続の表(列名1回＋行)は1.49〜1.53文字/トークン(3426文字=2292トークン)。
# 数字は1文字ずつ、記号はおよそ2文字で1トークン強になるため、文字の種類ごとに数えた値も求め、大きい方を使う。
_DIGIT_TOKENS = 1.0
_LETTER_TOKENS = 0.34
_OTHER_ASCII_TOKENS = 0.65


def estimate_tokens(text: str, chars_per_token: float = _JSON_CHARS_PER_TOKEN) -> int:
    """観測のJSONを想定した概算。ASCII以外(全角など)は1文字1トークン以上として数える(安全側)。
    既定の比率のときは、文字の種類ごとの概算との大きい方を返す(数字・記号の多い入力で下回らないため)。"""
    ascii_chars = sum(1 for c in text if c.isascii())
    non_ascii = len(text) - ascii_chars
    by_length = ascii_chars / chars_per_token + non_ascii
    if chars_per_token != _JSON_CHARS_PER_TOKEN:
        return math.ceil(by_length)
    digits = sum(1 for c in text if c.isdigit() and c.isascii())
    letters = sum(1 for c in text if c.isascii() and c.isalpha())
    others = ascii_chars - digits - letters
    by_class = digits * _DIGIT_TOKENS + letters * _LETTER_TOKENS + others * _OTHER_ASCII_TOKENS + non_ascii
    return math.ceil(max(by_length, by_class))


def system_prompt_tokens(system_prompt: str) -> int:
    """英語の指示文(散文)の概算にテンプレート分を足した値。"""
    return estimate_tokens(system_prompt, _PROSE_CHARS_PER_TOKEN) + _TEMPLATE_OVERHEAD_TOKENS


def prompt_token_budget(num_ctx: int = None) -> int:
    """num_ctxを省略すると設定値。クライアントが別のnum_ctxで動くときは、そのクライアントの値を渡す。"""
    if config.PROMPT_TOKEN_BUDGET is not None:
        return config.PROMPT_TOKEN_BUDGET
    num_ctx = config.NUM_CTX if num_ctx is None else num_ctx
    return max(0, int((num_ctx - _OLLAMA_RESERVED_TOKENS) * _SAFETY))


def fit_observation(system_prompt: str, observation: dict, budget: int = None, render=None) -> tuple:
    """予算に収まるobservationのコピーと、何を省いたか(coverage)を返す。入力は変更しない。

    renderを渡すと、モデルへ実際に送る形(model_view.render_observation)に変換した後の大きさで判定する。
    返すviewは変換前の形のまま(呼び出し側が同じrenderで変換して送る)。

    省く順序: reference → 古いツール結果(最新は残す) → 接続一覧の末尾。
    収まらなければContextOverflow。証拠(evidence)そのものは呼び出し側が別に完全な形で保持する。
    """
    budget = prompt_token_budget() if budget is None else budget
    view = deepcopy(observation)
    coverage = {"trimmed": False, "reference_dropped": 0, "tool_results_dropped": [], "connections_dropped": 0}
    system_tokens = system_prompt_tokens(system_prompt)

    def total():
        shown = view if render is None else render(view)
        return system_tokens + estimate_tokens(json.dumps(shown, ensure_ascii=False))

    if total() <= budget:
        return view, coverage

    if view.get("reference"):
        coverage["reference_dropped"] = len(view["reference"])
        view["reference"] = []
    tool_results = view.get("tool_results") or []
    while total() > budget and len(tool_results) > 1:
        dropped = tool_results.pop(0)
        coverage["tool_results_dropped"].append(dropped.get("step"))
    connections = view.get("connections")
    if isinstance(connections, list):
        original = len(connections)
        while total() > budget and connections:
            connections.pop()
        coverage["connections_dropped"] = original - len(connections)

    if total() > budget:
        raise ContextOverflow(total(), budget)
    coverage["trimmed"] = True
    return view, coverage


def fit_case_view(system_prompt: str, view: dict, budget: int = None) -> tuple:
    """ケースについての質問用のビューを予算に収める。入力は変更しない。

    省く順序: 履歴(古い順)→過去の主張(古い順)→証拠(古い順)。証拠は、元々あった場合は最低1件(最新)を残す。
    収まらなければContextOverflow。残した証拠の参照名(E1...)はそのまま保つので、省かれた参照名は
    モデルに見せていないことになる(呼び出し側がそれを根拠として受け付けない)。
    """
    budget = prompt_token_budget() if budget is None else budget
    work = deepcopy(view)
    coverage = {"trimmed": False, "history_dropped": 0, "claims_dropped": 0, "evidence_dropped": 0}
    system_tokens = system_prompt_tokens(system_prompt)

    def total():
        return system_tokens + estimate_tokens(json.dumps(work, ensure_ascii=False))

    for key, counter, keep in (("history", "history_dropped", 0), ("claims", "claims_dropped", 0),
                               ("evidence", "evidence_dropped", 1 if view.get("evidence") else 0)):
        items = work.get(key) or []
        while total() > budget and len(items) > keep:
            items.pop(0)
            coverage[counter] += 1
    if total() > budget:
        raise ContextOverflow(total(), budget)
    coverage["trimmed"] = bool(coverage["history_dropped"] or coverage["claims_dropped"] or coverage["evidence_dropped"])
    return work, coverage
