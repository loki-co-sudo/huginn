"""R1: 保存とモデル送信の前に使う共通マスク(IMPLEMENTATION_PLAN.md 第8節)。

マスクは完全な検出を保証しない。そのため(1)自由記述のフィールドに限定し、PID・boot ID・起動時刻・
unit名などの識別子は決して変えない(対象台帳と重複拒否がそれらに依存する)、(2)ツール結果を受け取った
時点で一度だけ適用し、保存する証拠とモデルへの入力を一致させる、(3)規則を変えたらREDACTION_VERSIONを上げる。
生の内容は保存しない。
"""

import re

REDACTION_VERSION = "redact-1"

# 値のあるキー: これらのキー配下の文字列だけをマスクする。識別子のキーは含めない。
FREE_TEXT_KEYS = frozenset({"cmdline", "lines", "stderr", "ExecStart", "description", "message"})

_SECRET_WORDS = r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential)s?"

_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL
)
_ASSIGNMENT = re.compile(
    rf"(?i)\b([a-z0-9_.-]*?{_SECRET_WORDS})([\"']?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"';,&)}}]+)"
)
# 文字列中の `--password VALUE` / `-token VALUE` 形式(空白区切り)。次が別のオプション(-で始まる)なら値ではない。
_CLI_OPTION = re.compile(rf"(?i)((?<![\w-])--?[a-z0-9_-]*{_SECRET_WORDS})(\s+)(?!-)([^\s\"';,&)}}]+)")
_BEARER = re.compile(r"(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=-]{8,})")
_URL_USERINFO = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)([^\s/@]+)(@)", re.IGNORECASE)
_KNOWN_TOKENS = [
    ("token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("token", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
]
_SECRET_OPTION = re.compile(rf"(?i)^--?[a-z0-9_-]*{_SECRET_WORDS}$")


def _mask(kind: str) -> str:
    return f"[REDACTED:{kind}]"


def _redact_text_counted(text: str) -> tuple:
    count = 0
    text, n = _PRIVATE_KEY.subn(_mask("private_key"), text)
    count += n
    text, n = _URL_USERINFO.subn(lambda m: m.group(1) + _mask("secret") + m.group(3), text)
    count += n
    text, n = _BEARER.subn(lambda m: m.group(1) + m.group(2) + _mask("token"), text)
    count += n
    text, n = _CLI_OPTION.subn(lambda m: m.group(1) + m.group(2) + _mask("secret"), text)
    count += n
    text, n = _ASSIGNMENT.subn(lambda m: m.group(1) + m.group(2) + _mask("secret"), text)
    count += n
    for kind, pattern in _KNOWN_TOKENS:
        text, n = pattern.subn(_mask(kind), text)
        count += n
    return text, count


def redact_text(text: str) -> str:
    """自由記述の文字列から秘密らしい値を伏せる。何度適用しても同じ結果になる。"""
    return _redact_text_counted(text)[0]


def _redact_argv(argv: list) -> tuple:
    out, count, i = [], 0, 0
    while i < len(argv):
        token = argv[i]
        if not isinstance(token, str):
            out.append(token)
            i += 1
            continue
        masked, n = _redact_text_counted(token)
        out.append(masked)
        count += n
        # `--password VALUE` のように値が次の要素に分かれる形式。次が別オプションなら値ではないので触らない。
        if (
            "=" not in token
            and _SECRET_OPTION.match(token)
            and i + 1 < len(argv)
            and isinstance(argv[i + 1], str)
            and not argv[i + 1].startswith("-")
        ):
            out.append(_mask("secret"))
            count += 1 if argv[i + 1] != _mask("secret") else 0
            i += 2
            continue
        i += 1
    return out, count


def _walk(value, in_free_text: bool) -> tuple:
    if isinstance(value, dict):
        out, total = {}, 0
        for key, item in value.items():
            if key == "cmdline" and isinstance(item, list):
                out[key], n = _redact_argv(item)
            else:
                out[key], n = _walk(item, in_free_text or key in FREE_TEXT_KEYS)
            total += n
        return out, total
    if isinstance(value, list):
        out, total = [], 0
        for item in value:
            masked, n = _walk(item, in_free_text)
            out.append(masked)
            total += n
        return out, total
    if isinstance(value, str) and in_free_text:
        return _redact_text_counted(value)
    return value, 0


def redact_tool_result(result):
    """ツール結果の自由記述フィールドだけを伏せたコピーと、伏せた箇所の数を返す。入力は変更しない。"""
    if not isinstance(result, (dict, list)):
        return result, 0
    return _walk(result, False)


def redact_untrusted(value):
    """利用者が与えたJSON(取り込み)用。未知のキーの下にも秘密が入り得るため、キーの許可リストに頼らず
    全ての文字列にパターンのマスクを適用する。パターンは値の代入形式や既知のトークン形式だけに反応するので、
    PID・boot ID・起動時刻・unit名などの識別子は変わらない。入力は変更しない。"""
    if isinstance(value, dict):
        out, total = {}, 0
        for key, item in value.items():
            if key == "cmdline" and isinstance(item, list):
                out[key], n = _redact_argv(item)
            else:
                out[key], n = redact_untrusted(item)
            total += n
        return out, total
    if isinstance(value, list):
        out, total = [], 0
        for item in value:
            masked, n = redact_untrusted(item)
            out.append(masked)
            total += n
        return out, total
    if isinstance(value, str):
        return _redact_text_counted(value)
    return value, 0
