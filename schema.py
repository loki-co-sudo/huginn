"""Phase 2のJSON Schema定義。Ollamaへのgrammar制約と応答のpost-hoc validationの両方で同じ辞書を使う。"""

from copy import deepcopy

import registry

ANALYSIS_SCHEMA = {
    "type": "object",
    "properties": {
        "observations": {
            "type": "array",
            "description": "入力テキストから直接読み取れる事実のみ。推測を含めない。",
            "items": {"type": "string"},
        },
        "hypotheses": {
            "type": "array",
            "description": "observationsを根拠とした推測。事実と分離して示す。",
            "items": {
                "type": "object",
                "properties": {
                    "statement": {"type": "string"},
                    "confidence": {
                        "type": "string",
                        "enum": ["low", "medium", "high"],
                    },
                    "reason": {"type": "string"},
                },
                "required": ["statement", "confidence", "reason"],
                "additionalProperties": False,
            },
        },
        "recommended_actions": {
            "type": "array",
            "description": "次に人間または将来のツール呼び出しが検討すべき調査・対応の候補（自由記述）。",
            "items": {"type": "string"},
        },
    },
    "required": ["observations", "hypotheses", "recommended_actions"],
    "additionalProperties": False,
}

# Phase 3: observationsをPython側(observe.py)で確定させた場合に使う。
# モデルには「事実の書き起こし」をさせず、hypotheses / recommended_actionsだけを出させる
# (Phase 2実機テストで、モデルにss出力を読ませると接続の向き・ポートを取り違える例が
# 複数回観測されたため。詳細はHUGINN_CONCEPT.md 16章参照)。

# Phase 4/6.2/6.3: モデルが提案できるツールのallowlist。"none"は「追加調査は不要」を表す。
# registry.pyが唯一の登録元。actions.RISK・loop.TOOL_HANDLERSもそこから導く。
# 登録元はregistry.py(adapters/local.py)。ここはモデルに見せる列挙で、registryから導く。
ALLOWED_ACTION_NAMES = [*registry.local_tool_names(), "none"]

# journalctlのソース。actions.pyの_JOURNALCTL_SOURCESと一致させること。
ALLOWED_LOG_SOURCES = list(registry.LOG_SOURCES)

NEXT_ACTION_SCHEMA = {
    "type": "object",
    "description": (
        "追加調査が必要なら許可されたツールを1つ提案する。実行はしない --- "
        "Agent Controller側での検証・人間の判断を経て初めて実行される(HUGINN_CONCEPT.md 4.2/§8)。"
    ),
    "properties": {
        "action": {"type": "string", "enum": ALLOWED_ACTION_NAMES},
        "args": {
            "type": "object",
            "description": (
                "actionごとに使うフィールドだけ埋め、他はnullにする。"
                "'inspect_process'はpid、'read_logs'はlog_source、"
                "'inspect_service'はservice_name、"
                "'list_processes'/'list_services'/'none'は全てnull。"
            ),
            "properties": {
                "pid": {"type": ["integer", "null"]},
                "log_source": {"type": ["string", "null"], "enum": ALLOWED_LOG_SOURCES + [None]},
                "service_name": {"type": ["string", "null"]},
            },
            "required": ["pid", "log_source", "service_name"],
            "additionalProperties": False,
        },
        "reason": {"type": "string"},
    },
    "required": ["action", "args", "reason"],
    "additionalProperties": False,
}

JUDGMENT_SCHEMA = {
    "type": "object",
    "properties": {
        "hypotheses": ANALYSIS_SCHEMA["properties"]["hypotheses"],
        "recommended_actions": ANALYSIS_SCHEMA["properties"]["recommended_actions"],
        "next_action": NEXT_ACTION_SCHEMA,
    },
    "required": ["hypotheses", "recommended_actions", "next_action"],
    "additionalProperties": False,
}

# 記憶カードを見せた判断用。各仮説に、使った記憶カードのID(見せたものだけ)を挙げさせる。
# コントローラーが検証し、見せていないIDは取り除く(loop.py)。
JUDGMENT_SCHEMA_WITH_MEMORY = deepcopy(JUDGMENT_SCHEMA)
_memory_item = JUDGMENT_SCHEMA_WITH_MEMORY["properties"]["hypotheses"]["items"]
_memory_item["properties"]["memory_refs"] = {
    "type": "array",
    "description": "この仮説で使った記憶カードのid(入力のmemoryにあるものだけ)。使っていなければ空。",
    "items": {"type": "string"},
}
_memory_item["required"] = [*_memory_item["required"], "memory_refs"]

# R2: ケースについての質問への回答。根拠は、プロンプトで示した証拠の参照名(E1, E2, ...)で挙げさせ、
# コントローラーが検証する(示していない参照を含む主張は採用しない)。
ASK_SCHEMA = {
    "type": "object",
    "properties": {
        "answer": {"type": "string", "description": "質問への回答。証拠から言えることと推測を分けて書く。"},
        "claims": {
            "type": "array",
            "description": "回答の中の主張。それぞれ根拠とする証拠の参照名を1つ以上挙げる。",
            "items": {
                "type": "object",
                "properties": {
                    "statement": {"type": "string"},
                    "evidence_refs": {"type": "array", "items": {"type": "string"}},
                    "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
                },
                "required": ["statement", "evidence_refs", "confidence"],
                "additionalProperties": False,
            },
        },
        "suggested_next_checks": {"type": "array", "items": {"type": "string"}},
        "insufficient_evidence": {"type": "boolean", "description": "証拠だけでは質問に答えられないときtrue。"},
    },
    "required": ["answer", "claims", "suggested_next_checks", "insufficient_evidence"],
    "additionalProperties": False,
}

# R2: ケースなしの一般相談。観測に基づかない一般知識の回答。
GENERAL_ASK_SCHEMA = {
    "type": "object",
    "properties": {
        "answer": {"type": "string"},
        "caveats": {"type": "array", "items": {"type": "string"}, "description": "回答の限界や、確認が必要な前提。"},
    },
    "required": ["answer", "caveats"],
    "additionalProperties": False,
}
