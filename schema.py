"""Phase 2のJSON Schema定義。Ollamaへのgrammar制約と応答のpost-hoc validationの両方で同じ辞書を使う。"""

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

# Phase 4: モデルが提案できるツールのallowlist。"none"は「追加調査は不要」を表す。
# actions.pyのACTIONS registryと一致させること(ここが唯一の許可リスト)。
ALLOWED_ACTION_NAMES = ["inspect_process", "none"]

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
            "description": "actionが'inspect_process'ならpidを指定。'none'ならnull。",
            "properties": {"pid": {"type": ["integer", "null"]}},
            "required": ["pid"],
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
