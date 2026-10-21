"""Phase 2/3: 観測をHuginnに分析させ、schemaでvalidationする。"""

import json
from copy import deepcopy

import jsonschema

from ollama_client import OllamaClient, OllamaClientError
from prompts import ANALYSIS_SYSTEM_PROMPT, JUDGMENT_SYSTEM_PROMPT
from schema import ANALYSIS_SCHEMA, JUDGMENT_SCHEMA


class AnalysisValidationError(Exception):
    """モデル応答がANALYSIS_SCHEMAに適合しなかった。"""

    def __init__(self, raw_content, validation_error):
        self.raw_content = raw_content
        self.validation_error = validation_error
        super().__init__(f"Response failed schema validation: {validation_error}")


def analyze(text: str, client: OllamaClient = None) -> dict:
    client = client or OllamaClient()

    result = client.chat(ANALYSIS_SYSTEM_PROMPT, text, format=ANALYSIS_SCHEMA)

    try:
        jsonschema.validate(instance=result.parsed, schema=ANALYSIS_SCHEMA)
    except jsonschema.exceptions.ValidationError as exc:
        raise AnalysisValidationError(result.raw_content, exc) from exc

    return result.parsed


def judge(observation: dict, client: OllamaClient = None, timeout: float = None) -> dict:
    """Python側で確定済みのobservationを渡し、hypotheses/recommended_actionsだけをモデルに出させる(Phase 3)。"""
    client = client or OllamaClient()

    observation = deepcopy(observation)
    text = json.dumps(observation, ensure_ascii=False)
    # timeout(調査全体の残時間)はあるときだけ渡す。省略時は従来どおりクライアント既定値。
    extra = {} if timeout is None else {"timeout": timeout}
    result = client.chat(JUDGMENT_SYSTEM_PROMPT, text, format=JUDGMENT_SCHEMA, **extra)

    try:
        jsonschema.validate(instance=result.parsed, schema=JUDGMENT_SCHEMA)
    except jsonschema.exceptions.ValidationError as exc:
        raise AnalysisValidationError(result.raw_content, exc) from exc

    return {
        "observation": observation,
        "hypotheses": result.parsed["hypotheses"],
        "recommended_actions": result.parsed["recommended_actions"],
        "next_action": result.parsed["next_action"],
    }
