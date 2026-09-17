"""Phase 2: 観測テキストをHuginnに分析させ、schemaでvalidationする。"""

import jsonschema

from ollama_client import OllamaClient, OllamaClientError
from prompts import ANALYSIS_SYSTEM_PROMPT
from schema import ANALYSIS_SCHEMA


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
