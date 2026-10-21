"""R1: 保存済みの観測JSONをモデルなしで証拠として取り込む(IMPLEMENTATION_PLAN.md 第3節「重複インポート」)。

取り込み専用でツールは実行しない。利用者提供のJSONなので、既知の形だけを受け付け、全ての文字列を
パターンでマスクしてから保存する。同じworkspace・入力・parser_versionの再取り込みは重複として扱う。
"""

import json
import os

import config
import redaction
from adapters.base import AdapterError
from models import canonical_hash

PARSER_VERSION = "observation-import-1"
_ALLOWED_TOP_LEVEL = frozenset({
    "source", "capture", "collected_at", "connection_count_total", "connection_count_included",
    "connections", "tool_results",
})


class ObservationImportError(ValueError):
    """取り込めない入力(読めない・途中で切れた・過大・既知の形でない)。"""


def load_artifact_bytes(path: str) -> bytes:
    """サイズ上限を確認してから読む。過大なファイルは中身を読まずに拒否する。"""
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise ObservationImportError(f"cannot read {path}: {exc}") from exc
    if size > config.IMPORT_MAX_BYTES:
        raise ObservationImportError(f"{path} is {size} bytes; the limit is {config.IMPORT_MAX_BYTES}")
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as exc:
        raise ObservationImportError(f"cannot read {path}: {exc}") from exc


def load_observation_file(path: str) -> dict:
    data = load_artifact_bytes(path)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ObservationImportError(f"{path} is not valid JSON (truncated or damaged?): {exc}") from exc


def _validate(data):
    if not isinstance(data, dict):
        raise ObservationImportError("an observation must be a JSON object")
    unknown = set(data) - _ALLOWED_TOP_LEVEL
    if unknown:
        raise ObservationImportError(f"unknown fields: {sorted(unknown)}")
    connections = data.get("connections", [])
    if not isinstance(connections, list) or not all(isinstance(c, dict) for c in connections):
        raise ObservationImportError("connections must be a list of objects")
    tool_results = data.get("tool_results", [])
    if not isinstance(tool_results, list) or not all(isinstance(t, dict) for t in tool_results):
        raise ObservationImportError("tool_results must be a list of objects")


def import_observation(store, case, data):
    """観測を証拠として保存する。返り値は(証拠, 新規に作ったか)。"""
    _validate(data)
    masked, _ = redaction.redact_untrusted(data)
    return store.import_observation(
        case,
        masked,
        input_hash=canonical_hash(data),
        parser_version=PARSER_VERSION,
        redaction_version=redaction.REDACTION_VERSION,
    )


def import_artifact_file(store, case, adapter, path: str):
    """取り込み専用アダプターで外部ツールの保存済み出力を証拠として取り込む。返り値は(証拠のリスト, 新規か)。
    ケースの対象範囲は変えない(外部結果の本文から設定しない)。"""
    data = load_artifact_bytes(path)
    try:
        result = adapter.parse(data)
    except AdapterError as exc:
        raise ObservationImportError(f"{path}: {exc}") from exc
    from hashlib import sha256

    return store.import_evidence_set(
        case,
        result.evidence,
        input_hash=sha256(data).hexdigest(),
        parser_version=f"{adapter.spec.name}-{adapter.spec.version}",
        redaction_version=redaction.REDACTION_VERSION,
    )
