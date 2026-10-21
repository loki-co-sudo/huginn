"""アダプターの共通契約(最小)。R2で、取り込み専用のアダプターから使い始める。

取り込み専用のアダプターは`execute`を公開しない(外部ツールを実行する能力を持たない)。
ローカル調査関数(actions.py)をこの契約へ移す作業と、registry.pyによる許可リストの統合は後続。
"""

from dataclasses import dataclass, field


class AdapterError(ValueError):
    """アダプターが入力を取り込めない(不正・途中・危険・過大)。"""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    version: str
    args_schema: dict
    risk: str  # "import_only" | "read_only_local" | ...(actions.RISKと同じ区分に揃える)
    limits: dict = field(default_factory=dict)


@dataclass
class EvidenceDraft:
    """まだ保存されていない証拠。保存層がrun_idなどを付けてEvidenceにする。"""

    source: str
    status: str
    content: dict
    coverage: dict
    target: dict = None


@dataclass
class ToolResult:
    status: str  # "ok" | "partial" | "error"
    evidence: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    exit_code: int = None
    started_at: float = None
    ended_at: float = None
    truncation: dict = field(default_factory=dict)
