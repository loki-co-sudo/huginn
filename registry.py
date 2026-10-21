"""ツールの唯一の登録元(IMPLEMENTATION_PLAN.md 第4節の方針)。

モデルへ見せる許可リスト(schema.py)、コントローラーの操作区分(actions.RISK)、ループのハンドラー表(loop.TOOL_HANDLERS)は
ここから導く。取り込み専用のアダプター(Nmap XMLなど)は`import_adapters()`に登録し、モデルが提案できる操作には
含まれない。ハンドラはactions.pyを遅延して解決する(循環importを避けるため)。
"""

from adapters.local import LOCAL_TOOL_SPECS, LOG_SOURCES  # noqa: F401  (LOG_SOURCESは再公開)
from adapters.nmap_xml import NmapXmlAdapter

_LOCAL = {spec.name: spec for spec in LOCAL_TOOL_SPECS}


def local_tool_names() -> list:
    return list(_LOCAL)


def get_spec(name: str):
    return _LOCAL[name]


def risks() -> dict:
    return {name: spec.risk for name, spec in _LOCAL.items()}


def local_handlers() -> dict:
    import actions  # 遅延import: actionsはschema経由で本モジュールを参照する

    return {name: getattr(actions, name) for name in _LOCAL}


def import_adapters() -> dict:
    adapters = [NmapXmlAdapter()]
    return {adapter.spec.name: adapter for adapter in adapters}
