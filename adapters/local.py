"""ローカル読み取り調査ツールの仕様(ToolSpec)。実装は従来どおりactions.pyの関数で、ここでは移さない。

モデルが提案できる自動実行のツールはここに載せたものだけ(risk == "read_only_local")。ハンドラはregistry.pyが
actions.pyから遅延して解決する(schema.py→registry.py→actions.py→schema.pyの循環を避けるため)。
"""

from adapters.base import ToolSpec

LOG_SOURCES = ("recent", "errors", "kernel")

LOCAL_TOOL_SPECS = (
    ToolSpec(
        name="inspect_process",
        version="1",
        args_schema={"type": "object", "properties": {"pid": {"type": "integer"}}, "required": ["pid"]},
        risk="read_only_local",
    ),
    ToolSpec(name="list_processes", version="1", args_schema={"type": "object", "properties": {}}, risk="read_only_local"),
    ToolSpec(
        name="read_logs",
        version="1",
        args_schema={"type": "object", "properties": {"log_source": {"enum": list(LOG_SOURCES)}}, "required": ["log_source"]},
        risk="read_only_local",
    ),
    ToolSpec(name="list_services", version="1", args_schema={"type": "object", "properties": {}}, risk="read_only_local"),
    ToolSpec(
        name="inspect_service",
        version="1",
        args_schema={"type": "object", "properties": {"service_name": {"type": "string"}}, "required": ["service_name"]},
        risk="read_only_local",
    ),
)
