import inspect

import actions
import loop
import registry
import schema
from adapters.base import ToolSpec
from adapters.nmap_xml import NmapXmlAdapter


def test_the_model_facing_enum_comes_from_the_registry():
    assert schema.ALLOWED_ACTION_NAMES == [*registry.local_tool_names(), "none"]
    assert schema.NEXT_ACTION_SCHEMA["properties"]["action"]["enum"] == schema.ALLOWED_ACTION_NAMES
    assert schema.ALLOWED_LOG_SOURCES == list(registry.LOG_SOURCES)
    assert schema.NEXT_ACTION_SCHEMA["properties"]["args"]["properties"]["log_source"]["enum"] == [*registry.LOG_SOURCES, None]


def test_the_controllers_risk_and_handler_tables_come_from_the_registry():
    assert actions.RISK == registry.risks()
    assert set(loop.TOOL_HANDLERS) == set(registry.local_tool_names())
    for name, handler in loop.TOOL_HANDLERS.items():
        assert callable(handler) and handler is getattr(actions, name)


def test_every_local_tool_is_read_only_and_accepts_the_investigation_deadline():
    for name in registry.local_tool_names():
        assert registry.get_spec(name).risk == "read_only_local"
        assert "deadline" in inspect.signature(loop.TOOL_HANDLERS[name]).parameters


def test_log_sources_are_the_same_everywhere():
    assert set(actions._JOURNALCTL_ARGS) == set(registry.LOG_SOURCES)


def test_spec_arguments_are_a_subset_of_what_the_model_may_fill_in():
    allowed = set(schema.NEXT_ACTION_SCHEMA["properties"]["args"]["properties"])
    for name in registry.local_tool_names():
        spec = registry.get_spec(name)
        assert isinstance(spec, ToolSpec)
        assert set(spec.args_schema.get("properties", {})) <= allowed


def test_import_only_adapters_cannot_be_proposed_by_the_model():
    nmap = NmapXmlAdapter().spec
    assert nmap.name not in schema.ALLOWED_ACTION_NAMES
    assert nmap.name not in registry.local_tool_names()
    assert registry.import_adapters()[nmap.name].spec == nmap
    assert all(a.spec.risk == "import_only" for a in registry.import_adapters().values())


def test_an_unregistered_tool_is_unknown():
    import pytest

    with pytest.raises(KeyError):
        registry.get_spec("run_nmap")
    assert "run_nmap" not in registry.risks()
