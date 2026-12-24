"""Tests for loading the compiled agent and the Java bridge"""

from unittest.mock import MagicMock

import pytest

from frida_mcp import agent, hooks


@pytest.fixture(autouse=True)
def clear_cache():
    agent.get_agent_source.cache_clear()
    agent.get_java_bridge_source.cache_clear()
    yield
    agent.get_agent_source.cache_clear()
    agent.get_java_bridge_source.cache_clear()


@pytest.fixture
def compiled(tmp_path, monkeypatch):
    """Stand-in compiled scripts, so these tests need no npm build"""
    (tmp_path / "agent.js").write_text("AGENT")
    (tmp_path / "bridge.js").write_text("BRIDGE")
    monkeypatch.setenv("FRIDA_MCP_AGENT_PATH", str(tmp_path / "agent.js"))
    monkeypatch.setenv("FRIDA_MCP_JAVA_BRIDGE_PATH", str(tmp_path / "bridge.js"))


def test_env_vars_override_paths(compiled):
    assert agent.get_agent_source() == "AGENT"
    assert agent.get_java_bridge_source() == "BRIDGE"


def test_missing_agent_says_how_to_build(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "_SEARCH_DIRS", [tmp_path])
    monkeypatch.delenv("FRIDA_MCP_AGENT_PATH", raising=False)
    with pytest.raises(FileNotFoundError, match="npm run build"):
        agent.get_agent_source()


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("Java.perform(f)", "BRIDGE\nJava.perform(f)"),
        ("send(1)", "send(1)"),
        ("📦\n1 /a.js\n✄\nJava", "📦\n1 /a.js\n✄\nJava"),
    ],
)
def test_bridge_added_only_when_needed(compiled, code, expected):
    fs = MagicMock()
    hooks.create_script(fs, code)
    fs.session.create_script.assert_called_once_with(expected)
