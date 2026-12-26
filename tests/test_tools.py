"""Tests for MCP tool definitions and schema validation"""

import asyncio

import pytest

from frida_mcp.tools import mcp

TOOLS = asyncio.run(mcp.list_tools())


class TestToolDefinitions:
    def test_all_tools_have_description(self):
        for tool in TOOLS:
            assert tool.description, f"Tool {tool.name} missing description"
            assert len(tool.description) > 10, f"Tool {tool.name} description too short"

    def test_all_parameters_described(self):
        for tool in TOOLS:
            for name, prop in tool.input_schema["properties"].items():
                assert prop.get("description"), f"Tool {tool.name}.{name} missing description"

    def test_all_tools_have_annotations_and_output_schema(self):
        for tool in TOOLS:
            assert tool.annotations is not None, tool.name
            assert tool.annotations.read_only_hint is not None, tool.name
            assert tool.output_schema or tool.name == "run_java", tool.name

    def test_names_are_snake_case(self):
        import re
        pattern = re.compile(r'^[a-z][a-z0-9_]*$')
        for tool in TOOLS:
            assert pattern.match(tool.name), \
                f"Tool name '{tool.name}' should be snake_case"


class TestExpectedTools:
    CORE_TOOLS = {
        "list_devices",
        "list_processes",
        "list_apps",
        "connect",
        "disconnect",
        "is_connected",
    }

    MEMORY_TOOLS = {
        "memory_list_modules",
        "memory_list_exports",
        "memory_search",
        "memory_read",
        "memory_write",
    }

    ANDROID_TOOLS = {
        "android_list_classes",
        "android_list_methods",
        "android_hook_method",
        "android_search_classes",
        "android_ssl_pinning_disable",
        "android_get_current_activity",
    }

    SCRIPTING_TOOLS = {
        "run_script",
        "run_java",
        "install_hook",
        "get_hook_messages",
        "uninstall_hooks",
    }

    @pytest.fixture
    def tool_names(self):
        return {tool.name for tool in TOOLS}

    def test_core_tools_exist(self, tool_names):
        missing = self.CORE_TOOLS - tool_names
        assert not missing, f"Missing core tools: {missing}"

    def test_memory_tools_exist(self, tool_names):
        missing = self.MEMORY_TOOLS - tool_names
        assert not missing, f"Missing memory tools: {missing}"

    def test_android_tools_exist(self, tool_names):
        missing = self.ANDROID_TOOLS - tool_names
        assert not missing, f"Missing Android tools: {missing}"

    def test_scripting_tools_exist(self, tool_names):
        missing = self.SCRIPTING_TOOLS - tool_names
        assert not missing, f"Missing scripting tools: {missing}"
