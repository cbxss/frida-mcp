"""Tests that MCP calls reach the implementations, through a real client"""

import json
from unittest.mock import patch

import pytest
from mcp import Client

from frida_mcp.tools import mcp


@pytest.fixture(params=["2026-07-28", "legacy"])
def client(request):
    return Client(mcp, mode=request.param)


ARGUMENTS = [
    ("connect", "device.connect", {"target": "app"}, ("app", None, False, 15000)),
    (
        "connect",
        "device.connect",
        {"target": "app", "device_id": "abc", "spawn": True, "timeout_ms": 5000},
        ("app", "abc", True, 5000),
    ),
    ("spawn_and_attach", "device.spawn_and_attach", {"package": "app"}, ("app", None, 3000)),
    ("launch_app", "adb.launch_app", {"package": "app"}, ("app", None, None, 10000)),
    ("memory_write", "memory.memory_write", {"address": "0x1", "hex_bytes": "ff"}, ("0x1", "ff", None)),
    (
        "android_hook_method",
        "android.android_hook_method",
        {"class_name": "C", "method_name": "m", "dump_args": False, "dump_backtrace": True},
        ("C", "m", False, True, True, None),
    ),
    ("heap_search", "android.heap_search", {"class_name": "C"}, ("C", 10, None)),
    ("install_hook", "hooks.install_hook", {"js_code": "x", "session_id": "s1"}, ("x", None, "s1")),
    ("hook_native", "hooks.hook_native", {"module": "m", "offset": "0x1"}, ("m", "0x1", None, None)),
]


@pytest.mark.parametrize(("name", "target", "arguments", "expected"), ARGUMENTS)
async def test_arguments_and_defaults(client, name, target, arguments, expected):
    with patch(f"frida_mcp.{target}", return_value={"ok": True}) as mock:
        async with client:
            result = await client.call_tool(name, arguments)
    mock.assert_called_once_with(*expected)
    assert not result.is_error
    assert result.structured_content == {"ok": True}


@pytest.mark.parametrize("value", [[], [{"id": "a"}, {"id": "b"}]])
async def test_list_result_is_one_json_block(client, value):
    with patch("frida_mcp.device.list_devices", return_value=value):
        async with client:
            result = await client.call_tool("list_devices", {})
    assert [json.loads(block.text) for block in result.content] == [value]
    assert result.structured_content == {"result": value}


async def test_string_result(client):
    with patch("frida_mcp.memory.memory_read", return_value="deadbeef"):
        async with client:
            result = await client.call_tool("memory_read", {"address": "0x1000", "size": 4})
    assert result.structured_content == {"result": "deadbeef"}


async def test_failure_is_an_error_result_with_its_message(client):
    with patch("frida_mcp.memory.memory_read", side_effect=RuntimeError("Not connected. Use 'connect' tool first.")):
        async with client:
            result = await client.call_tool("memory_read", {"address": "0x1000", "size": 4})
    assert result.is_error
    assert "Use 'connect' tool first" in result.content[0].text


async def test_invalid_arguments_do_not_run_the_tool(client):
    with patch("frida_mcp.memory.memory_read") as mock:
        async with client:
            result = await client.call_tool("memory_read", {"address": "0x1000"})
    assert result.is_error
    mock.assert_not_called()


async def test_every_session_tool_takes_a_session_id():
    without = {
        "list_devices",
        "list_processes",
        "list_apps",
        "connect",
        "list_sessions",
        "get_pid",
        "launch_app",
        "stop_app",
        "spawn_and_attach",
    }
    tools = await mcp.list_tools()
    assert {t.name for t in tools if "session_id" not in t.input_schema["properties"]} == without
