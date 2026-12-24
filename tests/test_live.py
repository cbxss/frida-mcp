"""End-to-end tests: a real stdio server, attached to a real local process.

Needs Linux, permission to ptrace a sibling process (kernel.yama.ptrace_scope=0,
or root) and the compiled agent (cd agent && npm install && npm run build).
"""

import os
import subprocess
import sys

import pytest
from mcp import Client, StdioServerParameters

from frida_mcp.agent import get_agent_source, get_java_bridge_source

if sys.platform != "linux":
    pytest.skip("needs Linux", allow_module_level=True)
try:
    get_agent_source()
    get_java_bridge_source()
except FileNotFoundError as e:
    pytest.skip(str(e), allow_module_level=True)

@pytest.fixture
def targets():
    procs = [subprocess.Popen(["sleep", "300"]) for _ in range(2)]
    yield [proc.pid for proc in procs]
    for proc in procs:
        proc.kill()
        proc.wait()


@pytest.fixture
def target(targets):
    return targets[0]


@pytest.fixture(params=["auto", "legacy"])
def client(request, tmp_path):
    # connect always checks SELinux over adb, which a local process doesn't need.
    adb = tmp_path / "adb"
    adb.write_text("#!/bin/sh\necho Permissive\n")
    adb.chmod(0o755)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    params = StdioServerParameters(command=sys.executable, args=["-m", "frida_mcp.server"], env=env)
    return Client(params, mode=request.param)


async def test_attach_inspect_patch_and_hook(client, target):
    pid = target

    async with client:

        async def call(name, /, **arguments):
            result = await client.call_tool(name, arguments)
            assert not result.is_error, result.content[0].text
            return result.structured_content

        assert client.protocol_version == ("2025-11-25" if client.mode == "legacy" else "2026-07-28")

        result = await client.call_tool("memory_list_modules", {})
        assert result.is_error
        assert "Not connected" in result.content[0].text

        assert (await call("connect", target=str(pid), device_id="local"))["pid"] == pid
        assert (await call("is_connected"))["connected"] is True

        modules = (await call("memory_list_modules"))["result"]
        libc = next(m for m in modules if m["name"].startswith("libc.so"))
        assert (await call("get_module_base", name="libc.so"))["module"]["base"] == libc["base"]
        assert (await call("memory_list_exports", module_name=libc["name"]))["result"]

        # A persistent script owns the buffer, so it stays allocated.
        await call("install_hook", js_code="globalThis.p = Memory.allocUtf8String('frida-mcp-live'); send(p);")
        address = (await call("get_hook_messages", clear=True))["messages"][0]["payload"]
        assert (await call("memory_read", address=address, size=5))["result"] == b"frida".hex()
        assert (await call("memory_write", address=address, hex_bytes=b"FRIDA".hex()))["success"] is True
        assert (await call("memory_read", address=address, size=9))["result"] == b"FRIDA-mcp".hex()

        # Java is provided to scripts; this process just has no Java runtime.
        assert await call("run_script", js_code="send(Java.available)") == {"messages": [False]}

        await call("install_hook", js_code="send('hello')", name="greet")
        assert [h["name"] for h in (await call("list_hooks"))["result"]] == ["hook_0", "greet"]
        messages = (await call("get_hook_messages", clear=True))["messages"]
        assert [m["payload"] for m in messages] == ["hello"]
        assert (await call("uninstall_hooks"))["uninstalled"] == 2

        os.kill(pid, 9)
        for _ in range(50):
            if not (await call("is_connected"))["connected"]:
                break
        else:
            pytest.fail("the dead session is still reported as connected")
        assert (await call("disconnect"))["status"] == "disconnected"


async def test_two_sessions_at_once(client, targets):
    async with client:

        async def call(name, /, **arguments):
            result = await client.call_tool(name, arguments)
            assert not result.is_error, result.content[0].text
            return result.structured_content

        async def pid_of(**arguments):
            return (await call("run_script", js_code="send(Process.id)", **arguments))["messages"][0]

        first, second = [(await call("connect", target=str(pid), device_id="local"))["session_id"] for pid in targets]
        assert {s["id"]: s["active"] for s in (await call("list_sessions"))["result"]} == {first: False, second: True}

        # Each call reaches the process it names; the default is the last one connected.
        assert await pid_of(session_id=first) == targets[0]
        assert await pid_of(session_id=second) == targets[1]
        assert await pid_of() == targets[1]
        await call("switch_session", session_id=first)
        assert await pid_of() == targets[0]

        # Hooks belong to one session.
        await call("install_hook", js_code="send('one')", session_id=first)
        assert (await call("get_hook_messages", session_id=second))["count"] == 0
        assert (await call("get_hook_messages", session_id=first))["count"] == 1

        # Reconnecting to a process replaces only its own session.
        again = (await call("connect", target=str(targets[0]), device_id="local"))["session_id"]
        assert {s["id"] for s in (await call("list_sessions"))["result"]} == {again, second}

        assert (await call("disconnect", session_id=again))["active_session_id"] == second
        assert await pid_of() == targets[1]
