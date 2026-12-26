"""MCP server and tool definitions.

Each tool is a thin typed wrapper: the signature is the input schema, and the
implementation lives in the module of the same area (device, memory, ...).
"""

import functools
import inspect
import json
from collections.abc import Callable
from threading import Lock
from typing import Annotated, Any

from mcp.server import MCPServer
from mcp.server.caching import CacheHint
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import CallToolResult, TextContent, ToolAnnotations
from pydantic import Field

from . import __version__, adb, android, device, files, hooks, memory
from .session import registry

mcp = MCPServer(
    "frida-mcp",
    title="Frida MCP",
    version=__version__,
    instructions=(
        "Call connect (or spawn_and_attach) before any memory, Java, hook or file tool. "
        "Several sessions can be open at once. Pass the session_id that connect returned to choose one; "
        "without it, a tool acts on the active session, which is the last one connected or switched to."
    ),
    # The tool list is fixed for the life of the process.
    cache_hints={"tools/list": CacheHint(ttl_ms=3_600_000, scope="public")},
)

# The SDK runs sync tools on worker threads. Tools share the active session, so
# they run one at a time.
_call_lock = Lock()

READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)
ADDITIVE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=False)

DeviceId = Annotated[str | None, Field(description="Device ID (optional, defaults to USB)")]
SessionId = Annotated[
    str | None, Field(description="Session ID from connect or list_sessions (optional, defaults to the active session)")
]
Package = Annotated[str, Field(description="App package name (e.g., 'com.spotify.music')")]
ClassName = Annotated[str, Field(description="Full Java class name (e.g., 'javax.crypto.Cipher')")]
Address = Annotated[str, Field(description="Memory address (e.g., '0x12345678')")]


def tool(description: str, annotations: ToolAnnotations) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Register a function as an MCP tool.

    The result is sent as one JSON text block and as structured content. A failure
    is raised as ToolError, because the SDK hides the text of any other exception
    from the client.
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(fn)
        returns = signature.return_annotation
        is_object = returns == dict[str, Any]

        @functools.wraps(fn)
        def wrapper(**kwargs: Any) -> CallToolResult:
            try:
                with _call_lock:
                    result = fn(**kwargs)
                text = json.dumps(result, indent=2, default=str)
            except Exception as e:
                raise ToolError(str(e) or type(e).__name__) from e
            data = json.loads(text)
            return CallToolResult(
                content=[TextContent(type="text", text=text)],
                structured_content=data if is_object else {"result": data},
            )

        # Publishes `returns` as the output schema.
        wrapper.__signature__ = signature.replace(return_annotation=Annotated[CallToolResult, returns])
        mcp.tool(description=description, annotations=annotations)(wrapper)
        return fn

    return decorator


# Connection and sessions

@tool("List all available Frida devices (USB, remote, local)", READ_ONLY)
def list_devices() -> list[dict[str, Any]]:
    return device.list_devices()


@tool("List running processes on a device", READ_ONLY)
def list_processes(device_id: DeviceId = None) -> list[dict[str, Any]]:
    return device.list_processes(device_id)


@tool("List installed applications on a device", READ_ONLY)
def list_apps(device_id: DeviceId = None) -> list[dict[str, Any]]:
    return device.list_apps(device_id)


@tool(
    "Connect to an app by bundle ID, name, or PID. Must call this before using other tools. Existing sessions to other processes stay connected. When spawn=True, uses reliable adb-based launch instead of Frida spawn.",
    DESTRUCTIVE,
)
def connect(
    target: Annotated[str, Field(description="App bundle ID, process name, or PID")],
    device_id: DeviceId = None,
    spawn: Annotated[bool, Field(description="Spawn the app fresh (force stop + launch) before attaching")] = False,
    timeout_ms: Annotated[int, Field(description="Timeout for waiting for app/Java to be ready in ms")] = 15000,
) -> dict[str, Any]:
    return device.connect(target, device_id, spawn, timeout_ms)


@tool("Disconnect a session. Without session_id, disconnects the active one.", DESTRUCTIVE)
def disconnect(session_id: SessionId = None) -> dict[str, Any]:
    return device.disconnect(session_id)


@tool("Check if Frida session is still alive and healthy. Returns connection status, PID, and device info.", READ_ONLY)
def is_connected(session_id: SessionId = None) -> dict[str, Any]:
    return device.is_connected(session_id)


@tool("List all active Frida sessions. Supports multi-device workflows.", READ_ONLY)
def list_sessions() -> list[dict[str, Any]]:
    return registry.list_sessions()


@tool("Switch to a different active session by ID. Use list_sessions to see available sessions.", ADDITIVE)
def switch_session(
    session_id: Annotated[str, Field(description="Session ID to switch to")],
) -> dict[str, Any]:
    return device.switch_session(session_id)


# App lifecycle (ADB)

@tool("Get PID of a running app by package name. Useful before attaching with connect().", READ_ONLY)
def get_pid(package: Package, device_id: DeviceId = None) -> dict[str, Any]:
    return adb.get_pid(package, device_id)


@tool("Launch an app via adb and return its PID (smart wait - polls for process).", ADDITIVE)
def launch_app(
    package: Package,
    activity: Annotated[str | None, Field(description="Specific activity to launch (optional)")] = None,
    device_id: DeviceId = None,
    timeout_ms: Annotated[int, Field(description="Timeout for waiting for PID in ms")] = 10000,
) -> dict[str, Any]:
    return adb.launch_app(package, activity, device_id, timeout_ms)


@tool("Force stop an app by package name", DESTRUCTIVE)
def stop_app(package: Package, device_id: DeviceId = None) -> dict[str, Any]:
    return adb.stop_app(package, device_id)


@tool("Force stop app, launch fresh, and attach Frida in one step.", DESTRUCTIVE)
def spawn_and_attach(
    package: Package,
    device_id: DeviceId = None,
    wait_ms: Annotated[int, Field(description="Time to wait for app to start in ms")] = 3000,
) -> dict[str, Any]:
    return device.spawn_and_attach(package, device_id, wait_ms)


# Memory

@tool("List all loaded modules (libraries) in the process", READ_ONLY)
def memory_list_modules(session_id: SessionId = None) -> list[dict[str, Any]]:
    return memory.memory_list_modules(session_id)


@tool("List exports (functions) from a specific module", READ_ONLY)
def memory_list_exports(
    module_name: Annotated[str, Field(description="Name of the module (e.g., 'libc.so')")],
    session_id: SessionId = None,
) -> list[dict[str, Any]]:
    return memory.memory_list_exports(module_name, session_id)


@tool("Search process memory for a pattern", READ_ONLY)
def memory_search(
    pattern: Annotated[str, Field(description="Hex pattern (e.g., '41 42 43') or string to search")],
    is_string: Annotated[bool, Field(description="Treat pattern as string instead of hex")] = False,
    session_id: SessionId = None,
) -> list[dict[str, Any]]:
    return memory.memory_search(pattern, is_string, session_id)


@tool("Read memory at a specific address. Returns a hex string.", READ_ONLY)
def memory_read(
    address: Address,
    size: Annotated[int, Field(description="Number of bytes to read")],
    session_id: SessionId = None,
) -> str:
    return memory.memory_read(address, size, session_id)


@tool("Write bytes to memory address (for patching)", DESTRUCTIVE)
def memory_write(
    address: Address,
    hex_bytes: Annotated[str, Field(description="Hex bytes to write (e.g., 'deadbeef')")],
    session_id: SessionId = None,
) -> dict[str, Any]:
    return memory.memory_write(address, hex_bytes, session_id)


@tool("Get base address of a module by name (partial match). Returns {module: {name, base, size, path}}", READ_ONLY)
def get_module_base(
    name: Annotated[str, Field(description="Module name or partial match (e.g., 'akamai', 'libc')")],
    session_id: SessionId = None,
) -> dict[str, Any]:
    return memory.get_module_base(name, session_id)


# Android

@tool("List loaded Java classes, optionally filtered by pattern", READ_ONLY)
def android_list_classes(
    pattern: Annotated[str | None, Field(description="Filter pattern (e.g., 'crypto', 'javax')")] = None,
    session_id: SessionId = None,
) -> list[str]:
    return android.android_list_classes(pattern, session_id)


@tool("List methods of a Java class", READ_ONLY)
def android_list_methods(class_name: ClassName, session_id: SessionId = None) -> list[str]:
    return android.android_list_methods(class_name, session_id)


@tool("Hook a Java method to monitor calls. Logs arguments, return values, and optionally backtraces.", ADDITIVE)
def android_hook_method(
    class_name: ClassName,
    method_name: Annotated[str, Field(description="Method name (or '*' for all methods)")],
    dump_args: Annotated[bool, Field(description="Log arguments")] = True,
    dump_return: Annotated[bool, Field(description="Log return value")] = True,
    dump_backtrace: Annotated[bool, Field(description="Log stack trace")] = False,
    session_id: SessionId = None,
) -> dict[str, Any]:
    return android.android_hook_method(class_name, method_name, dump_args, dump_return, dump_backtrace, session_id)


@tool("Search for Java classes matching a pattern", READ_ONLY)
def android_search_classes(
    pattern: Annotated[str, Field(description="Search pattern (e.g., 'akamai', 'crypto')")],
    session_id: SessionId = None,
) -> list[str]:
    return android.android_search_classes(pattern, session_id)


@tool(
    "Make new SSLContexts trust any certificate, to allow traffic interception. Call it early, before the app opens "
    "connections. Doesn't cover OkHttp's CertificatePinner, the default SSLContext or native TLS.",
    DESTRUCTIVE,
)
def android_ssl_pinning_disable(session_id: SessionId = None) -> dict[str, Any]:
    return android.android_ssl_pinning_disable(session_id)


@tool("Get the current foreground activity", READ_ONLY)
def android_get_current_activity(session_id: SessionId = None) -> str:
    return android.android_get_current_activity(session_id)


@tool("Dump all methods, fields, and constructors of a Java class", READ_ONLY)
def dump_class(class_name: ClassName, session_id: SessionId = None) -> dict[str, Any]:
    return android.dump_class(class_name, session_id)


@tool("Search Java heap for live instances of a class", READ_ONLY)
def heap_search(
    class_name: ClassName,
    max_results: Annotated[int, Field(description="Max instances to return")] = 10,
    session_id: SessionId = None,
) -> dict[str, Any]:
    return android.heap_search(class_name, max_results, session_id)


@tool(
    "Run arbitrary Java code within Java.performNow context. Has access to Java.use(), Java.choose(), send(), etc. Return value is the result of the last expression.",
    DESTRUCTIVE,
)
def run_java(
    code: Annotated[str, Field(description="JavaScript code to run within Java context")],
    session_id: SessionId = None,
) -> Any:
    return android.run_java(code, session_id)


# Files

@tool("List files in a directory on the device", READ_ONLY)
def file_ls(
    path: Annotated[str, Field(description="Directory path (default: current dir)")] = ".",
    session_id: SessionId = None,
) -> list[dict[str, Any]]:
    return files.file_ls(path, session_id)


@tool("Read a text file from the device", READ_ONLY)
def file_read(path: Annotated[str, Field(description="File path on device")], session_id: SessionId = None) -> str:
    return files.file_read(path, session_id)


@tool("Download a file from device to local machine", DESTRUCTIVE)
def file_download(
    remote_path: Annotated[str, Field(description="File path on device")],
    local_path: Annotated[str, Field(description="Local destination path")],
    session_id: SessionId = None,
) -> dict[str, Any]:
    return files.file_download(remote_path, local_path, session_id)


# Scripts and hooks

@tool(
    "Execute custom Frida JavaScript code. Java bridge is auto-imported, so Java.perform(), Java.use(), etc. work directly.",
    DESTRUCTIVE,
)
def run_script(
    js_code: Annotated[str, Field(description="JavaScript code to execute")],
    session_id: SessionId = None,
) -> dict[str, Any]:
    return hooks.run_script(js_code, session_id=session_id)


@tool(
    "Install a persistent hook script that stays active and collects messages. Use get_hook_messages to retrieve collected output.",
    DESTRUCTIVE,
)
def install_hook(
    js_code: Annotated[str, Field(description="JavaScript hook code to install")],
    name: Annotated[str | None, Field(description="Optional name for this hook")] = None,
    session_id: SessionId = None,
) -> dict[str, Any]:
    return hooks.install_hook(js_code, name, session_id)


@tool("Get collected messages from persistent hooks installed via install_hook", DESTRUCTIVE)
def get_hook_messages(
    clear: Annotated[bool, Field(description="Clear messages after retrieving")] = False,
    session_id: SessionId = None,
) -> dict[str, Any]:
    return hooks.get_hook_messages(clear, session_id)


@tool("Clear the hook message buffer without retrieving", DESTRUCTIVE)
def clear_hook_messages(session_id: SessionId = None) -> dict[str, Any]:
    return hooks.clear_hook_messages(session_id)


@tool("Unload all persistent hook scripts", DESTRUCTIVE)
def uninstall_hooks(session_id: SessionId = None) -> dict[str, Any]:
    return hooks.uninstall_hooks(session_id)


@tool("List all installed persistent hooks with their names and indices", READ_ONLY)
def list_hooks(session_id: SessionId = None) -> list[dict[str, Any]]:
    return hooks.list_hooks(session_id)


@tool("Hook a native function by module+offset. Messages collected via get_hook_messages().", ADDITIVE)
def hook_native(
    module: Annotated[str, Field(description="Module name (partial match ok)")],
    offset: Annotated[str, Field(description="Hex offset from module base (e.g., '0x1234')")],
    name: Annotated[str | None, Field(description="Optional hook name for identification")] = None,
    session_id: SessionId = None,
) -> dict[str, Any]:
    return hooks.hook_native(module, offset, name, session_id)
