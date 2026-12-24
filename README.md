# frida-mcp

MCP server for Frida-based mobile security testing. Exposes Frida functionality as MCP tools for AI-assisted security research.

Implements the MCP 2026-07-28 specification over stdio, and still accepts clients that use the older handshake versions (2024-11-05 to 2025-11-25).

## Requirements

- Python 3.11+
- Node.js, to build the Frida agent
- Frida server 17.x running on the target device, ideally the same version as the installed `frida` package
- ADB access for Android devices
- Rooted device (for most operations)

## Install

```bash
cd frida-mcp
uv pip install -e .
```

Build the Frida agent (required):

```bash
cd agent
npm install
npm run build
```

This writes `_agent.js` and `_java_bridge.js`. Set `FRIDA_MCP_AGENT_PATH` and `FRIDA_MCP_JAVA_BRIDGE_PATH` if you keep them elsewhere.

## Add to Claude Code

```bash
claude mcp add frida-mcp -- frida-mcp
```

## Tools

### Connection & Session Management

| Tool | Description |
|------|-------------|
| `list_devices` | List all available Frida devices (USB, remote, local) |
| `list_processes` | List running processes on a device |
| `list_apps` | List installed applications on a device |
| `connect` | Attach to app by bundle ID, name, or PID. Supports `spawn=true` for fresh launch. |
| `disconnect` | Disconnect a session (default: the active one) |
| `is_connected` | Check if Frida session is still alive and healthy |
| `list_sessions` | List all active Frida sessions (multi-device support) |
| `switch_session` | Switch to a different active session by ID |

### App Lifecycle (ADB-based)

| Tool | Description |
|------|-------------|
| `get_pid` | Get PID of a running app by package name |
| `launch_app` | Launch app via ADB and return its PID |
| `stop_app` | Force stop an app by package name |
| `spawn_and_attach` | Force stop, launch fresh, and attach Frida in one step |

### Memory Operations

| Tool | Description |
|------|-------------|
| `memory_list_modules` | List all loaded modules (libraries) in the process |
| `memory_list_exports` | List exports (functions) from a specific module |
| `memory_search` | Search process memory for hex pattern or string |
| `memory_read` | Read memory at a specific address |
| `memory_write` | Write bytes to memory address (for patching) |
| `get_module_base` | Get base address of a module by name (partial match) |

### Android Java Hooking

| Tool | Description |
|------|-------------|
| `android_list_classes` | List loaded Java classes, optionally filtered |
| `android_list_methods` | List methods of a Java class |
| `android_hook_method` | Hook a Java method to monitor calls |
| `android_search_classes` | Search for classes matching a pattern |
| `android_ssl_pinning_disable` | Make new `SSLContext`s trust any certificate. Doesn't cover OkHttp's `CertificatePinner`, the default `SSLContext` or native TLS |
| `android_get_current_activity` | Get the current foreground activity |
| `dump_class` | Dump all methods, fields, and constructors of a class |
| `heap_search` | Search Java heap for live instances of a class |

### Persistent Hooks

| Tool | Description |
|------|-------------|
| `install_hook` | Install a persistent hook script that collects messages |
| `get_hook_messages` | Retrieve collected messages from persistent hooks |
| `clear_hook_messages` | Clear the hook message buffer |
| `uninstall_hooks` | Unload all persistent hook scripts |
| `list_hooks` | List all installed persistent hooks |
| `hook_native` | Hook a native function by module+offset |

### File Operations

| Tool | Description |
|------|-------------|
| `file_ls` | List files in a directory on the device |
| `file_read` | Read a text file from the device |
| `file_download` | Download a file from device to local machine |

### Custom Scripting

| Tool | Description |
|------|-------------|
| `run_script` | Execute custom Frida JavaScript code |
| `run_java` | Run JavaScript within Java.performNow context |

## Development

```bash
uv sync
uv run ruff check
uv run pytest
```

`tests/test_live.py` attaches Frida to a local process. It runs on Linux once the agent is built, and needs root or `kernel.yama.ptrace_scope=0`. `tests/test_java.py` also needs `JAVA_HOME` to point to a JDK 11 or 17, and runs the Java tools against a desktop JVM. Nothing here tests a real Android device.

## Usage Example

```
1. list_devices          → Find your device
2. connect target=com.example.app spawn=true  → Attach to app
3. android_search_classes pattern=crypto      → Find crypto classes
4. android_hook_method class_name=... method_name=...  → Hook methods
5. get_hook_messages     → See captured calls
```

## Notes

- SELinux is automatically set to permissive mode when connecting (required for Frida injection on many devices)
- The `spawn=true` option uses ADB-based launch which is more reliable than Frida's native spawn
- Several apps or devices can be attached at once. `connect` returns a `session_id`, and every tool that works on a session accepts one. Without it, the tool uses the active session: the last one connected or chosen with `switch_session`
- Connecting to a process that already has a session replaces that session and removes its hooks
- Frida 17 no longer provides a global `Java`. `run_script` and `install_hook` add it when the script mentions `Java`
- Scripts for Frida 16 that use removed calls such as `Memory.readByteArray(ptr, n)` or `Module.findExportByName(lib, name)` need the [Frida 17 replacements](https://frida.re/news/2025/05/17/frida-17-0-0-released/)
