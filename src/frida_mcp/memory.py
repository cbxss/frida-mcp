"""Memory operations."""

import json

from .hooks import run_script_sync
from .session import get_api, with_timeout


def memory_list_modules(session_id: str | None = None) -> list[dict]:
    """List loaded modules in the process."""
    api = get_api(session_id)
    return with_timeout(lambda: api.memory_list_modules())


def memory_list_exports(module_name: str, session_id: str | None = None) -> list[dict]:
    """List exports from a module."""
    api = get_api(session_id)
    return with_timeout(lambda: api.memory_list_exports(module_name))


def memory_search(pattern: str, is_string: bool = False, session_id: str | None = None) -> list[dict]:
    """Search memory for a pattern (hex bytes or string)."""
    api = get_api(session_id)
    return with_timeout(lambda: api.memory_search(pattern, is_string), timeout=10)


def memory_read(address: str, size: int, session_id: str | None = None) -> str:
    """Read memory at address, return as hex string."""
    api = get_api(session_id)
    return with_timeout(lambda: api.memory_read(address, size))


def memory_write(address: str, hex_bytes: str, session_id: str | None = None) -> dict:
    """Write bytes to memory address."""
    js_code = '''
        var addr = ptr(''' + json.dumps(address) + ''');
        var bytes = ''' + json.dumps(hex_bytes) + ''';
        var arr = [];
        for (var i = 0; i < bytes.length; i += 2) {
            arr.push(parseInt(bytes.substr(i, 2), 16));
        }
        try {
            Memory.protect(addr, arr.length, 'rwx');
            addr.writeByteArray(arr);
            send({success: true, address: addr.toString(), bytes_written: arr.length});
        } catch(e) {
            send({success: false, error: e.message});
        }
    '''
    return run_script_sync(js_code, session_id=session_id)


def get_module_base(name: str, session_id: str | None = None) -> dict:
    """Get base address of a module by name (partial match supported)."""
    js_code = '''
        var result = null;
        var pattern = ''' + json.dumps(name.lower()) + ''';
        Process.enumerateModules().forEach(function(m) {
            if (m.name.toLowerCase().indexOf(pattern) !== -1) {
                result = {name: m.name, base: m.base.toString(), size: m.size, path: m.path};
            }
        });
        send(result);
    '''
    return {"module": run_script_sync(js_code, session_id=session_id)}
