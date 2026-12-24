"""Device and connection management."""

import sys
import time as time_module

import frida

from .adb import adb_shell, ensure_selinux_permissive, wait_for_pid
from .agent import get_agent_source
from .session import registry


def list_devices() -> list[dict]:
    """List all available Frida devices."""
    devices = []
    for device in frida.enumerate_devices():
        devices.append({
            "id": device.id,
            "name": device.name,
            "type": device.type,
        })
    return devices


def list_processes(device_id: str | None = None) -> list[dict]:
    """List processes on a device."""
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device(timeout=5)

    processes = []
    for proc in device.enumerate_processes():
        processes.append({
            "pid": proc.pid,
            "name": proc.name,
        })
    return processes


def list_apps(device_id: str | None = None) -> list[dict]:
    """List installed applications on a device."""
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device(timeout=5)

    apps = []
    for app in device.enumerate_applications():
        apps.append({
            "identifier": app.identifier,
            "name": app.name,
            "pid": app.pid if app.pid else None,
        })
    return apps


def find_pid(device: frida.core.Device, target: str) -> int:
    """Find a running process by bundle ID, or else by process name.

    Frida names an Android app's process after its label ("Spotify"), so a
    bundle ID has to be looked up in the application list.
    """
    for app in device.enumerate_applications():
        if app.identifier.lower() == target.lower():
            if not app.pid:
                raise RuntimeError(f"{app.identifier} is installed but not running. Use spawn=true to launch it.")
            return app.pid
    return device.get_process(target).pid


def connect(
    target: str,
    device_id: str | None = None,
    spawn: bool = False,
    timeout_ms: int = 15000,
) -> dict:
    """Connect to an app by name/bundle ID or PID.

    Other sessions stay connected. Reconnecting to the same process replaces its session.
    """
    # Get device
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device(timeout=10)

    # For USB devices the Frida ID is the ADB serial. Using it keeps ADB on the
    # same device as Frida when several are plugged in.
    adb_id = device.id if device.type == "usb" else device_id

    # Ensure SELinux is permissive
    selinux_status = ensure_selinux_permissive(adb_id)

    spawn_method = None
    if target.isdecimal():
        pid = int(target)
    elif spawn:
        # Force stop the app
        adb_shell(["am", "force-stop", target], adb_id)

        # Wait for process to die
        for _ in range(10):
            time_module.sleep(0.2)
            if not adb_shell(["pidof", target], adb_id):
                break

        time_module.sleep(0.3)

        # Launch via monkey
        adb_shell(["monkey", "-p", target, "-c", "android.intent.category.LAUNCHER", "1"], adb_id)

        pid = wait_for_pid(target, adb_id, timeout_ms)
        spawn_method = "adb_launch"
    else:
        pid = find_pid(device, target)

    frida_session = device.attach(pid)
    try:
        script = frida_session.create_script(get_agent_source())
        script.load()
    except Exception:
        frida_session.detach()
        raise
    api = script.exports_sync

    # Register session
    registry.remove_stale(device.id, pid)
    fs = registry.create(
        device=device,
        session=frida_session,
        api=api,
        target=target,
        pid=pid,
    )

    # Message handler
    def on_message(message, data):
        if message["type"] == "send":
            payload = message['payload']
            display = str(payload)[:200] + '...' if len(str(payload)) > 200 else str(payload)
            print(f"[FRIDA] {display}", file=sys.stderr)
            if isinstance(payload, str) and payload.startswith('['):
                fs.add_message("agent", payload)
        elif message["type"] == "error":
            print(f"[ERROR] {message.get('stack', message)}", file=sys.stderr)

    script.on("message", on_message)

    result = {
        "status": "connected",
        "session_id": fs.id,
        "device": device.name,
        "target": target,
        "pid": pid,
        "selinux": selinux_status,
    }
    if spawn_method:
        result["spawn_method"] = spawn_method
    return result


def disconnect(session_id: str | None = None) -> dict:
    """Disconnect a session (default: the active one)."""
    fs = registry.get(session_id) if session_id is not None else registry.get_active()
    if fs is None:
        return {"status": "not_connected"}
    registry.remove(fs.id)
    active = registry.get_active()
    return {
        "status": "disconnected",
        "session_id": fs.id,
        "active_session_id": active.id if active else None,
    }


def list_sessions() -> list[dict]:
    """List all active Frida sessions."""
    return registry.list_sessions()


def switch_session(session_id: str) -> dict:
    """Switch to a different active session by ID."""
    if registry.set_active(session_id):
        fs = registry.get(session_id)
        return {
            "status": "switched",
            "session_id": session_id,
            "target": fs.target if fs else None,
            "pid": fs.pid if fs else None,
        }
    return {"status": "error", "message": f"Session {session_id} not found"}


def is_connected(session_id: str | None = None) -> dict:
    """Check if a Frida session (default: the active one) is still alive and healthy."""
    fs = registry.get(session_id) if session_id is not None else registry.get_active()
    if fs is None:
        return {"connected": False, "reason": "no_session"}

    if not fs.is_alive():
        return {"connected": False, "reason": "session_detached"}

    try:
        modules = fs.api.memory_list_modules()
        module_count = len(modules) if modules else 0
        return {
            "connected": True,
            "session_id": fs.id,
            "pid": fs.pid,
            "device": fs.device.name,
            "module_count": module_count,
        }
    except Exception as e:
        return {"connected": False, "reason": str(e)}


def spawn_and_attach(
    package: str,
    device_id: str | None = None,
    wait_ms: int = 5000,
) -> dict:
    """Force stop app, launch fresh, and attach Frida."""
    return connect(package, device_id, spawn=True, timeout_ms=wait_ms)
