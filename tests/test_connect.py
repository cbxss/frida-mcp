"""Tests for how connect finds or launches its target, with Frida and ADB mocked"""

from unittest.mock import MagicMock, patch

import pytest

from frida_mcp import device
from frida_mcp.session import registry


@pytest.fixture
def usb():
    registry.close_all()
    dev = MagicMock(id="SERIAL1", type="usb")
    dev.enumerate_applications.return_value = [
        MagicMock(identifier="com.spotify.music", pid=42),
        MagicMock(identifier="com.stopped", pid=0),
    ]
    dev.get_process.return_value.pid = 99
    dev.attach.return_value.is_detached = False
    with (
        patch("frida_mcp.device.frida.get_usb_device", return_value=dev),
        patch("frida_mcp.device.get_agent_source", return_value="AGENT"),
        patch("frida_mcp.device.time_module.sleep"),
    ):
        yield dev
    registry.close_all()


@pytest.fixture
def adb():
    """Fake `adb`: records each command, and starts the app when monkey runs"""
    commands = []

    def run(args, **kwargs):
        commands.append(args)
        launched = any("monkey" in c for c in commands)
        out = {"pidof": "777\n" if launched else "", "su": "Permissive\n"}.get(args[4], "")
        return MagicMock(stdout=out)

    with patch("frida_mcp.adb.subprocess.run", side_effect=run):
        yield commands


@pytest.mark.parametrize(
    ("target", "pid"),
    [("1234", 1234), ("com.spotify.music", 42), ("Spotify", 99)],
)
def test_target_resolution(usb, adb, target, pid):
    assert device.connect(target)["pid"] == pid
    usb.attach.assert_called_once_with(pid)


def test_installed_but_not_running(usb, adb):
    with pytest.raises(RuntimeError, match="not running. Use spawn=true"):
        device.connect("com.stopped")


def test_spawn_stops_launches_and_attaches_on_the_same_device(usb, adb):
    result = device.spawn_and_attach("com.spotify.music")
    assert (result["pid"], result["spawn_method"]) == (777, "adb_launch")
    assert all(command[:4] == ["adb", "-s", "SERIAL1", "shell"] for command in adb)
    steps = [command[4:] for command in adb if command[4] in ("am", "monkey")]
    assert steps == [
        ["am", "force-stop", "com.spotify.music"],
        ["monkey", "-p", "com.spotify.music", "-c", "android.intent.category.LAUNCHER", "1"],
    ]


def test_failed_agent_load_detaches_and_keeps_other_sessions(usb, adb):
    first = device.connect("1")["session_id"]
    usb.attach.return_value = broken = MagicMock()
    broken.create_script.side_effect = RuntimeError("bad agent")
    with pytest.raises(RuntimeError, match="bad agent"):
        device.connect("2")
    broken.detach.assert_called_once()
    assert registry.get_active().id == first
