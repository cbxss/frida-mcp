"""Tests for helper functions"""

import time
from unittest.mock import MagicMock, patch

import pytest

from frida_mcp.device import is_connected
from frida_mcp.session import get_api, get_session, with_timeout
from frida_mcp.session import registry as _registry


class TestWithTimeout:
    """Tests for with_timeout helper"""

    def test_returns_result(self):
        result = with_timeout(lambda: "hello", timeout=1)
        assert result == "hello"

    @pytest.mark.skip(reason="ThreadPoolExecutor doesn't cancel threads, test hangs")
    def test_timeout_raises(self):
        def slow_func():
            time.sleep(10)
            return "done"

        with pytest.raises(TimeoutError, match="timed out"):
            with_timeout(slow_func, timeout=0.05)

    def test_passes_through_exceptions(self):
        def bad_func():
            raise ValueError("test error")

        with pytest.raises(ValueError, match="test error"):
            with_timeout(bad_func, timeout=1)


class TestIsConnected:
    """Tests for is_connected function"""

    def setup_method(self):
        _registry.close_all()

    def test_not_connected_when_no_session(self):
        result = is_connected()
        assert result["connected"] is False
        assert result["reason"] == "no_session"

    def test_connected_with_valid_session(self):
        mock_device = MagicMock()
        mock_device.name = "Test Device"
        mock_session = MagicMock()
        mock_session.is_detached = False
        mock_api = MagicMock()
        mock_api.memory_list_modules.return_value = [{"name": "libc.so"}]

        _registry.create(mock_device, mock_session, mock_api, "com.test", 1234)

        result = is_connected()
        assert result["connected"] is True
        assert result["pid"] == 1234
        assert result["device"] == "Test Device"
        assert result["module_count"] == 1

    def test_not_connected_when_session_dead(self):
        mock_device = MagicMock()
        mock_device.name = "Test Device"
        mock_session = MagicMock()
        mock_session.is_detached = True
        mock_api = MagicMock()
        mock_api.memory_list_modules.side_effect = Exception("session dead")

        _registry.create(mock_device, mock_session, mock_api, "com.test", 1234)

        result = is_connected()
        assert result["connected"] is False
        assert "reason" in result

    def teardown_method(self):
        _registry.close_all()


class TestGetApi:
    """Tests for get_api helper"""

    def setup_method(self):
        _registry.close_all()

    def test_raises_when_not_connected(self):
        with pytest.raises(RuntimeError, match="Not connected"):
            get_api()

    def test_returns_api_when_connected(self):
        mock_device = MagicMock()
        mock_device.name = "Device"
        mock_session = MagicMock()
        mock_session.is_detached = False
        mock_api = MagicMock()

        _registry.create(mock_device, mock_session, mock_api, "app", 1234)

        assert get_api() == mock_api

    def teardown_method(self):
        _registry.close_all()


class TestGetSession:
    """Tests for get_session helper"""

    def setup_method(self):
        _registry.close_all()

    def test_raises_when_not_connected(self):
        with pytest.raises(RuntimeError, match="Not connected"):
            get_session()

    def _create(self, target, detached=False):
        session = MagicMock(is_detached=detached)
        return _registry.create(MagicMock(), session, MagicMock(), target, 1)

    def test_selects_by_id(self):
        first, second = self._create("one"), self._create("two")
        assert get_session() == second
        assert get_session(first.id) == first
        assert get_api(first.id) == first.api

    def test_unknown_id_raises(self):
        self._create("one")
        with pytest.raises(RuntimeError, match="Session nope not found"):
            get_session("nope")

    def test_dead_session_error_names_the_new_active_one(self):
        first = self._create("one")
        self._create("two", detached=True)
        with pytest.raises(RuntimeError, match=rf"two.*disconnected.*now {first.id} \(one\)"):
            get_session()

    def test_returns_session_when_connected(self):
        mock_device = MagicMock()
        mock_device.name = "Device"
        mock_session = MagicMock()
        mock_session.is_detached = False
        mock_api = MagicMock()

        fs = _registry.create(mock_device, mock_session, mock_api, "app", 1234)

        assert get_session() == fs

    def teardown_method(self):
        _registry.close_all()


class TestAdbHelpers:
    """Tests for ADB helper functions"""

    def test_adb_shell_constructs_command(self):
        with patch("frida_mcp.adb.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="output\n", returncode=0)

            from frida_mcp.adb import adb_shell
            result = adb_shell(["pm", "list", "packages"])

            mock_run.assert_called_once()
            args = mock_run.call_args[0][0]
            assert args == ["adb", "shell", "pm", "list", "packages"]
            assert result == "output"

    def test_adb_shell_with_device_id(self):
        with patch("frida_mcp.adb.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(stdout="output\n", returncode=0)

            from frida_mcp.adb import adb_shell
            adb_shell(["ls"], device_id="abc123")

            args = mock_run.call_args[0][0]
            assert args == ["adb", "-s", "abc123", "shell", "ls"]

    def test_get_pid_returns_pid(self):
        with patch("frida_mcp.adb.adb_shell") as mock:
            mock.return_value = "12345"

            from frida_mcp.adb import get_pid
            result = get_pid("com.test.app")

            assert result["package"] == "com.test.app"
            assert result["pid"] == 12345

    def test_get_pid_returns_none_when_not_running(self):
        with patch("frida_mcp.adb.adb_shell") as mock:
            mock.return_value = ""

            from frida_mcp.adb import get_pid
            result = get_pid("com.test.app")

            assert result["pid"] is None

    def test_stop_app_calls_force_stop(self):
        with patch("frida_mcp.adb.adb_shell") as mock:
            mock.return_value = ""

            from frida_mcp.adb import stop_app
            result = stop_app("com.test.app")

            mock.assert_called_with(["am", "force-stop", "com.test.app"], None)
            assert result["stopped"] is True

    def test_ensure_selinux_permissive_already_set(self):
        with patch("frida_mcp.adb.adb_shell") as mock:
            mock.return_value = "Permissive"

            from frida_mcp.adb import ensure_selinux_permissive
            result = ensure_selinux_permissive()

            assert result == "already_permissive"

    def test_ensure_selinux_permissive_sets_it(self):
        with patch("frida_mcp.adb.adb_shell") as mock:
            mock.side_effect = ["Enforcing", "", "Permissive"]

            from frida_mcp.adb import ensure_selinux_permissive
            result = ensure_selinux_permissive()

            assert result == "set_to_permissive"
