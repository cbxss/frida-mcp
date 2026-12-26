"""Shared test fixtures"""

from unittest.mock import MagicMock

import pytest

from frida_mcp.session import FridaSession, SessionRegistry


@pytest.fixture
def mock_device():
    device = MagicMock()
    device.name = "Test Device"
    return device


@pytest.fixture
def mock_frida_session():
    session = MagicMock()
    session.is_detached = False
    return session


@pytest.fixture
def mock_api():
    return MagicMock()


@pytest.fixture
def frida_session(mock_device, mock_frida_session, mock_api):
    return FridaSession(
        id="test-session",
        device=mock_device,
        session=mock_frida_session,
        api=mock_api,
        target="com.test.app",
        pid=1234,
    )


@pytest.fixture
def registry():
    return SessionRegistry()
