"""Loader for the compiled Frida scripts in agent/."""

import os
from functools import cache
from pathlib import Path

_PACKAGE_DIR = Path(__file__).resolve().parent
_SEARCH_DIRS = [_PACKAGE_DIR.parent.parent / "agent", _PACKAGE_DIR / "agent"]


def _load(filename: str, env_var: str) -> str:
    paths = [directory / filename for directory in _SEARCH_DIRS]
    if env_path := os.environ.get(env_var):
        paths.insert(0, Path(env_path))

    for path in paths:
        if path.exists():
            return path.read_text(encoding="utf-8")

    raise FileNotFoundError(
        f"Compiled {filename} not found. Run 'npm install && npm run build' in the agent/ directory, "
        f"or set the {env_var} environment variable."
    )


@cache
def get_agent_source() -> str:
    """Load the compiled Frida agent with Java bridge support (cached)."""
    return _load("_agent.js", "FRIDA_MCP_AGENT_PATH")


@cache
def get_java_bridge_source() -> str:
    """Load the script that defines the global `Java` (cached)."""
    return _load("_java_bridge.js", "FRIDA_MCP_JAVA_BRIDGE_PATH")
