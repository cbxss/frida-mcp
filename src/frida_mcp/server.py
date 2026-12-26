"""Frida MCP Server - Mobile security testing via Model Context Protocol."""

from .tools import mcp


def main():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
