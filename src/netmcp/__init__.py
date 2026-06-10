"""network-mcp: standalone, token-efficient Linux network diagnostics MCP.

Public API:
    register(mcp)  -> attach every network tool to a FastMCP instance.

This lets the package be used standalone (see server.py) or embedded into a
larger aggregator server (e.g. cachyos-mcp) without code duplication.
"""

from __future__ import annotations

from . import advanced, tools

__all__ = ["register"]


def register(mcp) -> None:
    """Register all network tools (core + advanced) onto a FastMCP server."""
    tools.register(mcp)
    advanced.register(mcp)
