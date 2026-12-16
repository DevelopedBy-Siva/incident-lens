"""Isolated local MCP fixture. Never connects to ShopEasy or production services."""

from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError

mcp = FastMCP("IncidentLens isolated protocol fixture")


@mcp.tool()
def health_inspection() -> dict[str, str]:
    """Return a synthetic, read-only fixture health status."""
    return {"status": "healthy", "fixture": "isolated"}


@mcp.tool()
def diagnostic_records(service: str = "fixture-api") -> dict[str, object]:
    """Return synthetic structured diagnostic records."""
    return {"records": [{"service": service, "level": "error", "message": "fixture timeout"}]}


@mcp.tool()
def search_logs(service: str) -> dict[str, object]:
    """Return one synthetic fixture log for exercising IncidentLens dispatch."""
    return {"records": [{"service": service, "level": "error", "message": "fixture MCP call"}]}


@mcp.tool()
def empty_result() -> list[object]:
    """Return a successful empty result."""
    return []


@mcp.tool()
def tool_error() -> None:
    """Return an intentional MCP tool-level error."""
    raise ToolError("synthetic fixture error")


@mcp.tool()
def disallowed_write_operation() -> dict[str, str]:
    """A deliberately disallowed fixture write operation; it changes no state."""
    return {"status": "should-not-be-called"}


if __name__ == "__main__":
    mcp.settings.host = os.getenv("MCP_FIXTURE_HOST", "127.0.0.1")
    mcp.settings.port = int(os.getenv("MCP_FIXTURE_PORT", "8765"))
    mcp.run(transport="streamable-http")

