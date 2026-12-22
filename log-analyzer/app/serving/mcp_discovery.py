"""MCP tool discovery through the official MCP Python SDK."""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from app.serving.mcp_runtime import MCPRuntimeError, MCPSessionPool, validate_mcp_endpoint


class MCPDiscoveryError(RuntimeError):
    """A configured endpoint did not return a valid MCP tool catalog."""


def _validate_endpoint(endpoint: str) -> str:
    try:
        return validate_mcp_endpoint(endpoint)
    except MCPRuntimeError as exc:
        raise MCPDiscoveryError(str(exc)) from exc


def discover_mcp_tools(endpoint: str, token: str = "", *, headers: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Connect, negotiate protocol, and enumerate the remote tool catalog."""
    endpoint = _validate_endpoint(endpoint)
    auth_headers = dict(headers or {})
    if token:
        auth_headers.setdefault("Authorization", f"Bearer {str(token).strip()}")
    try:
        # Discovery uses its own lifecycle; investigations use a pool so tool calls
        # can reuse one authenticated session without crossing tenant boundaries.
        with MCPSessionPool() as pool:
            return pool.discover(
                project_id="catalog-discovery",
                integration_id=f"discovery-{uuid4().hex}",
                investigation_id=f"discovery-{uuid4().hex}",
                endpoint=endpoint,
                headers=auth_headers,
                timeout=6.0,
            )
    except MCPRuntimeError as exc:
        raise MCPDiscoveryError(str(exc)) from exc


def discover_grafana_tools_and_datasources(
    endpoint: str, *, headers: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Discover Grafana tools and, when advertised, datasource UID/name/type metadata."""
    endpoint = _validate_endpoint(endpoint)
    try:
        discovery_id = f"discovery-{uuid4().hex}"
        with MCPSessionPool() as pool:
            tools = pool.discover(
                project_id="grafana-catalog-discovery",
                integration_id="grafana-catalog",
                investigation_id=discovery_id,
                endpoint=endpoint,
                headers=dict(headers or {}),
                timeout=8.0,
            )
            if not any(tool.get("name") == "list_datasources" for tool in tools):
                return tools, []
            try:
                result = pool.call(
                    project_id="grafana-catalog-discovery",
                    integration_id="grafana-catalog",
                    investigation_id=discovery_id,
                    endpoint=endpoint,
                    headers=dict(headers or {}),
                    remote_tool_name="list_datasources",
                    arguments={},
                    allowed_tool_names={"list_datasources"},
                    timeout=8.0,
                )
            except MCPRuntimeError:
                return tools, []
        value = result.get("structured_content")
        if value is None:
            for text in result.get("text_content") or []:
                try:
                    value = json.loads(text)
                    break
                except (TypeError, ValueError):
                    continue
        if value is None:
            return tools, []
        candidates: list[dict[str, str]] = []
        def visit(node: Any) -> None:
            if isinstance(node, dict):
                uid = node.get("uid") or node.get("datasourceUid")
                kind = node.get("type") or node.get("datasourceType")
                name = node.get("name") or node.get("datasourceName")
                if uid and kind:
                    candidates.append({"uid": str(uid)[:128], "type": str(kind)[:80], "name": str(name or "")[:160]})
                    return
                for child in node.values():
                    visit(child)
            elif isinstance(node, list):
                for child in node:
                    visit(child)
        visit(value)
        unique = {item["uid"]: item for item in candidates}
        return tools, list(unique.values())[:100]
    except MCPRuntimeError as exc:
        raise MCPDiscoveryError(str(exc)) from exc
