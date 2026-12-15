"""Read a remote MCP server's tool catalog over Streamable HTTP."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlparse

import httpx


PROTOCOL_VERSION = "2026-07-28"
LEGACY_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
CLIENT_INFO = {"name": "IncidentLens", "version": "1.0.0"}
MAX_TOOLS = 500
MAX_PAGES = 10


class MCPDiscoveryError(RuntimeError):
    """A configured endpoint did not return a valid MCP tool catalog."""


def _validate_endpoint(endpoint: str) -> str:
    cleaned = str(endpoint or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise MCPDiscoveryError("MCP endpoint must be an http:// or https:// URL.")
    if parsed.username or parsed.password:
        raise MCPDiscoveryError("Put credentials in the token field, not in the endpoint URL.")
    return cleaned


def _read_rpc_response(response: httpx.Response) -> dict[str, Any] | None:
    if response.status_code == 202 or not response.content:
        return None
    response.raise_for_status()

    content_type = response.headers.get("content-type", "").lower()
    if "text/event-stream" in content_type:
        candidates = []
        for block in response.text.split("\n\n"):
            data_lines = [line[5:].strip() for line in block.splitlines() if line.startswith("data:")]
            if data_lines:
                candidates.append("\n".join(data_lines))
        for candidate in reversed(candidates):
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                return parsed
        raise MCPDiscoveryError("MCP server returned an event stream without an RPC result.")

    try:
        parsed = response.json()
    except (ValueError, json.JSONDecodeError) as exc:
        raise MCPDiscoveryError("MCP server returned an invalid JSON-RPC response.") from exc
    if not isinstance(parsed, dict):
        raise MCPDiscoveryError("MCP server returned an invalid JSON-RPC response.")
    return parsed


def _post_rpc(
    client: httpx.Client,
    endpoint: str,
    payload: dict[str, Any],
    *,
    token: str,
    protocol_version: str | None,
    session_id: str | None = None,
) -> tuple[dict[str, Any] | None, httpx.Headers]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if protocol_version:
        headers["MCP-Protocol-Version"] = protocol_version
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    if payload.get("method"):
        headers["Mcp-Method"] = str(payload["method"])
    response = client.post(endpoint, json=payload, headers=headers)
    return _read_rpc_response(response), response.headers


def _rpc_result(message: dict[str, Any] | None) -> dict[str, Any]:
    if message is None:
        raise MCPDiscoveryError("MCP server did not return an RPC result.")
    if message.get("error"):
        error = message["error"]
        description = str(error.get("message") or "MCP request failed") if isinstance(error, dict) else "MCP request failed"
        raise MCPDiscoveryError(description[:500])
    result = message.get("result")
    if not isinstance(result, dict):
        raise MCPDiscoveryError("MCP server returned an invalid RPC result.")
    return result


def _request_tools_page(
    client: httpx.Client,
    endpoint: str,
    *,
    token: str,
    request_id: int,
    cursor: str | None,
    protocol_version: str,
    session_id: str | None = None,
    modern: bool = False,
) -> tuple[dict[str, Any], httpx.Headers]:
    params: dict[str, Any] = {}
    if cursor:
        params["cursor"] = cursor
    if modern:
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientInfo": CLIENT_INFO,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    payload = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/list",
        "params": params,
    }
    message, response_headers = _post_rpc(
        client,
        endpoint,
        payload,
        token=token,
        protocol_version=protocol_version,
        session_id=session_id,
    )
    return _rpc_result(message), response_headers


def _discover_modern(client: httpx.Client, endpoint: str, token: str) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    cursor = None
    for page in range(MAX_PAGES):
        result, _ = _request_tools_page(
            client,
            endpoint,
            token=token,
            request_id=page + 1,
            cursor=cursor,
            protocol_version=PROTOCOL_VERSION,
            modern=True,
        )
        items = result.get("tools")
        if not isinstance(items, list):
            raise MCPDiscoveryError("MCP tools/list response did not contain a tools array.")
        tools.extend(items)
        if len(tools) > MAX_TOOLS:
            raise MCPDiscoveryError(f"MCP server returned more than {MAX_TOOLS} tools.")
        cursor = result.get("nextCursor")
        if not cursor:
            return tools
    raise MCPDiscoveryError("MCP tool catalog has too many pages.")


def _discover_legacy(client: httpx.Client, endpoint: str, token: str) -> list[dict[str, Any]]:
    last_error: Exception | None = None
    for requested_version in LEGACY_PROTOCOL_VERSIONS:
        try:
            init_message, init_headers = _post_rpc(
                client,
                endpoint,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": requested_version,
                        "capabilities": {},
                        "clientInfo": CLIENT_INFO,
                    },
                },
                token=token,
                protocol_version=None,
            )
            init = _rpc_result(init_message)
            version = str(init.get("protocolVersion") or requested_version)
            session_id = init_headers.get("Mcp-Session-Id")

            notice_headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
            if token:
                notice_headers["Authorization"] = f"Bearer {token}"
            if session_id:
                notice_headers["Mcp-Session-Id"] = session_id
            notice_headers["MCP-Protocol-Version"] = version
            client.post(
                endpoint,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers=notice_headers,
            ).raise_for_status()

            tools: list[dict[str, Any]] = []
            cursor = None
            for page in range(MAX_PAGES):
                result, _ = _request_tools_page(
                    client,
                    endpoint,
                    token=token,
                    request_id=page + 2,
                    cursor=cursor,
                    protocol_version=version,
                    session_id=session_id,
                )
                items = result.get("tools")
                if not isinstance(items, list):
                    raise MCPDiscoveryError("MCP tools/list response did not contain a tools array.")
                tools.extend(items)
                if len(tools) > MAX_TOOLS:
                    raise MCPDiscoveryError(f"MCP server returned more than {MAX_TOOLS} tools.")
                cursor = result.get("nextCursor")
                if not cursor:
                    return tools
            raise MCPDiscoveryError("MCP tool catalog has too many pages.")
        except (httpx.HTTPError, MCPDiscoveryError) as exc:
            last_error = exc
    if isinstance(last_error, MCPDiscoveryError):
        raise last_error
    raise MCPDiscoveryError("Could not negotiate a supported MCP protocol version.") from last_error


def discover_mcp_tools(endpoint: str, token: str = "") -> list[dict[str, Any]]:
    """Discover tools using the stateless protocol, then fall back to handshake versions."""
    endpoint = _validate_endpoint(endpoint)
    auth_token = str(token or "").strip()
    try:
        with httpx.Client(timeout=httpx.Timeout(6.0, connect=2.0), follow_redirects=False) as client:
            try:
                return _discover_modern(client, endpoint, auth_token)
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code in {401, 403, 429}:
                    raise MCPDiscoveryError("MCP server rejected the credentials or rate limited discovery.") from exc
            except MCPDiscoveryError as exc:
                if "credentials" in str(exc).lower() or "rate limit" in str(exc).lower():
                    raise
            return _discover_legacy(client, endpoint, auth_token)
    except MCPDiscoveryError:
        raise
    except httpx.TimeoutException as exc:
        raise MCPDiscoveryError("Timed out while contacting the MCP server.") from exc
    except httpx.HTTPError as exc:
        raise MCPDiscoveryError(f"Could not reach the MCP server: {exc}") from exc
