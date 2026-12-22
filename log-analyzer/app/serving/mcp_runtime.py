"""Shared, project-isolated MCP Streamable HTTP client runtime.

This module intentionally contains no provider-specific evidence mapping. Remote
tool results are normalized as bounded untrusted data; callers decide whether a
provider has an approved mapping into IncidentLens evidence records.
"""

from __future__ import annotations

import asyncio
import ipaddress
import hashlib
import json
import os
import re
import socket
import threading
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import timedelta
from time import monotonic
from typing import Any, Mapping
from urllib.parse import urlparse

import httpx
from jsonschema import Draft202012Validator
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client
from mcp.types import TextContent

from app.shared.langsmith import sanitize_payload, sanitize_sensitive_text

MAX_MCP_TOOLS = 500
MAX_MCP_PAGES = 20
MAX_MCP_SCHEMA_CHARS = 16_000
MAX_MCP_RESULT_CHARS = 32_000
MAX_MCP_TRACE_RESULT_CHARS = 64_000
DEFAULT_MCP_TIMEOUT_SECONDS = 15.0
_ALLOWED_ENDPOINT_FIELDS = {
    "grafana_mcp": "mcp_endpoint",
    "supabase_mcp": "endpoint",
}


def integration_allows_incident_evidence(integration: Any) -> bool:
    """Return whether an integration may supply incident evidence."""
    return (
        getattr(integration, "integration_type", None) != "supabase_mcp"
        or bool(
            (getattr(integration, "config_json", None) or {}).get("incident_evidence_enabled")
        )
    )


def select_incident_evidence_mcp_integrations(integrations: Any) -> list[Any]:
    """Return enabled MCP integrations authorized to supply incident evidence."""
    return [
        integration
        for integration in (integrations or ())
        if getattr(integration, "enabled", False)
        and getattr(integration, "integration_type", None) in _ALLOWED_ENDPOINT_FIELDS
        and integration_allows_incident_evidence(integration)
        and str(
            (getattr(integration, "config_json", None) or {}).get(
                _ALLOWED_ENDPOINT_FIELDS[getattr(integration, "integration_type", None)]
            )
            or ""
        ).strip()
    ]


class MCPRuntimeError(RuntimeError):
    """Sanitized MCP runtime failure."""


def _docker_hosts() -> set[str]:
    raw = os.getenv("MCP_ALLOWED_DOCKER_HOSTS", "")
    hosts = {item.strip().lower().rstrip(".") for item in raw.split(",") if item.strip()}
    return hosts


def _secure_http_client_factory(
    headers: dict[str, str] | None = None,
    timeout: httpx.Timeout | None = None,
    auth: httpx.Auth | None = None,
) -> httpx.AsyncClient:
    """Use SDK transport handling with TLS verification and redirects disabled."""
    return httpx.AsyncClient(
        headers=headers,
        timeout=timeout or httpx.Timeout(30.0, read=300.0),
        auth=auth,
        follow_redirects=False,
        verify=True,
    )


def _leaf_exception(exc: BaseException) -> BaseException:
    """Unwrap async TaskGroup wrappers while retaining the useful cause."""
    current = exc
    seen: set[int] = set()
    while id(current) not in seen:
        seen.add(id(current))
        nested = getattr(current, "exceptions", None)
        if not isinstance(nested, (tuple, list)) or not nested:
            break
        # Prefer the first concrete exception; MCP transport groups commonly
        # contain one HTTP or protocol error and no independent failure.
        candidates = [item for item in nested if isinstance(item, BaseException)]
        if not candidates:
            break
        current = candidates[0]
    return current


def validate_mcp_endpoint(endpoint: str, *, resolve: bool = True) -> str:
    """Validate a configured endpoint and reject unapproved private destinations."""
    cleaned = str(endpoint or "").strip()
    parsed = urlparse(cleaned)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise MCPRuntimeError("MCP endpoint must be a configured HTTP(S) URL without embedded credentials or fragments.")
    if parsed.scheme == "http" and parsed.hostname.lower() not in _docker_hosts():
        try:
            addr = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            addr = None
        if addr is not None and not addr.is_global:
            raise MCPRuntimeError("Private MCP endpoints require an explicitly approved Docker-network hostname.")
    if resolve and parsed.hostname.lower().rstrip(".") not in _docker_hosts():
        try:
            addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))}
        except OSError as exc:
            raise MCPRuntimeError("MCP endpoint hostname could not be resolved.") from exc
        for address in addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                raise MCPRuntimeError("MCP endpoint resolved to an invalid address.")
            if not ip.is_global:
                raise MCPRuntimeError("MCP endpoint resolves to a private or reserved network address.")
    return cleaned


def endpoint_for_integration(integration: Any) -> str:
    """Resolve the endpoint from one already-selected project integration row."""
    integration_type = getattr(integration, "integration_type", None)
    config = getattr(integration, "config_json", None) or {}
    field = _ALLOWED_ENDPOINT_FIELDS.get(str(integration_type))
    if not field:
        raise MCPRuntimeError("Unsupported MCP integration type.")
    if str(integration_type) == "supabase_mcp":
        from app.serving.supabase_sql_policy import validate_and_normalize_supabase_config

        try:
            config = validate_and_normalize_supabase_config(config, require_endpoint=True)
        except ValueError as exc:
            raise MCPRuntimeError(str(exc)) from exc
    endpoint = str(config.get(field) or "").strip()
    if not endpoint:
        raise MCPRuntimeError("MCP endpoint is not configured for this integration.")
    return validate_mcp_endpoint(endpoint)


def build_auth_headers(config: Mapping[str, Any], integration_type: str | None = None) -> dict[str, str]:
    """Create request headers from server-side integration credentials only."""
    headers: dict[str, str] = {}
    grafana_mcp = integration_type == "grafana_mcp"
    token = str(config.get("mcp_auth_token" if grafana_mcp else "auth_token") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    # Custom header credentials are stored under the existing integration config.
    # Only name/value pairs are accepted; control characters and hop-by-hop headers
    # are rejected so an endpoint cannot redirect an authenticated request.
    custom = config.get("mcp_auth_headers" if grafana_mcp else "auth_headers")
    if isinstance(custom, Mapping):
        blocked = {"host", "content-length", "connection", "transfer-encoding", "proxy-authorization"}
        for key, value in custom.items():
            name, val = str(key).strip(), str(value).strip()
            if not name or name.lower() in blocked or any(ch in name + val for ch in "\r\n"):
                raise MCPRuntimeError("Invalid configured MCP authentication header.")
            if name.lower() == "authorization" and token:
                continue
            headers[name] = val
    return headers


def _limit_trace_spans(value: Any, max_chars: int) -> Any:
    """Keep the most diagnostic Tempo spans when a complete trace exceeds the MCP cap."""
    if not isinstance(value, Mapping):
        return value
    selected = dict(value)

    def priority(span: Any) -> tuple[int, float]:
        rendered = json.dumps(span, ensure_ascii=False, default=str).lower()
        diagnostic = any(term in rendered for term in ("error", "exception", "timeout", "failed", "status_code"))
        duration = 0.0
        if isinstance(span, Mapping):
            for key in ("durationMs", "duration_ms", "elapsed_ms", "duration"):
                try:
                    duration = max(duration, float(span.get(key) or 0))
                except (TypeError, ValueError):
                    pass
        return int(diagnostic), duration

    def span_lists(node: Any) -> list[list[Any]]:
        found: list[list[Any]] = []
        if isinstance(node, dict):
            for key, child in list(node.items()):
                if key == "spans" and isinstance(child, list):
                    found.append(child)
                else:
                    found.extend(span_lists(child))
        elif isinstance(node, list):
            for child in node:
                found.extend(span_lists(child))
        return found

    lists = span_lists(selected)
    if not lists:
        return value
    for spans in lists:
        spans.sort(key=priority, reverse=True)
    # Prune least useful tail spans across service groups until the response is
    # bounded; keep at least the highest-priority span in each non-empty group.
    while len(json.dumps(selected, ensure_ascii=False, default=str)) > max_chars:
        removable = [spans for spans in lists if len(spans) > 1]
        if not removable:
            break
        largest_tail = max(removable, key=lambda spans: len(json.dumps(spans[-1], default=str)))
        largest_tail.pop()
    return selected


def _trace_span_count(value: Any) -> int:
    if isinstance(value, Mapping):
        total = len(value.get("spans") or []) if isinstance(value.get("spans"), list) else 0
        return total + sum(_trace_span_count(child) for key, child in value.items() if key != "spans")
    if isinstance(value, list):
        return sum(_trace_span_count(child) for child in value)
    return 0


def normalize_mcp_result(
    result: Any, *, max_chars: int = MAX_MCP_RESULT_CHARS,
    extra_secrets: tuple[str, ...] = (), prioritize_trace_spans: bool = False,
    reject_oversize: bool = False,
) -> dict[str, Any]:
    """Normalize SDK CallToolResult content while bounding and sanitizing output."""
    structured = getattr(result, "structuredContent", None)
    if structured is None:
        structured = getattr(result, "structured_content", None)
    blocks: list[Any] = getattr(result, "content", None) or []
    texts: list[str] = []
    unsupported: list[str] = []
    resources: list[dict[str, Any]] = []
    for block in blocks:
        if isinstance(block, TextContent) or getattr(block, "type", None) == "text":
            text = str(getattr(block, "text", ""))
            try:
                parsed = json.loads(text)
                if isinstance(parsed, (dict, list, int, float, bool)):
                    if structured is None:
                        structured = parsed
                        continue
                    if parsed == structured:
                        continue
            except (json.JSONDecodeError, TypeError):
                pass
            texts.append(text)
        elif getattr(block, "type", None) == "resource":
            # Preserve bounded text resources returned by MCP servers.
            resource = getattr(block, "resource", None)
            resource_text = getattr(resource, "text", None)
            if isinstance(resource_text, str):
                resources.append({"type": "resource", "resource": {"uri": getattr(resource, "uri", None), "mimeType": getattr(resource, "mimeType", None), "text": resource_text}})
            elif isinstance(getattr(resource, "blob", None), str):
                resources.append({"type": "resource", "resource": {"uri": getattr(resource, "uri", None), "mimeType": getattr(resource, "mimeType", None), "blob": getattr(resource, "blob")}})
            else:
                unsupported.append("binary_resource")
        else:
            unsupported.append(str(getattr(block, "type", type(block).__name__))[:40])
    normalized: dict[str, Any] = {
        "structured_content": structured,
        "text_content": texts,
        "resource_content": resources,
        "is_error": bool(getattr(result, "isError", getattr(result, "is_error", False))),
        "unsupported_content_types": unsupported,
        "truncated": False,
    }
    rendered = json.dumps(normalized, ensure_ascii=False, default=str)
    if reject_oversize and len(rendered) > max(1, int(max_chars)):
        # Never clip a source resource: doing so could create apparently valid but
        # incomplete code. Keep only the bounded non-source status text for errors.
        normalized["structured_content"] = None
        normalized["text_content"] = []
        normalized["resource_content"] = []
        normalized["truncated"] = True
        normalized["truncation_reason"] = "response_exceeds_limit"
        rendered = json.dumps(normalized, ensure_ascii=False, default=str)
    if len(rendered) > max(1, int(max_chars)):
        if prioritize_trace_spans:
            if structured is not None:
                normalized["original_span_count"] = _trace_span_count(structured)
                normalized["structured_content"] = _limit_trace_spans(structured, max(1, int(max_chars) - 1000))
                normalized["retained_span_count"] = _trace_span_count(normalized["structured_content"])
                normalized["partial"] = True
                rendered = json.dumps(normalized, ensure_ascii=False, default=str)
            elif texts:
                raw_joined = "\n".join(texts)
                try:
                    parsed_trace = json.loads(raw_joined)
                except (TypeError, ValueError):
                    parsed_trace = None
                if parsed_trace is not None:
                    normalized["original_span_count"] = _trace_span_count(parsed_trace)
                    pruned_trace = _limit_trace_spans(parsed_trace, max(1, int(max_chars) - 1000))
                    normalized["retained_span_count"] = _trace_span_count(pruned_trace)
                    normalized["text_content"] = [json.dumps(pruned_trace, ensure_ascii=False, default=str)]
                    normalized["partial"] = True
                    rendered = json.dumps(normalized, ensure_ascii=False, default=str)
    if len(rendered) > max(1, int(max_chars)):
        if resources:
            normalized["structured_content"] = None
            normalized["resource_content"] = []
            normalized["truncated"] = True
            normalized["truncation_reason"] = "response_exceeds_limit"
            rendered = json.dumps(normalized, ensure_ascii=False, default=str)
        else:
            raw_prefix_limit = max(1, int(max_chars) - 512)
            if structured is not None and not texts:
                raw_payload = json.dumps(structured, ensure_ascii=False, default=str)
            else:
                raw_payload = "\n".join(texts) if texts else rendered
            normalized["structured_content"] = None
            normalized["text_content"] = [raw_payload[:raw_prefix_limit]]
            normalized["truncated"] = True
    sanitized = sanitize_payload(normalized, extra_secrets=extra_secrets)
    return sanitized


async def _list_all_tools(session: ClientSession) -> dict[str, dict[str, Any]]:
    """Use the SDK tools/list pagination API and validate bounded tool schemas."""
    catalog: dict[str, dict[str, Any]] = {}
    cursor = None
    pages = 0
    while True:
        page = await session.list_tools(cursor=cursor)
        for tool in page.tools:
            raw = tool.model_dump(mode="json", exclude_none=True)
            input_schema = raw.get("inputSchema") or raw.get("input_schema")
            if not isinstance(input_schema, dict) or len(json.dumps(input_schema, separators=(",", ":"))) > MAX_MCP_SCHEMA_CHARS:
                raise MCPRuntimeError("MCP tool has a missing or oversized input schema.")
            output_schema = raw.get("outputSchema") or raw.get("output_schema")
            if output_schema is not None and (
                not isinstance(output_schema, dict)
                or len(json.dumps(output_schema, separators=(",", ":"))) > MAX_MCP_SCHEMA_CHARS
            ):
                raise MCPRuntimeError("MCP tool has an invalid or oversized output schema.")
            if tool.name in catalog:
                raise MCPRuntimeError("MCP server returned duplicate tool names.")
            catalog[tool.name] = raw
            if len(catalog) > MAX_MCP_TOOLS:
                raise MCPRuntimeError("MCP server returned too many tools.")
        cursor = getattr(page, "nextCursor", getattr(page, "next_cursor", None))
        pages += 1
        if not cursor:
            return catalog
        if pages >= MAX_MCP_PAGES:
            raise MCPRuntimeError("MCP server returned too many tool catalog pages.")


def execute_authorized_integration_tool(
    runtime: "MCPSessionPool",
    *,
    integration: Any,
    project_id: str,
    investigation_id: str,
    tool_name: str,
    capability_name: str | None = None,
    arguments: Mapping[str, Any],
    authorization_arguments: Mapping[str, Any] | None = None,
    auth_context: Any,
    timeout: float = DEFAULT_MCP_TIMEOUT_SECONDS,
    extra_secrets: tuple[str, ...] = (),
    max_result_chars: int | None = None,
    reject_oversize: bool = False,
) -> dict[str, Any]:
    """Validate tenant, discovered capability, project grant, then invoke MCP."""
    from app.serving.mcp_guardrails import authorize_tool_call

    started = monotonic()
    config = getattr(integration, "config_json", None) or {}
    integration_project = str(getattr(integration, "project_id", ""))
    integration_id = str(getattr(integration, "id", ""))
    if not getattr(integration, "enabled", False) or integration_project != str(project_id) or not integration_id:
        return {
            "result": None,
            "activity": {
                "integration": str(getattr(integration, "integration_type", "MCP")),
                "integration_id": integration_id,
                "transport": "MCP",
                "remote_tool_name": tool_name,
                "arguments": sanitize_payload(dict(arguments), extra_secrets=extra_secrets),
                "authorization": "denied",
                "duration_ms": round((monotonic() - started) * 1000, 3),
                "result_status": "unauthorized_request",
                "error": "MCP integration is not authorized for this project.",
                "evidence_count": 0,
            },
        }
    approved = {str(value) for value in config.get("authorized_mcp_tools") or []}
    discovered = {
        str(item.get("name"))
        for item in config.get("tools") or []
        if isinstance(item, Mapping)
    }
    server_names = {str(value) for value in config.get("server_tool_names") or []}
    if tool_name not in approved or tool_name not in discovered or tool_name not in server_names:
        return {
            "result": None,
            "activity": {
                "integration": str(getattr(integration, "integration_type", "MCP")),
                "integration_id": integration_id,
                "transport": "MCP",
                "remote_tool_name": tool_name,
                "arguments": sanitize_payload(dict(arguments), extra_secrets=extra_secrets),
                "authorization": "denied",
                "duration_ms": round((monotonic() - started) * 1000, 3),
                "result_status": "unauthorized_request",
                "error": "MCP tool is not in the discovered and project-approved capability set.",
                "evidence_count": 0,
            },
        }
    decision = authorize_tool_call(
        tool_name=capability_name or tool_name,
        arguments=dict(authorization_arguments or arguments),
        auth_context=auth_context,
        workflow="investigation",
    )
    if not decision.allowed:
        is_query_validation = decision.event_type in {"invalid_tool_arguments", "invalid_sql_query"}
        return {
            "result": None,
            "activity": {
                "integration": str(getattr(integration, "integration_type", "MCP")),
                "integration_id": integration_id,
                "transport": "MCP",
                "remote_tool_name": tool_name,
                "arguments": sanitize_payload(dict(arguments), extra_secrets=extra_secrets),
                "authorization": "not_applicable" if is_query_validation else "denied",
                "duration_ms": round((monotonic() - started) * 1000, 3),
                "result_status": "invalid_arguments" if is_query_validation else "unauthorized_request",
                "error": sanitize_sensitive_text(decision.reason, extra_secrets=extra_secrets)[:300],
                "evidence_count": 0,
            },
        }
    try:
        if getattr(integration, "integration_type", None) not in _ALLOWED_ENDPOINT_FIELDS:
            raise MCPRuntimeError("Unsupported MCP integration type.")
        endpoint = endpoint_for_integration(integration)
        headers = build_auth_headers(config, str(getattr(integration, "integration_type", "")))
        normalized = runtime.call(
            project_id=str(project_id),
            integration_id=integration_id,
            investigation_id=str(investigation_id),
            endpoint=endpoint,
            headers=headers,
            remote_tool_name=tool_name,
            arguments=arguments,
            allowed_tool_names=approved,
            timeout=timeout,
            extra_secrets=extra_secrets,
            max_result_chars=(max_result_chars or (MAX_MCP_TRACE_RESULT_CHARS if tool_name == "get_tempo_trace" else None)),
            reject_oversize=reject_oversize,
        )
        result_status = "remote_tool_error" if normalized.get("is_error") else (
            "empty_result" if not normalized.get("structured_content") and not normalized.get("text_content") and not normalized.get("resource_content") else "success"
        )
        remote_error = None
        if result_status == "remote_tool_error":
            err_texts = [str(t).strip() for t in (normalized.get("text_content") or []) if str(t).strip()]
            if err_texts:
                remote_error = sanitize_sensitive_text(" ".join(err_texts), extra_secrets=extra_secrets)[:240]
            elif normalized.get("structured_content") is not None:
                remote_error = sanitize_sensitive_text(str(normalized["structured_content"]), extra_secrets=extra_secrets)[:240]
        activity_payload = {
            "integration": str(getattr(integration, "integration_type", "MCP")),
            "integration_id": integration_id,
            "transport": "MCP",
            "remote_tool_name": tool_name,
            "arguments": sanitize_payload(dict(arguments), extra_secrets=extra_secrets),
            "authorization": "allowed",
            "duration_ms": round((monotonic() - started) * 1000, 3),
            "result_status": result_status,
            "evidence_count": 0,
        }
        if remote_error:
            activity_payload["error"] = remote_error
        return {
            "result": normalized,
            "activity": activity_payload,
        }
    except MCPRuntimeError as exc:
        reason = sanitize_sensitive_text(str(exc), extra_secrets=extra_secrets)[:300]
        lower_reason = reason.lower()
        status = (
            "invalid_arguments" if "invalid arguments" in lower_reason else
            "timeout" if "timed out" in lower_reason else
            "protocol_failure" if "protocol" in lower_reason or "session" in lower_reason else
            "connection_failure"
        )
        return {
            "result": None,
            "activity": {
                "integration": str(getattr(integration, "integration_type", "MCP")),
                "integration_id": integration_id,
                "transport": "MCP",
                "remote_tool_name": tool_name,
                "arguments": sanitize_payload(dict(arguments), extra_secrets=extra_secrets),
                "authorization": "denied" if "authorized" in reason or "policy" in reason else "allowed",
                "duration_ms": round((monotonic() - started) * 1000, 3),
                "result_status": status,
                "error": reason,
                "evidence_count": 0,
            },
        }


@dataclass
class _SessionEntry:
    project_id: str
    integration_id: str
    investigation_id: str
    endpoint: str
    credential_fingerprint: str
    ready: asyncio.Future[Any]
    commands: asyncio.Queue[Any]
    last_used: float
    owner_task: asyncio.Task[Any] | None = None
    session: ClientSession | None = None
    catalog: dict[str, dict[str, Any]] | None = None
    protocol_version: str = "unknown"
    capabilities: Any = None


class MCPSessionPool:
    """A small thread-backed session pool scoped to project/integration/investigation."""

    def __init__(self, *, max_result_chars: int = MAX_MCP_RESULT_CHARS):
        self.max_result_chars = max_result_chars
        self._lock = threading.RLock()
        self._sessions: dict[tuple[str, str, str], _SessionEntry] = {}
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="mcp-client-runtime", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=2)

    def _serve(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._ready.set()
        self._loop.run_forever()

    async def _session_worker(self, entry: _SessionEntry, headers: dict[str, str], timeout: float) -> None:
        try:
            async with AsyncExitStack() as stack:
                read_stream, write_stream, _ = await stack.enter_async_context(
                    streamablehttp_client(
                        entry.endpoint,
                        headers=headers,
                        timeout=timeout,
                        sse_read_timeout=timeout,
                        terminate_on_close=True,
                        httpx_client_factory=_secure_http_client_factory,
                    )
                )
                session = await stack.enter_async_context(
                    ClientSession(read_stream, write_stream, read_timeout_seconds=timedelta(seconds=timeout))
                )
                initialize = await session.initialize()
                catalog = await _list_all_tools(session)
                entry.session = session
                entry.catalog = catalog
                entry.protocol_version = str(getattr(initialize, "protocolVersion", "unknown"))
                entry.capabilities = getattr(initialize, "capabilities", None)
                if not entry.ready.done():
                    entry.ready.set_result(entry)
                while True:
                    command = await entry.commands.get()
                    if command[0] == "close":
                        return
                    _, tool_name, arguments, request_timeout, response_future = command
                    try:
                        result = await session.call_tool(
                            tool_name,
                            arguments,
                            read_timeout_seconds=timedelta(seconds=request_timeout),
                        )
                        if not response_future.done():
                            response_future.set_result(result)
                    except BaseException as exc:
                        if not response_future.done():
                            response_future.set_exception(exc)
                        # Protocol/connection exceptions invalidate the reusable
                        # transport; close it in this owning task and reconnect on
                        # the next authorized request. Tool errors arrive as results.
                        return
        except BaseException as exc:
            if not entry.ready.done():
                entry.ready.set_exception(exc)

    async def _stop_entry(self, entry: _SessionEntry) -> None:
        if entry.owner_task and not entry.owner_task.done():
            await entry.commands.put(("close",))
            try:
                await entry.owner_task
            except BaseException:
                pass

    async def _connect(self, *, project_id: str, integration_id: str, investigation_id: str, endpoint: str, headers: dict[str, str], timeout: float) -> _SessionEntry:
        key = (str(project_id), str(integration_id), str(investigation_id))
        old = self._sessions.get(key)
        fingerprint = hashlib.sha256(
            json.dumps(headers, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if (
            old
            and old.endpoint == endpoint
            and old.credential_fingerprint == fingerprint
            and old.owner_task
            and not old.owner_task.done()
        ):
            old.last_used = monotonic()
            await old.ready
            return old
        if old:
            await self._stop_entry(old)
            self._sessions.pop(key, None)
        ready = self._loop.create_future()
        entry = _SessionEntry(
            project_id=str(project_id),
            integration_id=str(integration_id),
            investigation_id=str(investigation_id),
            endpoint=endpoint,
            credential_fingerprint=fingerprint,
            ready=ready,
            commands=asyncio.Queue(),
            last_used=monotonic(),
        )
        self._sessions[key] = entry
        entry.owner_task = asyncio.create_task(self._session_worker(entry, headers, timeout))
        await entry.ready
        return entry

    def _submit(self, coro: Any, timeout: float) -> Any:
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        try:
            return future.result(timeout=max(0.1, timeout))
        except FutureTimeoutError as exc:
            future.cancel()
            raise MCPRuntimeError("MCP request timed out.") from exc
        except MCPRuntimeError:
            raise
        except Exception as exc:
            cause = _leaf_exception(exc)
            name = type(cause).__name__.lower()
            response = getattr(cause, "response", None)
            status_code = getattr(response, "status_code", None)
            cause_text = str(cause)
            if "timeout" in name or "timed out" in cause_text.lower():
                message = "MCP request timed out."
            elif status_code in {401, 403}:
                message = f"MCP server rejected caller authentication (HTTP {status_code}); check the MCP transport token."
            elif status_code:
                message = f"MCP server returned HTTP {status_code} during protocol negotiation."
            elif isinstance(cause, httpx.HTTPError):
                message = f"MCP connection failed ({type(cause).__name__})."
            elif "session" in cause_text.lower() and ("expired" in cause_text.lower() or "not found" in cause_text.lower()):
                message = "MCP session expired; a new session will be created on the next request."
            else:
                detail = sanitize_sensitive_text(cause_text)[:180].strip()
                message = f"MCP protocol request failed ({type(cause).__name__})" + (f": {detail}" if detail else ".")
            raise MCPRuntimeError(message) from exc

    def discover(self, *, project_id: str, integration_id: str, investigation_id: str, endpoint: str, headers: Mapping[str, str] | None = None, timeout: float = DEFAULT_MCP_TIMEOUT_SECONDS) -> list[dict[str, Any]]:
        endpoint = validate_mcp_endpoint(endpoint)
        with self._lock:
            entry = self._submit(self._connect(
                project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
                endpoint=endpoint, headers=dict(headers or {}), timeout=timeout,
            ), timeout + 2)
            return list((entry.catalog or {}).values())

    def session_metadata(self, *, project_id: str, integration_id: str, investigation_id: str) -> dict[str, Any]:
        """Return non-secret negotiated protocol and server capability metadata."""
        key = (str(project_id), str(integration_id), str(investigation_id))
        with self._lock:
            entry = self._sessions.get(key)
            if entry is None or not entry.ready.done():
                raise MCPRuntimeError("MCP session is not initialized.")
            capabilities = entry.capabilities
            if hasattr(capabilities, "model_dump"):
                capabilities = capabilities.model_dump(mode="json", exclude_none=True)
            return {
                "protocol_version": entry.protocol_version,
                "capabilities": capabilities,
                "tool_count": len(entry.catalog or {}),
            }

    def call(self, *, project_id: str, integration_id: str, investigation_id: str, endpoint: str, headers: Mapping[str, str] | None, remote_tool_name: str, arguments: Mapping[str, Any], allowed_tool_names: set[str] | frozenset[str], timeout: float = DEFAULT_MCP_TIMEOUT_SECONDS, extra_secrets: tuple[str, ...] = (), max_result_chars: int | None = None, reject_oversize: bool = False) -> dict[str, Any]:
        endpoint = validate_mcp_endpoint(endpoint)
        if remote_tool_name not in allowed_tool_names:
            raise MCPRuntimeError("MCP tool is not authorized for this integration.")

        async def invoke() -> tuple[dict[str, Any], Any]:
            entry = await self._connect(
                project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
                endpoint=endpoint, headers=dict(headers or {}), timeout=timeout,
            )
            definition = (entry.catalog or {}).get(remote_tool_name)
            if not definition:
                raise MCPRuntimeError("MCP tool was not discovered from the configured server.")
            schema = definition.get("inputSchema") or definition.get("input_schema") or {"type": "object"}
            errors = list(Draft202012Validator(schema).iter_errors(dict(arguments)))
            if errors:
                raise MCPRuntimeError("Invalid arguments: MCP input schema validation failed.")
            entry.last_used = monotonic()
            response_future = self._loop.create_future()
            await entry.commands.put(("call", remote_tool_name, dict(arguments), timeout, response_future))
            result = await response_future
            return normalize_mcp_result(
                result,
                max_chars=max_result_chars or self.max_result_chars,
                extra_secrets=extra_secrets,
                prioritize_trace_spans=remote_tool_name == "get_tempo_trace",
                reject_oversize=reject_oversize,
            ), entry

        with self._lock:
            normalized, entry = self._submit(invoke(), timeout + 2)
        normalized["integration_id"] = str(integration_id)
        normalized["transport"] = "mcp"
        normalized["remote_tool_name"] = remote_tool_name
        normalized["protocol_version"] = entry.protocol_version
        return normalized

    def close_investigation(self, project_id: str, investigation_id: str) -> None:
        async def close() -> None:
            keys = [key for key in self._sessions if key[0] == str(project_id) and key[2] == str(investigation_id)]
            for key in keys:
                entry = self._sessions.pop(key)
                await self._stop_entry(entry)

        with self._lock:
            self._submit(close(), 7.0)

    def close(self) -> None:
        async def close_all() -> None:
            for entry in list(self._sessions.values()):
                await self._stop_entry(entry)
            self._sessions.clear()

        with self._lock:
            if self._loop.is_closed():
                return
            self._submit(close_all(), 7.0)
            self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=2)

    def __enter__(self) -> "MCPSessionPool":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

