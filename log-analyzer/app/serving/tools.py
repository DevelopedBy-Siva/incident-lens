"""Read-only LangChain investigation tools backed by an injected ScenarioEnvironment."""

from __future__ import annotations

import json
import inspect
import posixpath
import re
from threading import Lock
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Callable, Mapping, Sequence

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field, field_validator

from app.data.scenarios import ScenarioEnvironment
from app.serving.evidence_provider import GrafanaLiveProvider, ProviderUnavailableError, TelemetryProvider
from app.data.ingestion.grafana_connector import normalize_log_severity_filter
from app.serving.mcp_guardrails import (
    DEFAULT_MAX_DEPLOYMENT_LOOKBACK_DAYS,
    DEFAULT_MAX_TELEMETRY_LOOKBACK_HOURS,
    DEFAULT_MAX_TOOL_OUTPUT_CHARS,
    DEFAULT_TOOL_TIMEOUT_SECONDS,
    ToolAuthorizationContext,
    authorize_tool_call,
    build_guardrail_event,
)
from app.serving.mcp_runtime import MCPSessionPool, execute_authorized_integration_tool
from app.serving.grafana_mcp_provider import (
    DATASOURCE_CONFIG_KEYS,
    GrafanaMCPMappingError,
    build_remote_arguments,
    normalize_grafana_response,
    select_remote_tool,
)
from app.serving.supabase_mcp_provider import (
    MAX_DB_ROWS_PER_CALL,
    SupabaseMCPMappingError,
    build_supabase_remote_arguments,
    normalize_supabase_response,
    select_supabase_remote_tool,
)
from app.serving.github_mcp_provider import (
    GitHubBranchResolutionError, GitHubMCPMappingError, build_github_remote_arguments,
    classify_directory_entry, extract_single_commit_sha,
    normalize_github_response, select_github_remote_tool,
)
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import sanitize_payload, sanitize_sensitive_text, trace_tool_call
from app.shared.schemas import EvidenceRecord, ToolOutcomeStatus, ToolResult

MAX_RECORDS_PER_TOOL_CALL = 20
MAX_CONTENT_CHARS = 1000
DEFAULT_MAX_TIME_RANGE_HOURS = DEFAULT_MAX_TELEMETRY_LOOKBACK_HOURS
DEPLOYMENT_MAX_TIME_RANGE_HOURS = 24 * DEFAULT_MAX_DEPLOYMENT_LOOKBACK_DAYS
MAX_TOOL_OUTPUT_CHARS = DEFAULT_MAX_TOOL_OUTPUT_CHARS
DEFAULT_TOOL_TIMEOUT = DEFAULT_TOOL_TIMEOUT_SECONDS
MAX_QUERY_LENGTH = 200
_METRIC_NAME_PATTERN = re.compile(r"^(?:[a-zA-Z0-9_.-]{1,80}|(?:latency_)?p(?:50|90|95|99))$", re.IGNORECASE)
_GITHUB_BRANCH_RESOLUTION_CACHE: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
_GITHUB_BRANCH_RESOLUTION_CACHE_LOCK = Lock()
_MAX_GITHUB_BRANCH_RESOLUTION_CACHE_ENTRIES = 512


def _coerce_null_str(value: Any) -> Any:
    if isinstance(value, str) and value.strip().lower() in {"none", "null"}:
        return None
    return value


def _preserve_literal_null_schema(schema: dict[str, Any]) -> None:
    """Keep the internal normalization marker out of provider-facing JSON Schema."""
    schema.pop("preserve_null_sentinel", None)


_preserve_literal_null_schema.preserve_null_sentinel = True


def _database_query_failure_guidance(
    capability: str,
    message: str,
    referenced_tables: Sequence[str] = (),
    known_schemas: Mapping[str, Sequence[str]] | None = None,
) -> str:
    """Preserve SQL execution failures and provide schema-grounded recovery guidance."""
    text = str(message or "Database query execution failed.")
    if capability != "execute_readonly_sql" or not re.search(
        r"\b42703\b|undefined[_ ]column", text, re.IGNORECASE
    ):
        return text
    matched_schema_bits: list[str] = []
    if known_schemas:
        ref_low = {str(t).strip().lower() for t in referenced_tables if str(t).strip()}
        for tbl, cols in known_schemas.items():
            tbl_low = str(tbl).strip().lower()
            short_tbl = tbl_low.split(".", 1)[-1]
            if not ref_low or tbl_low in ref_low or short_tbl in ref_low or any(
                r.split(".", 1)[-1] == short_tbl for r in ref_low
            ):
                if cols:
                    matched_schema_bits.append(f"{tbl}({', '.join(str(c) for c in cols[:32])})")
    if matched_schema_bits:
        return (
            f"PostgreSQL undefined_column (SQLSTATE 42703): {text[:180]}. "
            "The database query was executed and failed; this is not an authorization denial or an unavailable integration. "
            f"Known columns from prior inspect_schema: {'; '.join(matched_schema_bits)}. "
            "Do NOT re-call inspect_schema; retry execute_readonly_sql using only these exact column names."
        )
    tables = ", ".join(str(name) for name in referenced_tables)
    table_hint = f" ({tables})" if tables else " for the referenced table"
    return (
        f"PostgreSQL undefined_column (SQLSTATE 42703): {text[:180]}. "
        "The database query was executed and failed; this is not an authorization denial or an unavailable integration. "
        f"Call inspect_schema to inspect the authorized table{table_hint}, then retry using returned column names."
    )


class TimeRange(BaseModel):
    """Inclusive UTC time window."""

    start: datetime = Field(description="ISO-8601 UTC start.")
    end: datetime = Field(description="ISO-8601 UTC end.")


class SearchLogsInput(BaseModel):
    """Arguments for search_logs."""

    service: str = Field(description="In-scope service name.")
    time_range: TimeRange = Field(description="Bounded query window.")
    query: str | None = Field(
        default=None,
        description=(
            "Optional literal substring (never regex). Omit this field when no text filter is needed; "
            "the strings 'None' and 'null' are treated as literal search terms, not as missing values."
        ),
        json_schema_extra=_preserve_literal_null_schema,
    )
    severity: str | list[str] | None = Field(
        default=None,
        description="Optional log levels as one level or a list (debug, info, warn, error, critical). Omit or use null when searching by correlation_id/trace_id.",
    )
    correlation_id: str | None = Field(
        default=None,
        description="Optional literal correlation ID to follow events across services.",
    )
    trace_id: str | None = Field(
        default=None,
        description="Optional literal trace ID to follow events across services.",
    )

    @field_validator("severity", mode="before")
    @classmethod
    def _validate_severity(cls, value: Any) -> list[str] | None:
        value = _coerce_null_str(value)
        if value is None:
            return None
        return list(normalize_log_severity_filter(value)) or None

    @field_validator("correlation_id", "trace_id", mode="before")
    @classmethod
    def _clean_optional_ids(cls, value: Any) -> Any:
        return _coerce_null_str(value)


class GetMetricsInput(BaseModel):
    """Arguments for get_metrics."""

    service: str = Field(description="In-scope service name.")
    metric: str = Field(description="Metric name or percentile (p50, p90, p95, p99).")
    time_range: TimeRange = Field(description="Bounded query window.")


class ListMetricsInput(BaseModel):
    """Arguments for discovering source-provided metric names."""

    service: str = Field(description="In-scope service name.")


class GetDeploymentsInput(BaseModel):
    """Arguments for get_deployments."""

    service: str = Field(description="In-scope service name.")
    time_range: TimeRange = Field(description="Bounded window (up to 7 days).")


class GetTracesInput(BaseModel):
    """Arguments for get_traces."""

    service: str = Field(description="In-scope service name.")
    time_range: TimeRange = Field(description="Bounded query window.")
    trace_id: str | None = Field(default=None, description="Optional source trace identifier to inspect directly.")

    @field_validator("trace_id", mode="before")
    @classmethod
    def _clean_trace_id(cls, value: Any) -> Any:
        return _coerce_null_str(value)


class GetAlertDetailsInput(BaseModel):
    """Arguments for get_alert_details."""

    service: str = Field(description="Authorized service name.")
    rule_id: str | None = Field(default=None, description="Optional Grafana alert rule UID.")

    @field_validator("rule_id", mode="before")
    @classmethod
    def _clean_rule_id(cls, value: Any) -> Any:
        return _coerce_null_str(value)


class GitHubSearchCodeInput(BaseModel):
    query: str = Field(min_length=1, max_length=120, description="Plain code term; repository/path qualifiers are added by authorization.")
    ref: str | None = Field(default=None, description="Authorized branch or reference.")
    limit: int = Field(default=8, ge=1, le=8)


class GitHubGetFileInput(BaseModel):
    path: str = Field(min_length=1, description="Repository-relative source path in an authorized directory.")
    ref: str | None = Field(default=None, description="Authorized branch or reference.")
    start_line: int = Field(default=1, ge=1, description="Optional 1-based starting line number.")
    end_line: int | None = Field(
        default=None,
        ge=1,
        description="Optional inclusive ending line number; excerpt remains bounded to 6000 chars and MAX_GITHUB_LINES.",
    )


class GitHubListCommitsInput(BaseModel):
    ref: str | None = Field(default=None, description="Authorized branch or reference.")
    limit: int = Field(default=5, ge=1, le=5)


class GitHubGetCommitInput(BaseModel):
    sha: str = Field(min_length=40, max_length=40, description="Full commit SHA; changed paths are filtered to authorized source directories.")
    ref: str | None = Field(default=None, description="Authorized branch or reference associated with this investigation.")


class InspectSchemaInput(BaseModel):
    """Arguments for inspect_schema."""

    schemas: list[str] | None = Field(default=None, description="Optional authorized schemas subset.")
    table_filter: str | None = Field(
        default=None,
        description="Optional table name substring filter. Omit table_filter to retrieve all authorized tables and columns in one call.",
    )

    @field_validator("schemas", mode="before")
    @classmethod
    def _clean_schemas(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and value.strip().lower() in {"", "none", "null"}):
            return None
        if isinstance(value, str):
            value = [part.strip() for part in value.split(",") if part.strip()]
        if isinstance(value, (list, tuple)):
            if any(not isinstance(item, str) for item in value):
                raise ValueError("schemas must be a list of schema-name strings")
            cleaned = [item.strip() for item in value if item.strip().lower() not in {"", "none", "null"}]
            return cleaned or None
        raise ValueError("schemas must be a string or a list of schema-name strings")

    @field_validator("table_filter", mode="before")
    @classmethod
    def _clean_table_filter(cls, value: Any) -> Any:
        return _coerce_null_str(value)


class GetConnectionStatsInput(BaseModel):
    """Arguments for get_connection_stats."""

    purpose: str | None = Field(default=None, description="Brief diagnostic reason.")


class GetLockWaitsInput(BaseModel):
    """Arguments for get_lock_waits."""

    purpose: str | None = Field(default=None, description="Brief diagnostic reason.")


class GetSlowQueriesInput(BaseModel):
    """Arguments for get_slow_queries."""

    min_duration_ms: int = Field(default=500, ge=0, le=300_000, description="Minimum active query duration in ms.")


class ExecuteReadonlySQLInput(BaseModel):
    """Arguments for execute_readonly_sql."""

    sql: str = Field(
        description=(
            "Single read-only PostgreSQL SELECT against authorized tables. "
            "Every non-aggregate SELECT MUST include an explicit LIMIT <= 50 (even with WHERE ... IN (...) or primary-key filters)."
        )
    )
    purpose: str | None = Field(default=None, description="Brief diagnostic purpose.")


class GetDatabaseLogsInput(BaseModel):
    """Arguments for get_database_logs."""

    log_source: str = Field(default="postgres", description="Authorized log source ('postgres' or 'api').")
    lookback_minutes: int = Field(default=60, ge=1, le=1440, description="Lookback minutes (1..1440).")


class GetDatabaseAdvisorsInput(BaseModel):
    """Arguments for get_database_advisors."""

    advisor_type: str = Field(default="performance", description="'performance' or 'security'.")


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_scope_and_window(
    scenario: ScenarioEnvironment,
    *,
    service: str,
    time_range: TimeRange,
    max_hours: int,
) -> str | None:
    cleaned_service = service.strip()
    if not cleaned_service:
        return "service must not be empty"
    if cleaned_service not in scenario.allowed_services:
        allowed = ", ".join(scenario.allowed_services)
        return f"service {cleaned_service!r} is outside allowed scope ({allowed})"
    start = _utc(time_range.start)
    end = _utc(time_range.end)
    if start >= end:
        return "time_range.start must be strictly earlier than time_range.end"
    if end - start > timedelta(hours=max_hours):
        return f"time_range span exceeds maximum allowed {max_hours} hours"
    return None


def _run_tool(
    *,
    tool_name: str,
    validated_args: dict[str, Any],
    investigation_id: str,
    workflow_name: str,
    model_name: str,
    execute_fn: Callable[[], ToolResult],
    auth_context: ToolAuthorizationContext | None = None,
    tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT,
    extra_secrets: Sequence[str] = (),
    max_output_chars: int = MAX_TOOL_OUTPUT_CHARS,
) -> dict[str, Any]:
    call_id = f"call-{uuid.uuid4().hex[:12]}"
    started = perf_counter()
    sanitized_args = sanitize_payload(validated_args, extra_secrets=extra_secrets)

    # Centralized execution-time MCP authorization check
    auth_decision = authorize_tool_call(
        tool_name=tool_name,
        arguments=validated_args,
        auth_context=auth_context,
        workflow="investigation",
    )
    with trace_tool_call(
        tool_name=tool_name,
        arguments=sanitized_args,
        investigation_id=investigation_id,
        workflow_name=workflow_name,
        model_name=model_name,
        prompt_version=POLICY_VERSION,
    ) as trace_handle:
        if not auth_decision.allowed:
            duration_ms = round((perf_counter() - started) * 1000.0, 3)
            denied = ToolResult(
                call_id=call_id,
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.INVALID_QUERY,
                output=None,
                evidence_ids=[],
                message=auth_decision.reason,
                error=auth_decision.reason,
                duration_ms=duration_ms,
            )
            trace_handle.record_outcome(
                status=denied.status.value,
                result_count=0,
                duration_ms=duration_ms,
                evidence_ids=[],
                error=denied.error,
            )
            return denied.model_dump(mode="json")

        executor = ThreadPoolExecutor(max_workers=1)
        future = executor.submit(execute_fn)
        try:
            result = future.result(timeout=max(0.05, float(tool_timeout_seconds)))
            executor.shutdown(wait=True)
            result.call_id = call_id
            result.duration_ms = round((perf_counter() - started) * 1000.0, 3)
            if result.message:
                result.message = sanitize_sensitive_text(result.message, extra_secrets=extra_secrets)
            if result.error:
                result.error = sanitize_sensitive_text(result.error, extra_secrets=extra_secrets)
            if isinstance(result.output, dict):
                result.output = sanitize_payload(result.output, extra_secrets=extra_secrets)
                _enforce_output_size_bound(result.output, max_output_chars=max_output_chars)
            records = (
                result.output.get("records", [])
                if isinstance(result.output, dict)
                else []
            )
            result.evidence_ids = [
                str(rec.get("evidence_id"))
                for rec in records
                if isinstance(rec, dict) and rec.get("evidence_id")
            ] or result.evidence_ids
            trace_handle.record_outcome(
                status=result.status.value,
                result_count=len(records),
                duration_ms=result.duration_ms,
                evidence_ids=result.evidence_ids,
                error=result.error,
            )
            return result.model_dump(mode="json")
        except FutureTimeoutError:
            future.cancel()
            executor.shutdown(wait=False, cancel_futures=True)
            duration_ms = round((perf_counter() - started) * 1000.0, 3)
            timed_out = ToolResult(
                call_id=call_id,
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.EXECUTION_FAILURE,
                output=None,
                evidence_ids=[],
                message=f"Tool {tool_name} exceeded {tool_timeout_seconds:.1f}s timeout.",
                error=f"TimeoutError: tool execution exceeded {tool_timeout_seconds:.1f}s timeout",
                duration_ms=duration_ms,
            )
            trace_handle.record_outcome(
                status=timed_out.status.value,
                result_count=0,
                duration_ms=duration_ms,
                evidence_ids=[],
                error=timed_out.error,
            )
            return timed_out.model_dump(mode="json")
        except ProviderUnavailableError as exc:
            executor.shutdown(wait=True)
            duration_ms = round((perf_counter() - started) * 1000.0, 3)
            err_msg = sanitize_sensitive_text(str(exc) or "telemetry unavailable", extra_secrets=extra_secrets)
            unavailable = ToolResult(
                call_id=call_id,
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.UNAVAILABLE,
                output=None,
                evidence_ids=[],
                message=sanitize_sensitive_text(str(exc), extra_secrets=extra_secrets)
                or f"{tool_name} telemetry is unavailable.",
                error=err_msg,
                duration_ms=duration_ms,
            )
            trace_handle.record_outcome(
                status=unavailable.status.value,
                result_count=0,
                duration_ms=duration_ms,
                evidence_ids=[],
                error=unavailable.error,
            )
            return unavailable.model_dump(mode="json")
        except Exception as exc:  # noqa: BLE001 - tools must surface structured failure
            executor.shutdown(wait=True)
            duration_ms = round((perf_counter() - started) * 1000.0, 3)
            err_msg = sanitize_sensitive_text(f"{type(exc).__name__}: {exc}", extra_secrets=extra_secrets)
            failure = ToolResult(
                call_id=call_id,
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.EXECUTION_FAILURE,
                output=None,
                evidence_ids=[],
                message="Tool execution failed unexpectedly.",
                error=err_msg,
                duration_ms=duration_ms,
            )
            trace_handle.record_outcome(
                status=failure.status.value,
                result_count=0,
                duration_ms=duration_ms,
                evidence_ids=[],
                error=failure.error,
            )
            return failure.model_dump(mode="json")


def _enforce_output_size_bound(output: dict[str, Any], *, max_output_chars: int) -> None:
    """Truncate serialized tool output records cleanly to prevent oversized MCP payloads."""
    records = output.get("records")
    if not isinstance(records, list) or not records:
        return
    serialized_len = len(json.dumps(output, default=str))
    if serialized_len <= max_output_chars:
        return

    trimmed: list[dict[str, Any]] = []
    running = 64
    for rec in records:
        chunk = json.dumps(rec, default=str)
        if running + len(chunk) > max_output_chars and trimmed:
            output["truncated"] = True
            break
        if len(chunk) > max_output_chars and isinstance(rec, dict) and isinstance(rec.get("content"), str):
            rec = dict(rec)
            rec["content"] = rec["content"][: max(100, max_output_chars // 2)]
        trimmed.append(rec)
        running += len(json.dumps(rec, default=str))
    output["records"] = trimmed
    output["count"] = len(trimmed)
    output["returned_count"] = len(trimmed)
    output["truncated"] = True


def _sanitize_record(
    record: EvidenceRecord,
    *,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    data = record.model_dump(mode="json")
    if isinstance(data.get("content"), str):
        data["content"] = sanitize_sensitive_text(data["content"], extra_secrets=extra_secrets)
    if isinstance(data.get("summary"), str):
        data["summary"] = sanitize_sensitive_text(data["summary"], extra_secrets=extra_secrets)
    if isinstance(data.get("metadata"), dict):
        data["metadata"] = sanitize_payload(data["metadata"], extra_secrets=extra_secrets)
    return data


def _records_output(
    records: list[EvidenceRecord],
    matches_retrieved: int,
    *,
    result_limit: int = MAX_RECORDS_PER_TOOL_CALL,
    exact_total: bool = True,
    extra_secrets: Sequence[str] = (),
) -> dict[str, Any]:
    returned_count = len(records)
    return {
        "records": [_sanitize_record(record, extra_secrets=extra_secrets) for record in records],
        "count": returned_count,
        "returned_count": returned_count,
        "matches_retrieved": matches_retrieved,
        "matching_total": matches_retrieved if exact_total else None,
        "total_matches": matches_retrieved if exact_total else None,
        "result_limit": result_limit,
        "truncated": matches_retrieved > returned_count,
    }


def build_investigation_tools(
    scenario: ScenarioEnvironment | TelemetryProvider,
    *,
    investigation_id: str = "standalone",
    workflow_name: str = "investigation_tools",
    model_name: str = "deterministic",
    auth_context: ToolAuthorizationContext | None = None,
    mcp_runtime: MCPSessionPool | None = None,
    mcp_integrations: Sequence[Any] = (),
    tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT,
    extra_secrets: Sequence[str] = (),
    max_output_chars: int = MAX_TOOL_OUTPUT_CHARS,
) -> list[StructuredTool]:
    """Build the four read-only LangChain tools bound to a telemetry provider."""

    grafana_mcp = next(
        (
            row for row in mcp_integrations
            if getattr(row, "integration_type", None) == "grafana_mcp"
            and bool(getattr(row, "enabled", False))
            and str((getattr(row, "config_json", None) or {}).get("mcp_endpoint") or "").strip()
        ),
        None,
    )

    def _execute_remote_mcp(tool_name: str, arguments: dict[str, Any]) -> ToolResult | None:
        if mcp_runtime is None or grafana_mcp is None:
            return None
        config = dict(getattr(grafana_mcp, "config_json", None) or {})
        discovered = {str(name) for name in config.get("server_tool_names") or []}
        approved = {str(name) for name in config.get("authorized_mcp_tools") or []}
        remote_name = select_remote_tool(tool_name, discovered & approved, arguments)
        if not remote_name:
            return ToolResult(
                call_id="pending", tool_name=tool_name, success=False,
                status=ToolOutcomeStatus.UNAVAILABLE, output=None, evidence_ids=[],
                message=f"No discovered and approved Grafana MCP tool supports {tool_name}.",
                error="Grafana MCP capability unavailable or not approved",
            )
        tool_manifest = next(
            (item for item in config.get("tools") or [] if isinstance(item, dict) and item.get("name") == remote_name),
            {},
        )
        try:
            remote_args = build_remote_arguments(
                tool_name, remote_name,
                tool_manifest.get("inputSchema") or tool_manifest.get("input_schema") or {},
                arguments, config,
            )
        except GrafanaMCPMappingError as exc:
            return ToolResult(
                call_id="pending", tool_name=tool_name, success=False,
                status=ToolOutcomeStatus.UNAVAILABLE, output=None, evidence_ids=[],
                message=str(exc), error="Grafana MCP tool schema or datasource scope is incompatible",
            )
        datasource_key = DATASOURCE_CONFIG_KEYS.get(remote_name)
        datasource_uid = str(config.get(datasource_key) or "").strip() if datasource_key else None
        auth_args = dict(arguments)
        if datasource_uid:
            auth_args["datasource_uid"] = datasource_uid
        response = execute_authorized_integration_tool(
            mcp_runtime,
            integration=grafana_mcp,
            project_id=str(getattr(auth_context, "project_id", "") or ""),
            investigation_id=investigation_id,
            tool_name=remote_name,
            capability_name=tool_name,
            arguments=remote_args,
            authorization_arguments=auth_args,
            auth_context=auth_context,
            timeout=tool_timeout_seconds,
            extra_secrets=tuple(extra_secrets),
        )
        activity = response["activity"]
        raw = response.get("result")
        status = activity.get("result_status")
        if status == "empty_result":
            result_status = ToolOutcomeStatus.EMPTY
            successful = True
        elif status == "success":
            result_status = ToolOutcomeStatus.OK
            successful = True
        elif status in {"unauthorized_request", "invalid_arguments"}:
            result_status = ToolOutcomeStatus.INVALID_QUERY
            successful = False
        else:
            result_status = ToolOutcomeStatus.EXECUTION_FAILURE
            successful = False
        records = normalize_grafana_response(
            tool_name, remote_name, raw or {}, datasource_uid=datasource_uid,
            allowed_services={str(item) for item in getattr(scenario, "allowed_services", ())},
            requested_service=str(arguments.get("service") or "") or None,
            request_arguments=arguments,
            max_records=MAX_RECORDS_PER_TOOL_CALL,
        ) if status in {"success", "empty_result"} else []
        evidence_output = _records_output(records, len(records), exact_total=False, extra_secrets=extra_secrets)
        activity["evidence_count"] = len(records)
        return ToolResult(
            call_id="pending",
            tool_name=tool_name,
            success=successful,
            status=result_status,
            output={**evidence_output, "activity": activity} if raw is not None else None,
            evidence_ids=[record.evidence_id for record in records],
            message=("MCP tool returned no normalized records." if not records and status in {"success", "empty_result"} else None),
            error=activity.get("error") if not successful else None,
        )

    def get_alert_details(service: str, rule_id: str | None = None) -> dict[str, Any]:
        args = {"service": service, "rule_id": rule_id}

        def _execute() -> ToolResult:
            if service.strip() not in scenario.allowed_services:
                return ToolResult(
                    call_id="pending", tool_name="get_alert_details", success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY, error="service is outside allowed scope.",
                )
            remote = _execute_remote_mcp("get_alert_details", args)
            if remote is None:
                return ToolResult(
                    call_id="pending", tool_name="get_alert_details", success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE, error="Grafana MCP alert tool is unavailable.",
                )
            return remote

        return _run_tool(
            tool_name="get_alert_details", validated_args=args,
            investigation_id=investigation_id, workflow_name=workflow_name,
            model_name=model_name, execute_fn=_execute, auth_context=auth_context,
            tool_timeout_seconds=tool_timeout_seconds, extra_secrets=extra_secrets,
            max_output_chars=max_output_chars,
        )

    def search_logs(
        service: str,
        time_range: TimeRange,
        query: str | None = None,
        severity: list[str] | None = None,
        correlation_id: str | None = None,
        trace_id: str | None = None,
    ) -> dict[str, Any]:
        args = {
            "service": service,
            "time_range": time_range.model_dump(mode="json"),
            "query": query,
            "severity": severity,
            "correlation_id": correlation_id,
            "trace_id": trace_id,
        }

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=time_range,
                max_hours=DEFAULT_MAX_TIME_RANGE_HOURS,
            )
            if scope_error:
                return ToolResult(
                    call_id="pending",
                    tool_name="search_logs",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=scope_error,
                )
            cleaned_query = (query or "").strip()
            if (
                query is not None
                and not cleaned_query
                and not any((severity, correlation_id, trace_id))
            ):
                return ToolResult(
                    call_id="pending",
                    tool_name="search_logs",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error="query must not be blank when provided",
                )
            if len(cleaned_query) > MAX_QUERY_LENGTH:
                return ToolResult(
                    call_id="pending",
                    tool_name="search_logs",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=f"query exceeds maximum length of {MAX_QUERY_LENGTH} characters",
                )
            mcp_result = _execute_remote_mcp("search_logs", args)
            if mcp_result is not None:
                return mcp_result
            if scenario.is_source_unavailable("logs"):
                return ToolResult(
                    call_id="pending",
                    tool_name="search_logs",
                    success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="Log telemetry is unavailable for this scenario.",
                    error="logs source unavailable",
                )

            query_args = dict(
                service=service.strip(),
                start=time_range.start,
                end=time_range.end,
                query=cleaned_query,
                limit=MAX_RECORDS_PER_TOOL_CALL,
                max_content_chars=MAX_CONTENT_CHARS,
            )
            supported_args = inspect.signature(scenario.query_logs).parameters
            for key, value in (("severity", severity), ("correlation_id", correlation_id), ("trace_id", trace_id)):
                if value and key in supported_args:
                    query_args[key] = value
            records, total = scenario.query_logs(**query_args)
            if not records:
                return ToolResult(
                    call_id="pending",
                    tool_name="search_logs",
                    success=True,
                    status=ToolOutcomeStatus.EMPTY,
                    output=_records_output([], 0, exact_total=not isinstance(scenario, GrafanaLiveProvider)),
                    evidence_ids=[],
                    message="No logs matched the query in the requested window.",
                )
            return ToolResult(
                call_id="pending",
                tool_name="search_logs",
                success=True,
                status=ToolOutcomeStatus.OK,
                output=_records_output(
                    records,
                    total,
                    exact_total=not isinstance(scenario, GrafanaLiveProvider),
                ),
                evidence_ids=[record.evidence_id for record in records],
            )

        return _run_tool(
            tool_name="search_logs",
            validated_args=args,
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            execute_fn=_execute,
            auth_context=auth_context,
            tool_timeout_seconds=tool_timeout_seconds,
            extra_secrets=extra_secrets,
            max_output_chars=max_output_chars,
        )

    def get_metrics(
        service: str, metric: str, time_range: TimeRange
    ) -> dict[str, Any]:
        args = {
            "service": service,
            "metric": metric,
            "time_range": time_range.model_dump(mode="json"),
        }

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=time_range,
                max_hours=DEFAULT_MAX_TIME_RANGE_HOURS,
            )
            if scope_error:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_metrics",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=scope_error,
                )
            cleaned_metric = metric.strip()
            if not _METRIC_NAME_PATTERN.fullmatch(cleaned_metric):
                return ToolResult(
                    call_id="pending",
                    tool_name="get_metrics",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error="metric must be a valid metric identifier",
                )
            mcp_result = _execute_remote_mcp("get_metrics", args)
            if mcp_result is not None:
                return mcp_result
            cleaned_service = service.strip()
            if scenario.is_metric_unavailable(cleaned_service, cleaned_metric):
                return ToolResult(
                    call_id="pending",
                    tool_name="get_metrics",
                    success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message=f"Metric {cleaned_metric!r} is unavailable for {cleaned_service!r}.",
                    error="metric telemetry unavailable",
                )

            records, total = scenario.query_metrics(
                service=cleaned_service,
                metric=cleaned_metric,
                start=time_range.start,
                end=time_range.end,
                limit=MAX_RECORDS_PER_TOOL_CALL,
            )
            if not records:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_metrics",
                    success=True,
                    status=ToolOutcomeStatus.EMPTY,
                    output=_records_output([], 0),
                    evidence_ids=[],
                    message="No metric datapoints found in the requested window.",
                )
            return ToolResult(
                call_id="pending",
                tool_name="get_metrics",
                success=True,
                status=ToolOutcomeStatus.OK,
                output=_records_output(records, total),
                evidence_ids=[record.evidence_id for record in records],
            )

        return _run_tool(
            tool_name="get_metrics",
            validated_args=args,
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            execute_fn=_execute,
            auth_context=auth_context,
            tool_timeout_seconds=tool_timeout_seconds,
            extra_secrets=extra_secrets,
            max_output_chars=max_output_chars,
        )

    def list_metrics(service: str) -> dict[str, Any]:
        args = {"service": service}

        def _execute() -> ToolResult:
            cleaned_service = service.strip()
            if cleaned_service not in scenario.allowed_services:
                return ToolResult(
                    call_id="pending", tool_name="list_metrics", success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY, error="service is outside allowed scope.",
                )
            if scenario.is_source_unavailable("metrics"):
                return ToolResult(
                    call_id="pending", tool_name="list_metrics", success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="Metric telemetry is unavailable for this scenario.", error="metrics source unavailable",
                )
            if hasattr(scenario, "list_metrics"):
                try:
                    metric_rows = scenario.list_metrics(service=cleaned_service)
                except Exception as exc:  # noqa: BLE001 - provider errors are returned as tool outcomes
                    return ToolResult(
                        call_id="pending", tool_name="list_metrics", success=False,
                        status=ToolOutcomeStatus.EXECUTION_FAILURE, error=str(exc),
                    )
                return ToolResult(
                    call_id="pending", tool_name="list_metrics", success=True,
                    status=ToolOutcomeStatus.OK if metric_rows else ToolOutcomeStatus.EMPTY,
                    output={"metrics": metric_rows, "count": len(metric_rows)}, evidence_ids=[],
                )

            # Existing Grafana MCP deployments expose Prometheus query rather
            # than a catalog endpoint. A scoped series selector exposes actual
            # metric names from the authorized target without guessed names.
            now = datetime.now(timezone.utc)
            window = TimeRange(start=now - timedelta(minutes=5), end=now)
            remote = _execute_remote_mcp(
                "get_metrics",
                {"service": cleaned_service, "metric": "__available_metrics__", "time_range": window.model_dump(mode="json")},
            )
            if remote is None:
                return ToolResult(
                    call_id="pending", tool_name="list_metrics", success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="This telemetry provider does not expose metric catalog discovery.",
                    error="metric catalog unavailable",
                )
            rows = remote.output.get("records", []) if isinstance(remote.output, dict) else []
            names = sorted({
                str((row.get("data") or {}).get("metric_name") or "").strip()
                for row in rows if isinstance(row, dict)
                if str((row.get("data") or {}).get("metric_name") or "").strip()
            })
            remote.tool_name = "list_metrics"
            remote.output = {"metrics": [{"metric": name} for name in names], "count": len(names)}
            remote.evidence_ids = []
            return remote

        return _run_tool(
            tool_name="list_metrics", validated_args=args,
            investigation_id=investigation_id, workflow_name=workflow_name,
            model_name=model_name, execute_fn=_execute, auth_context=auth_context,
            tool_timeout_seconds=tool_timeout_seconds, extra_secrets=extra_secrets,
            max_output_chars=max_output_chars,
        )

    def get_deployments(service: str, time_range: TimeRange) -> dict[str, Any]:
        args = {
            "service": service,
            "time_range": time_range.model_dump(mode="json"),
        }

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=time_range,
                max_hours=DEPLOYMENT_MAX_TIME_RANGE_HOURS,
            )
            if scope_error:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_deployments",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=scope_error,
                )
            mcp_result = _execute_remote_mcp("get_deployments", args)
            if mcp_result is not None:
                return mcp_result
            if scenario.is_source_unavailable("deployments"):
                return ToolResult(
                    call_id="pending",
                    tool_name="get_deployments",
                    success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="Deployment history is unavailable for this scenario.",
                    error="deployments source unavailable",
                )
            records, total = scenario.query_deployments(
                service=service.strip(),
                start=time_range.start,
                end=time_range.end,
                limit=MAX_RECORDS_PER_TOOL_CALL,
                max_content_chars=MAX_CONTENT_CHARS,
            )
            if not records:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_deployments",
                    success=True,
                    status=ToolOutcomeStatus.EMPTY,
                    output=_records_output([], 0),
                    evidence_ids=[],
                    message="No deployments found in the requested window.",
                )
            return ToolResult(
                call_id="pending",
                tool_name="get_deployments",
                success=True,
                status=ToolOutcomeStatus.OK,
                output=_records_output(records, total),
                evidence_ids=[record.evidence_id for record in records],
            )

        return _run_tool(
            tool_name="get_deployments",
            validated_args=args,
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            execute_fn=_execute,
            auth_context=auth_context,
            tool_timeout_seconds=tool_timeout_seconds,
            extra_secrets=extra_secrets,
            max_output_chars=max_output_chars,
        )

    def get_traces(service: str, time_range: TimeRange, trace_id: str | None = None) -> dict[str, Any]:
        args = {
            "service": service,
            "time_range": time_range.model_dump(mode="json"),
            "trace_id": trace_id,
        }

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=time_range,
                max_hours=DEFAULT_MAX_TIME_RANGE_HOURS,
            )
            if scope_error:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_traces",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=scope_error,
                )
            if trace_id and not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", trace_id.strip()):
                return ToolResult(
                    call_id="pending", tool_name="get_traces", success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY, error="trace_id must be a bounded identifier token.",
                )
            mcp_result = _execute_remote_mcp("get_traces", args)
            if mcp_result is not None:
                return mcp_result
            if scenario.is_source_unavailable("traces"):
                return ToolResult(
                    call_id="pending",
                    tool_name="get_traces",
                    success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="Distributed trace telemetry is unavailable for this scenario.",
                    error="traces source unavailable",
                )
            trace_args = dict(
                service=service.strip(),
                start=time_range.start,
                end=time_range.end,
                limit=MAX_RECORDS_PER_TOOL_CALL,
                max_content_chars=MAX_CONTENT_CHARS,
            )
            if trace_id:
                trace_args["trace_id"] = trace_id.strip()
            supported_args = inspect.signature(scenario.query_traces).parameters
            records, total = scenario.query_traces(**{key: value for key, value in trace_args.items() if key in supported_args})
            if not records:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_traces",
                    success=True,
                    status=ToolOutcomeStatus.EMPTY,
                    output=_records_output([], 0),
                    evidence_ids=[],
                    message="No traces found in the requested window.",
                )
            return ToolResult(
                call_id="pending",
                tool_name="get_traces",
                success=True,
                status=ToolOutcomeStatus.OK,
                output=_records_output(records, total),
                evidence_ids=[record.evidence_id for record in records],
            )

        return _run_tool(
            tool_name="get_traces",
            validated_args=args,
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            execute_fn=_execute,
            auth_context=auth_context,
            tool_timeout_seconds=tool_timeout_seconds,
            extra_secrets=extra_secrets,
            max_output_chars=max_output_chars,
        )

    tools = [
        StructuredTool.from_function(
            func=search_logs,
            name="search_logs",
            description=(
                "Search logs for one in-scope service. Use severity=['warn','error'] for levels, "
                "query only for literal text (never regex), or correlation_id/trace_id (omit severity) to trace across services."
            ),
            args_schema=SearchLogsInput,
        ),
        StructuredTool.from_function(
            func=get_metrics,
            name="get_metrics",
            description="Query an available metric name or latency percentile (p50, p90, p95, p99) over a bounded window. Call list_metrics first to discover source names.",
            args_schema=GetMetricsInput,
        ),
        StructuredTool.from_function(
            func=list_metrics,
            name="list_metrics",
            description="List metric names available for an in-scope service (including units when provided), then query a selected name with get_metrics.",
            args_schema=ListMetricsInput,
        ),
        StructuredTool.from_function(
            func=get_deployments,
            name="get_deployments",
            description="Retrieve deployment history for an in-scope service.",
            args_schema=GetDeploymentsInput,
        ),
        StructuredTool.from_function(
            func=get_traces,
            name="get_traces",
            description="Inspect distributed traces and span timings for an in-scope service (optionally by trace_id).",
            args_schema=GetTracesInput,
        ),
        StructuredTool.from_function(
            func=get_alert_details,
            name="get_alert_details",
            description="Read current Grafana alert rule state for an authorized service (not historical alert observations).",
            args_schema=GetAlertDetailsInput,
        ),
    ]
    if grafana_mcp is not None:
        config = dict(getattr(grafana_mcp, "config_json", None) or {})
        discovered = {str(name) for name in config.get("server_tool_names") or []}
        approved = {str(name) for name in config.get("authorized_mcp_tools") or []}
        supported_capabilities = {
            capability for capability in ("search_logs", "get_metrics", "list_metrics", "get_traces", "get_alert_details")
            if select_remote_tool(capability, discovered & approved)
        }
        tools = [tool for tool in tools if tool.name in supported_capabilities]

    supabase_mcp = next(
        (
            row for row in mcp_integrations
            if getattr(row, "integration_type", None) == "supabase_mcp"
            and bool(getattr(row, "enabled", False))
            and str((getattr(row, "config_json", None) or {}).get("endpoint") or "").strip()
        ),
        None,
    )
    if supabase_mcp is not None and mcp_runtime is not None:
        sb_config = dict(getattr(supabase_mcp, "config_json", None) or {})
        sb_discovered = {str(name) for name in sb_config.get("server_tool_names") or []}
        sb_approved = {str(name) for name in sb_config.get("authorized_mcp_tools") or []}
        sb_allowed = sb_discovered & sb_approved
        sb_project_ref = str(sb_config.get("project_ref") or "").strip().lower()

        def _execute_supabase_mcp(capability: str, arguments: dict[str, Any]) -> ToolResult:
            remote_name = select_supabase_remote_tool(capability, sb_allowed)
            if not remote_name:
                return ToolResult(
                    call_id="pending",
                    tool_name=capability,
                    success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    output=None,
                    evidence_ids=[],
                    message=f"No discovered and approved Supabase MCP tool supports {capability}.",
                    error="Supabase MCP capability unavailable or not approved",
                )
            tool_manifest = next(
                (item for item in sb_config.get("tools") or [] if isinstance(item, dict) and item.get("name") == remote_name),
                {},
            )
            try:
                remote_args, meta_ctx = build_supabase_remote_arguments(
                    capability,
                    remote_name,
                    tool_manifest.get("inputSchema") or tool_manifest.get("input_schema") or {},
                    arguments,
                    sb_config,
                )
            except SupabaseMCPMappingError as exc:
                return ToolResult(
                    call_id="pending",
                    tool_name=capability,
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    output=None,
                    evidence_ids=[],
                    message=str(exc),
                    error=str(exc),
                )
            auth_args: dict[str, Any] = {}
            if sb_project_ref:
                auth_args["project_ref"] = sb_project_ref
            if capability == "execute_readonly_sql" and arguments.get("sql") is not None:
                auth_args["sql"] = arguments.get("sql")
            if capability == "get_database_logs":
                log_src = arguments.get("log_source") if arguments.get("log_source") is not None else arguments.get("service")
                if log_src is not None:
                    auth_args["log_source"] = log_src

            response = execute_authorized_integration_tool(
                mcp_runtime,
                integration=supabase_mcp,
                project_id=str(getattr(auth_context, "project_id", "") or ""),
                investigation_id=investigation_id,
                tool_name=remote_name,
                capability_name=capability,
                arguments=remote_args,
                authorization_arguments=auth_args,
                auth_context=auth_context,
                timeout=tool_timeout_seconds,
                extra_secrets=tuple(extra_secrets),
            )
            activity = response["activity"]
            raw = response.get("result")
            status = activity.get("result_status")
            if status in {"unauthorized_request", "invalid_arguments"}:
                return ToolResult(
                    call_id="pending",
                    tool_name=capability,
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    output={"activity": activity},
                    evidence_ids=[],
                    message=activity.get("error"),
                    error=activity.get("error"),
                )
            if status not in {"success", "empty_result"}:
                failure = _database_query_failure_guidance(
                    capability,
                    str(activity.get("error") or "Supabase MCP execution failed."),
                    meta_ctx.get("referenced_tables") or (),
                )
                return ToolResult(
                    call_id="pending",
                    tool_name=capability,
                    success=False,
                    status=ToolOutcomeStatus.EXECUTION_FAILURE,
                    evidence_ids=[],
                    output={"activity": activity},
                    message=failure,
                    error=failure,
                )

            records, norm_meta = normalize_supabase_response(
                capability,
                remote_name,
                raw or {},
                project_id=str(getattr(auth_context, "project_id", "") or "") or None,
                integration_id=str(getattr(supabase_mcp, "id", "") or "") or None,
                integration_config=sb_config,
                context=meta_ctx,
                max_records=MAX_DB_ROWS_PER_CALL,
                extra_secrets=extra_secrets,
            )
            activity["evidence_count"] = len(records)
            evidence_output = _records_output(
                records,
                norm_meta["result_row_count"],
                result_limit=MAX_DB_ROWS_PER_CALL,
                exact_total=True,
                extra_secrets=extra_secrets,
            )
            evidence_output["truncated"] = bool(norm_meta["truncated"])
            evidence_output["activity"] = activity
            result_status = ToolOutcomeStatus.EMPTY if not records else ToolOutcomeStatus.OK
            return ToolResult(
                call_id="pending",
                tool_name=capability,
                success=True,
                status=result_status,
                output=evidence_output,
                evidence_ids=[record.evidence_id for record in records],
                message=("Supabase MCP query returned no matching records." if not records else None),
            )

        def inspect_schema(schemas: list[str] | None = None, table_filter: str | None = None) -> dict[str, Any]:
            args = {"schemas": schemas, "table_filter": table_filter}
            return _run_tool(
                tool_name="inspect_schema",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("inspect_schema", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        def get_connection_stats(purpose: str | None = None) -> dict[str, Any]:
            args = {"purpose": purpose}
            return _run_tool(
                tool_name="get_connection_stats",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("get_connection_stats", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        def get_lock_waits(purpose: str | None = None) -> dict[str, Any]:
            args = {"purpose": purpose}
            return _run_tool(
                tool_name="get_lock_waits",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("get_lock_waits", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        def get_slow_queries(min_duration_ms: int = 500) -> dict[str, Any]:
            args = {"min_duration_ms": min_duration_ms}
            return _run_tool(
                tool_name="get_slow_queries",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("get_slow_queries", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        def execute_readonly_sql(sql: str, purpose: str | None = None) -> dict[str, Any]:
            args = {"sql": sql, "purpose": purpose}
            return _run_tool(
                tool_name="execute_readonly_sql",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("execute_readonly_sql", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        def get_database_logs(log_source: str = "postgres", lookback_minutes: int = 60) -> dict[str, Any]:
            args = {"log_source": log_source, "lookback_minutes": lookback_minutes}
            return _run_tool(
                tool_name="get_database_logs",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("get_database_logs", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        def get_database_advisors(advisor_type: str = "performance") -> dict[str, Any]:
            args = {"advisor_type": advisor_type}
            return _run_tool(
                tool_name="get_database_advisors",
                validated_args=args,
                investigation_id=investigation_id,
                workflow_name=workflow_name,
                model_name=model_name,
                execute_fn=lambda: _execute_supabase_mcp("get_database_advisors", args),
                auth_context=auth_context,
                tool_timeout_seconds=tool_timeout_seconds,
                extra_secrets=extra_secrets,
                max_output_chars=max_output_chars,
            )

        supabase_tool_specs = [
            StructuredTool.from_function(
                func=inspect_schema,
                name="inspect_schema",
                description=(
                    "List authorized database tables and their column names/types (schema metadata only). "
                    "Omit table_filter to inspect ALL authorized tables in a single call rather than making separate per-table calls."
                ),
                args_schema=InspectSchemaInput,
            ),
            StructuredTool.from_function(
                func=get_connection_stats,
                name="get_connection_stats",
                description="Check current PostgreSQL session counts and wait states.",
                args_schema=GetConnectionStatsInput,
            ),
            StructuredTool.from_function(
                func=get_lock_waits,
                name="get_lock_waits",
                description="Check current PostgreSQL lock waits and blocking PIDs.",
                args_schema=GetLockWaitsInput,
            ),
            StructuredTool.from_function(
                func=get_slow_queries,
                name="get_slow_queries",
                description="List active PostgreSQL queries exceeding min_duration_ms.",
                args_schema=GetSlowQueriesInput,
            ),
            StructuredTool.from_function(
                func=execute_readonly_sql,
                name="execute_readonly_sql",
                description=(
                    "Run one read-only PostgreSQL SELECT on authorized tables. "
                    "Every non-aggregate SELECT MUST include an explicit LIMIT <= 50 (required even with WHERE ... IN (...) or id = ...). "
                    "Use only table and column names returned by inspect_schema; after PostgreSQL undefined_column (42703), use known schema columns and retry."
                ),
                args_schema=ExecuteReadonlySQLInput,
            ),
            StructuredTool.from_function(
                func=get_database_logs,
                name="get_database_logs",
                description="Retrieve recent Supabase postgres/api logs.",
                args_schema=GetDatabaseLogsInput,
            ),
            StructuredTool.from_function(
                func=get_database_advisors,
                name="get_database_advisors",
                description="Retrieve Supabase performance/security advisor findings.",
                args_schema=GetDatabaseAdvisorsInput,
            ),
        ]
        for sb_tool in supabase_tool_specs:
            if select_supabase_remote_tool(sb_tool.name, sb_allowed):
                tools.append(sb_tool)

    github_mcp = next((row for row in mcp_integrations if getattr(row, "integration_type", None) == "github_mcp" and bool(getattr(row, "enabled", False)) and str((getattr(row, "config_json", None) or {}).get("server_url") or "").strip()), None)
    if github_mcp is not None and mcp_runtime is not None:
        gh_config = dict(getattr(github_mcp, "config_json", None) or {})
        gh_allowed = {str(n) for n in gh_config.get("server_tool_names") or []} & {str(n) for n in gh_config.get("authorized_mcp_tools") or []}
        search_manifest = next((item for item in gh_config.get("tools") or [] if isinstance(item, dict) and item.get("name") == "search_code"), {})
        search_props = (search_manifest.get("inputSchema") or search_manifest.get("input_schema") or {}).get("properties") or {}
        if "ref" not in search_props:
            gh_allowed.discard("search_code")
        for scoped_name in ("get_file_contents", "list_commits"):
            scoped_manifest = next((item for item in gh_config.get("tools") or [] if isinstance(item, dict) and item.get("name") == scoped_name), {})
            scoped_props = (scoped_manifest.get("inputSchema") or scoped_manifest.get("input_schema") or {}).get("properties") or {}
            if not ({"ref", "sha"} & set(scoped_props)):
                gh_allowed.discard(scoped_name)

        def _resolve_github_branch_head(ref: str, repository: str) -> dict[str, Any]:
            project_id = str(getattr(auth_context, "project_id", "") or "")
            integration_id = str(getattr(github_mcp, "id", "") or "")
            auth_signature = (
                tuple(sorted(getattr(auth_context, "project_authorized_tools", {}).get("github_mcp", ()))),
                tuple(sorted(getattr(auth_context, "server_tool_names", {}).get("github_mcp", ()))),
                tuple(sorted(getattr(auth_context, "allowed_repositories", ()))),
            )
            cache_key = (project_id, integration_id, investigation_id, repository, ref, auth_signature)
            with _GITHUB_BRANCH_RESOLUTION_CACHE_LOCK:
                cached = _GITHUB_BRANCH_RESOLUTION_CACHE.get(cache_key)
                if cached is not None:
                    _GITHUB_BRANCH_RESOLUTION_CACHE.move_to_end(cache_key)
                    return {**cached, "cache_hit": True, "remote_call_count": 0}
                list_remote_name = select_github_remote_tool("list_commits", gh_allowed)
                if not list_remote_name:
                    raise GitHubBranchResolutionError("Authorized list_commits is required to resolve the branch head.", details={"repository": repository, "ref": ref, "remote_call_count": 0, "status": "not_authorized_or_discovered"})
                list_manifest = next((item for item in gh_config.get("tools") or [] if isinstance(item, dict) and item.get("name") == list_remote_name), {})
                list_schema = list_manifest.get("inputSchema") or list_manifest.get("input_schema") or {}
                list_props = list_schema.get("properties") if isinstance(list_schema.get("properties"), dict) else {}
                if not {"page", "perPage"}.issubset(list_props):
                    raise GitHubBranchResolutionError("Discovered list_commits cannot be bounded to page 1 with one result.", details={"repository": repository, "ref": ref, "remote_call_count": 0, "status": "unbounded_schema"})
                list_args, _ = build_github_remote_arguments("list_commits", list_schema, {"ref": ref, "limit": 1}, gh_config)
                list_args["page"] = 1
                list_args["perPage"] = 1
                if set(list_args) - {"owner", "repo", "sha", "ref", "page", "perPage"}:
                    raise GitHubBranchResolutionError("Branch resolution request contains unexpected filters.", details={"repository": repository, "ref": ref, "remote_call_count": 0, "status": "unexpected_filters"})
                resolution_call = execute_authorized_integration_tool(
                    mcp_runtime, integration=github_mcp, project_id=project_id,
                    investigation_id=investigation_id, tool_name=list_remote_name,
                    capability_name="list_commits", arguments=list_args,
                    authorization_arguments={"repository": repository, "ref": ref},
                    auth_context=auth_context, timeout=tool_timeout_seconds,
                    extra_secrets=tuple(extra_secrets),
                )
                resolution_activity = resolution_call.get("activity") or {}
                if resolution_activity.get("result_status") != "success":
                    raise GitHubBranchResolutionError("Authorized branch head resolution failed or was denied.", details={"repository": repository, "ref": ref, "remote_call_count": 1, "status": resolution_activity.get("result_status"), "remote_tool_name": list_remote_name, "activity": resolution_activity})
                try:
                    sha = extract_single_commit_sha(resolution_call.get("result") or {})
                except GitHubMCPMappingError as exc:
                    raise GitHubBranchResolutionError(str(exc), details={"repository": repository, "ref": ref, "remote_call_count": 1, "status": "invalid_or_ambiguous_response", "remote_tool_name": list_remote_name, "activity": resolution_activity}) from exc
                resolved = {
                    "repository": repository, "ref": ref, "sha": sha,
                    "provenance": "authorized list_commits MCP page=1 perPage=1",
                    "remote_tool_name": list_remote_name,
                    "remote_call_count": 1,
                    "cache_hit": False,
                    "resolution_arguments": resolution_activity.get("arguments") or list_args,
                }
                # Bind this immutable resolution to this project, integration,
                # investigation, repository, reference, and authorization signature.
                _GITHUB_BRANCH_RESOLUTION_CACHE[cache_key] = resolved
                _GITHUB_BRANCH_RESOLUTION_CACHE.move_to_end(cache_key)
                while len(_GITHUB_BRANCH_RESOLUTION_CACHE) > _MAX_GITHUB_BRANCH_RESOLUTION_CACHE_ENTRIES:
                    _GITHUB_BRANCH_RESOLUTION_CACHE.popitem(last=False)
                return dict(resolved)

        def _execute_github(capability: str, arguments: dict[str, Any]) -> ToolResult:
            remote_name = select_github_remote_tool(capability, gh_allowed)
            if not remote_name:
                return ToolResult(call_id="pending", tool_name=capability, success=False, status=ToolOutcomeStatus.UNAVAILABLE, message=f"No discovered and approved GitHub MCP tool supports {capability}.", error="GitHub MCP capability unavailable or not approved")
            manifest = next((item for item in gh_config.get("tools") or [] if isinstance(item, dict) and item.get("name") == remote_name), {})
            try:
                remote_args, ctx = build_github_remote_arguments(capability, manifest.get("inputSchema") or manifest.get("input_schema") or {}, arguments, gh_config)
            except GitHubMCPMappingError as exc:
                return ToolResult(call_id="pending", tool_name=capability, success=False, status=ToolOutcomeStatus.INVALID_QUERY, message=str(exc), error=str(exc))
            auth_args = {"repository": ctx["repository"]}
            for key in ("ref", "path", "query", "sha"):
                if key in ctx: auth_args[key] = ctx[key]
            branch_resolution: dict[str, Any] | None = None
            if capability == "get_file_contents":
                try:
                    file_schema = manifest.get("inputSchema") or manifest.get("input_schema") or {}
                    file_props = file_schema.get("properties") if isinstance(file_schema.get("properties"), dict) else {}
                    if "sha" not in file_props:
                        raise GitHubBranchResolutionError("Discovered get_file_contents cannot pin retrieval to a verified commit SHA.", details={"repository": ctx["repository"], "ref": ctx["ref"], "remote_call_count": 0, "status": "sha_parameter_unavailable"})
                    branch_resolution = _resolve_github_branch_head(str(ctx["ref"]), str(ctx["repository"]))
                    remote_args, ctx = build_github_remote_arguments(
                        capability, file_schema,
                        {**arguments, "_authorized_resolved_sha": branch_resolution["sha"]},
                        gh_config,
                    )
                    ctx["branch_resolution"] = branch_resolution
                except GitHubMCPMappingError as exc:
                    resolution_details = getattr(exc, "details", {})
                    return ToolResult(call_id="pending", tool_name=capability, success=False, status=ToolOutcomeStatus.EXECUTION_FAILURE, output={"error_reason": "branch_head_resolution_failed", "branch_resolution": resolution_details, "branch_resolution_error": str(exc)}, message=f"GitHub source read stopped because branch head resolution failed: {exc}", error="branch_head_resolution_failed")
                if str(ctx["path"]) in set(ctx.get("directories") or ()):
                    ctx["directory_listing_confirmed"] = True
                else:
                    parent = posixpath.dirname(str(ctx["path"]))
                    listing_args = dict(remote_args)
                    listing_args["path"] = parent
                    listing_auth = {"repository": ctx["repository"], "path": parent, "ref": ctx["ref"]}
                    listing = execute_authorized_integration_tool(mcp_runtime, integration=github_mcp, project_id=str(getattr(auth_context, "project_id", "") or ""), investigation_id=investigation_id, tool_name=remote_name, capability_name=capability, arguments=listing_args, authorization_arguments=listing_auth, auth_context=auth_context, timeout=tool_timeout_seconds, extra_secrets=tuple(extra_secrets))
                    listing_result = listing.get("result") or {}
                    entry_type = (
                        classify_directory_entry(listing_result, parent_path=parent, target_path=str(ctx["path"]))
                        if listing["activity"].get("result_status") in {"success", "empty_result"}
                        else None
                    )
                    if entry_type == "file":
                        ctx["regular_file_confirmed"] = True
                    elif entry_type == "dir":
                        ctx["directory_listing_confirmed"] = True
                    else:
                        listing["activity"]["response_shape"] = {"structured_type": type(listing_result.get("structured_content") if isinstance(listing_result, dict) else None).__name__, "text_block_count": len(listing_result.get("text_content") or []) if isinstance(listing_result, dict) else 0}
                        return ToolResult(call_id="pending", tool_name=capability, success=False, status=ToolOutcomeStatus.INVALID_QUERY, output={"activity": listing["activity"], "branch_resolution": branch_resolution, "error_reason": "directory_entry_not_confirmed_as_regular_file"}, message="GitHub MCP directory response did not confirm the requested path as a regular file (directory_entry_not_confirmed_as_regular_file).", error="directory_entry_not_confirmed_as_regular_file")
            execution = execute_authorized_integration_tool(mcp_runtime, integration=github_mcp, project_id=str(getattr(auth_context, "project_id", "") or ""), investigation_id=investigation_id, tool_name=remote_name, capability_name=capability, arguments=remote_args, authorization_arguments=auth_args, auth_context=auth_context, timeout=tool_timeout_seconds, extra_secrets=tuple(extra_secrets))
            activity, raw = execution["activity"], execution.get("result")
            if branch_resolution is not None:
                activity["branch_resolution"] = branch_resolution
            status = activity.get("result_status")
            if status not in {"success", "empty_result"}:
                output = {"activity": activity}
                if branch_resolution is not None: output["branch_resolution"] = branch_resolution
                return ToolResult(call_id="pending", tool_name=capability, success=False, status=ToolOutcomeStatus.INVALID_QUERY if status in {"unauthorized_request", "invalid_arguments"} else ToolOutcomeStatus.EXECUTION_FAILURE, output=output, message=activity.get("error") or "GitHub MCP execution failed.", error=activity.get("error") or "GitHub MCP execution failed.")
            records, norm = normalize_github_response(capability, remote_name, raw or {}, config=gh_config, context=ctx)
            activity["evidence_count"] = len(records)
            activity["normalization"] = norm
            if norm.get("empty_reason") == "response_exceeds_limit":
                activity["error_reason"] = "github_source_response_exceeds_ingestion_limit"
                return ToolResult(call_id="pending", tool_name=capability, success=False, status=ToolOutcomeStatus.EXECUTION_FAILURE, output={"activity": activity, "error_reason": "github_source_response_exceeds_ingestion_limit"}, error="github_source_response_exceeds_ingestion_limit", message="GitHub source response exceeded the safe ingestion limit; no partial source evidence was accepted.")
            result_status = ToolOutcomeStatus.OK if records else ToolOutcomeStatus.EMPTY
            payload = _records_output(records, len(records), result_limit=8, exact_total=False, extra_secrets=extra_secrets)
            payload.update({"truncated": norm["truncated"], "activity": activity})
            return ToolResult(call_id="pending", tool_name=capability, success=True, status=result_status, output=payload, evidence_ids=[r.evidence_id for r in records], message=None if records else f"GitHub MCP returned no authorized evidence ({norm.get('empty_reason') or 'unspecified_empty_result'}).")

        def search_code(query: str, ref: str | None = None, limit: int = 8) -> dict[str, Any]:
            args = {"query": query, "ref": ref, "limit": limit}
            return _run_tool(tool_name="search_code", validated_args=args, investigation_id=investigation_id, workflow_name=workflow_name, model_name=model_name, execute_fn=lambda: _execute_github("search_code", args), auth_context=auth_context, tool_timeout_seconds=tool_timeout_seconds, extra_secrets=extra_secrets, max_output_chars=max_output_chars)

        def get_file_contents(
            path: str,
            ref: str | None = None,
            start_line: int = 1,
            end_line: int | None = None,
        ) -> dict[str, Any]:
            args = {"path": path, "ref": ref, "start_line": start_line, "end_line": end_line}
            return _run_tool(tool_name="get_file_contents", validated_args=args, investigation_id=investigation_id, workflow_name=workflow_name, model_name=model_name, execute_fn=lambda: _execute_github("get_file_contents", args), auth_context=auth_context, tool_timeout_seconds=tool_timeout_seconds, extra_secrets=extra_secrets, max_output_chars=max_output_chars)

        def list_commits(ref: str | None = None, limit: int = 5) -> dict[str, Any]:
            args = {"ref": ref, "limit": limit}
            return _run_tool(tool_name="list_commits", validated_args=args, investigation_id=investigation_id, workflow_name=workflow_name, model_name=model_name, execute_fn=lambda: _execute_github("list_commits", args), auth_context=auth_context, tool_timeout_seconds=tool_timeout_seconds, extra_secrets=extra_secrets, max_output_chars=max_output_chars)

        def get_commit(sha: str, ref: str | None = None) -> dict[str, Any]:
            args = {"sha": sha, "ref": ref}
            return _run_tool(tool_name="get_commit", validated_args=args, investigation_id=investigation_id, workflow_name=workflow_name, model_name=model_name, execute_fn=lambda: _execute_github("get_commit", args), auth_context=auth_context, tool_timeout_seconds=tool_timeout_seconds, extra_secrets=extra_secrets, max_output_chars=max_output_chars)

        github_specs = [
            StructuredTool.from_function(func=search_code, name="search_code", description="Search code only within the authorized repository, refs, and source directories. Repository and path qualifiers are server constructed.", args_schema=GitHubSearchCodeInput),
            StructuredTool.from_function(func=get_file_contents, name="get_file_contents", description="List an authorized source directory (returns filenames only; follow up on a specific file path to read source code) or read a bounded line-numbered excerpt from an authorized source file (use start_line/end_line to inspect specific handlers or lines when truncated).", args_schema=GitHubGetFileInput),
            StructuredTool.from_function(func=list_commits, name="list_commits", description="List bounded commit metadata for the authorized ref; commit messages are omitted and timestamps are not deployment timestamps.", args_schema=GitHubListCommitsInput),
        ]
        tools.extend(t for t in github_specs if select_github_remote_tool(t.name, gh_allowed))

    return tools
