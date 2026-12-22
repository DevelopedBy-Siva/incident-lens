"""Read-only LangChain investigation tools backed by an injected ScenarioEnvironment."""

from __future__ import annotations

import json
import inspect
import difflib
import posixpath
import re
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Callable, Literal, Mapping, Sequence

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
    PROMETHEUS_AGGREGATIONS,
    PROMETHEUS_WINDOWS,
    build_remote_arguments,
    classify_prometheus_metric_names,
    extract_prometheus_metric_names,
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
    direction: Literal["backward", "forward"] | None = Field(
        default=None,
        description=(
            "Optional log retrieval order: 'backward' (default, newest first) or 'forward' (oldest first). "
            "Use 'forward' or narrow time_range.end when newest-first limit may have hidden earlier failures."
        ),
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
    metric: str = Field(
        description=(
            "Exact metric/family name from list_metrics, or latency percentile (p50, p90, p95, p99). "
            "Never read raw *_sum/*_count/*_bucket/*_total as latency or rate—use aggregation."
        )
    )
    time_range: TimeRange = Field(description="Bounded query window.")
    aggregation: Literal["raw", "rate", "increase", "avg", "p50", "p90", "p95", "p99", "ratio"] | None = Field(
        default=None,
        description=(
            "Optional safe PromQL derivation: use p50/p90/p95/p99 or avg for histograms, "
            "rate/increase for counters, ratio with denominator_metric, or raw (default) for gauges."
        ),
    )
    window: Literal["1m", "2m", "5m", "10m", "15m"] | None = Field(
        default=None,
        description="Optional range window for rate/increase/avg/percentile aggregations (default '5m').",
    )
    denominator_metric: str | None = Field(
        default=None,
        description="Optional denominator Prometheus metric identifier when aggregation='ratio'.",
    )
    group_by: list[str] | None = Field(
        default=None,
        description="Optional Prometheus label names (max 3, e.g. ['result']) to break down rates/increases/ratios instead of collapsing all labels.",
    )

    @field_validator("denominator_metric", mode="before")
    @classmethod
    def _clean_denominator_metric(cls, value: Any) -> Any:
        return _coerce_null_str(value)

    @field_validator("group_by", mode="before")
    @classmethod
    def _clean_group_by(cls, value: Any) -> Any:
        if value is None or (isinstance(value, str) and value.strip().lower() in {"", "none", "null"}):
            return None
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()] or None
        return value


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
    min_duration_ms: int | None = Field(
        default=None,
        ge=1,
        le=3_600_000,
        description="Optional minimum trace duration in ms (>= 1) to target slow traces. Omit or pass 0/null for default diagnostic filtering.",
    )

    @field_validator("min_duration_ms", mode="before")
    @classmethod
    def _normalize_zero_min_duration(cls, value: Any) -> Any:
        if value is None or value == "" or value == 0 or value == "0":
            return None
        return value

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
    time_range: TimeRange = Field(description="Bounded incident evidence window in UTC.")


class GetDatabaseAdvisorsInput(BaseModel):
    """Arguments for get_database_advisors."""

    advisor_type: str = Field(default="performance", description="'performance' or 'security'.")


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _effective_live_time_range(
    scenario: ScenarioEnvironment,
    requested: TimeRange,
) -> TimeRange:
    """Keep live Grafana queries near the alert episode, even if the model widens them."""
    get_incident = getattr(scenario, "get_initial_incident", None)
    if not callable(get_incident):
        return requested
    try:
        incident = get_incident()
    except Exception:  # noqa: BLE001 - a missing optional scope must not break investigations
        return requested
    metadata = getattr(incident, "metadata", None)
    if not isinstance(metadata, dict) or metadata.get("telemetry_mode") != "grafana_mcp":
        return requested

    first_seen = getattr(incident, "first_seen", None)
    last_seen = getattr(incident, "last_seen", None)
    if first_seen is None and last_seen is None:
        return requested
    anchor_start = _utc(first_seen) if first_seen is not None else _utc(last_seen) - timedelta(minutes=5)
    anchor_end = _utc(last_seen) if last_seen is not None else _utc(first_seen) + timedelta(minutes=5)
    # Preserve the full alert-rule lookback before onset (Grafana rules commonly
    # evaluate rolling windows longer than one minute). The outer request scope
    # and max-hours validator still bound the query.
    padding = timedelta(minutes=5)
    allowed_start = anchor_start - padding
    allowed_end = min(anchor_end + padding, datetime.now(timezone.utc))
    if allowed_end <= allowed_start:
        return requested

    requested_start = _utc(requested.start)
    requested_end = _utc(requested.end)
    clipped_start = max(requested_start, allowed_start)
    clipped_end = min(requested_end, allowed_end)
    if clipped_start < clipped_end:
        return TimeRange(start=clipped_start, end=clipped_end)
    return TimeRange(start=allowed_start, end=allowed_end)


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
        sanitized_meta = sanitize_payload(data["metadata"], extra_secrets=extra_secrets)
        # Drop null placeholders in tool payload JSON so records stay compact and
        # avoid trimming 20 returned logs down to 12 under the tool output size cap.
        data["metadata"] = {k: v for k, v in sanitized_meta.items() if v is not None}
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
    metric_catalog_cache: dict[str, set[str]] = {}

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
            err_text = str(exc)
            is_arg_error = any(
                phrase in err_text.lower()
                for phrase in (
                    "metric must be",
                    "min_duration_ms must be",
                    "latency percentiles are not configured",
                    "aggregation must be",
                    "window must be",
                    "denominator_metric must be",
                    "group_by must",
                    "direction must be",
                )
            )
            return ToolResult(
                call_id="pending", tool_name=tool_name, success=False,
                status=ToolOutcomeStatus.INVALID_QUERY if is_arg_error else ToolOutcomeStatus.UNAVAILABLE,
                output=None, evidence_ids=[],
                message=err_text,
                error=sanitize_sensitive_text(err_text, extra_secrets=extra_secrets)[:240],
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
        if isinstance(raw, Mapping) and raw.get("is_error"):
            error_detail = sanitize_sensitive_text(
                str(raw.get("error") or raw.get("message") or "MCP tool returned is_error=true."),
                extra_secrets=extra_secrets,
            )[:240]
            error_message = f"Grafana MCP returned an error response: {error_detail}"
            activity["evidence_count"] = 0
            error_output = _records_output([], 0, exact_total=False, extra_secrets=extra_secrets)
            error_output["truncated"] = bool(raw.get("truncated"))
            error_output["activity"] = activity
            return ToolResult(
                call_id="pending",
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.EXECUTION_FAILURE,
                output=error_output,
                evidence_ids=[],
                message=error_message,
                error=error_message,
            )
        if isinstance(raw, Mapping) and raw.get("truncated"):
            recovered_records = normalize_grafana_response(
                tool_name, remote_name, raw, datasource_uid=datasource_uid,
                allowed_services={str(item) for item in getattr(scenario, "allowed_services", ())},
                requested_service=str(arguments.get("service") or "") or None,
                request_arguments=arguments,
                max_records=MAX_RECORDS_PER_TOOL_CALL,
                allow_truncated=True,
            )
            if recovered_records:
                partial_message = (
                    f"Grafana MCP response was truncated; preserved {len(recovered_records)} complete "
                    "record(s). Narrow the time range or filters for complete results."
                )
                activity["evidence_count"] = len(recovered_records)
                activity["result_status"] = "partial_truncated"
                partial_output = _records_output(
                    recovered_records, len(recovered_records), exact_total=False, extra_secrets=extra_secrets
                )
                partial_output["truncated"] = True
                partial_output["partial"] = True
                partial_output["activity"] = activity
                return ToolResult(
                    call_id="pending",
                    tool_name=tool_name,
                    success=True,
                    status=ToolOutcomeStatus.OK,
                    output=partial_output,
                    evidence_ids=[record.evidence_id for record in recovered_records],
                    message=partial_message,
                    error=None,
                )
            truncation_message = (
                "Grafana MCP response was truncated before normalization; "
                "narrow the time range or filters and retry."
            )
            activity["evidence_count"] = 0
            activity["result_status"] = "truncated_failure"
            truncated_output = _records_output([], 0, exact_total=False, extra_secrets=extra_secrets)
            truncated_output["truncated"] = True
            truncated_output["activity"] = activity
            return ToolResult(
                call_id="pending",
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.EXECUTION_FAILURE,
                output=truncated_output,
                evidence_ids=[],
                message=truncation_message,
                error=truncation_message,
            )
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
        if status in {"success", "empty_result"} and arguments.get("metric") == "__available_metrics__":
            discovered_names = extract_prometheus_metric_names(raw or {})
            families = classify_prometheus_metric_names(discovered_names)
            activity["evidence_count"] = len(discovered_names)
            return ToolResult(
                call_id="pending",
                tool_name=tool_name,
                success=True,
                status=ToolOutcomeStatus.OK if discovered_names else ToolOutcomeStatus.EMPTY,
                output={
                    "metrics": [{"metric": name} for name in discovered_names],
                    "metric_families": families,
                    "count": len(discovered_names),
                    "activity": activity,
                },
                evidence_ids=[],
                message=("No metrics were exposed for this service." if not discovered_names else None),
            )
        records = normalize_grafana_response(
            tool_name, remote_name, raw or {}, datasource_uid=datasource_uid,
            allowed_services={str(item) for item in getattr(scenario, "allowed_services", ())},
            requested_service=str(arguments.get("service") or "") or None,
            request_arguments=arguments,
            max_records=MAX_RECORDS_PER_TOOL_CALL,
        ) if status in {"success", "empty_result"} else []
        # If the default diagnostic Tempo query (errors / slow non-health spans) returned
        # 0 traces, fall back once to an unfiltered non-health service query inside the
        # same window before reporting empty.
        if (
            tool_name == "get_traces"
            and remote_name == "search_tempo_traces"
            and not records
            and status in {"success", "empty_result"}
            and arguments.get("min_duration_ms") is None
            and not str(arguments.get("trace_id") or "").strip()
            and not str(arguments.get("trace_filter") or "").strip()
        ):
            fallback_args_input = {**arguments, "trace_filter": "non_health"}
            try:
                fallback_remote_args = build_remote_arguments(
                    tool_name, remote_name,
                    tool_manifest.get("inputSchema") or tool_manifest.get("input_schema") or {},
                    fallback_args_input, config,
                )
            except GrafanaMCPMappingError:
                fallback_remote_args = None
            if fallback_remote_args is not None:
                fallback_resp = execute_authorized_integration_tool(
                    mcp_runtime,
                    integration=grafana_mcp,
                    project_id=str(getattr(auth_context, "project_id", "") or ""),
                    investigation_id=investigation_id,
                    tool_name=remote_name,
                    capability_name=tool_name,
                    arguments=fallback_remote_args,
                    authorization_arguments=auth_args,
                    auth_context=auth_context,
                    timeout=tool_timeout_seconds,
                    extra_secrets=tuple(extra_secrets),
                )
                fb_activity = fallback_resp["activity"]
                fb_raw = fallback_resp.get("result")
                fb_status = fb_activity.get("result_status")
                if isinstance(fb_raw, Mapping) and not fb_raw.get("is_error") and not fb_raw.get("truncated") and fb_status in {"success", "empty_result"}:
                    records = normalize_grafana_response(
                        tool_name, remote_name, fb_raw, datasource_uid=datasource_uid,
                        allowed_services={str(item) for item in getattr(scenario, "allowed_services", ())},
                        requested_service=str(arguments.get("service") or "") or None,
                        request_arguments=fallback_args_input,
                        max_records=MAX_RECORDS_PER_TOOL_CALL,
                    )
                    activity = fb_activity
                    activity["fallback_from_diagnostic_filter"] = True
                    status = fb_status
                    raw = fb_raw
        evidence_output = _records_output(records, len(records), exact_total=False, extra_secrets=extra_secrets)
        activity["evidence_count"] = len(records)
        if status == "success" and not records:
            result_status = ToolOutcomeStatus.EMPTY
            activity["result_status"] = "empty_result"
        return ToolResult(
            call_id="pending",
            tool_name=tool_name,
            success=successful,
            status=result_status,
            output={**evidence_output, "activity": activity} if raw is not None else None,
            evidence_ids=[record.evidence_id for record in records],
            message=("MCP query returned 0 matching records." if not records and status in {"success", "empty_result"} else None),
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
        direction: str | None = None,
    ) -> dict[str, Any]:
        effective_time_range = _effective_live_time_range(scenario, time_range)
        args: dict[str, Any] = {
            "service": service,
            "time_range": effective_time_range.model_dump(mode="json"),
            "query": query,
            "severity": severity,
            "correlation_id": correlation_id,
            "trace_id": trace_id,
        }
        if direction is not None:
            args["direction"] = direction

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=effective_time_range,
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
                start=effective_time_range.start,
                end=effective_time_range.end,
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
        service: str,
        metric: str,
        time_range: TimeRange,
        aggregation: str | None = None,
        window: str | None = None,
        denominator_metric: str | None = None,
        group_by: list[str] | None = None,
    ) -> dict[str, Any]:
        effective_time_range = _effective_live_time_range(scenario, time_range)
        args: dict[str, Any] = {
            "service": service,
            "metric": metric,
            "time_range": effective_time_range.model_dump(mode="json"),
        }
        if aggregation is not None:
            args["aggregation"] = aggregation
        if window is not None:
            args["window"] = window
        if denominator_metric is not None:
            args["denominator_metric"] = denominator_metric
        if group_by is not None:
            args["group_by"] = group_by

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=effective_time_range,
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
                    error=(
                        "metric must be a valid metric identifier without spaces (or p50/p90/p95/p99); "
                        "call list_metrics(service) to discover available metric names."
                    ),
                )
            known_metrics = metric_catalog_cache.get(service.strip())
            if known_metrics and cleaned_metric not in known_metrics and cleaned_metric.lower() not in {"p50", "p90", "p95", "p99", "latency_p50", "latency_p90", "latency_p95", "latency_p99"}:
                histogram_bases = {
                    name[:-7] for name in known_metrics if name.endswith("_bucket") and len(name) > 7
                }
                summary_bases = {
                    name[:-4]
                    for name in known_metrics
                    if name.endswith("_sum") and f"{name[:-4]}_count" in known_metrics
                } - histogram_bases
                aggregation_name = str(aggregation or "").strip().lower()
                if aggregation_name in {"p50", "p90", "p95", "p99"}:
                    family_names = histogram_bases
                elif aggregation_name == "avg":
                    family_names = histogram_bases | summary_bases
                else:
                    family_names = set()
                accepted_family = cleaned_metric in family_names
                suggestions = set(known_metrics) | family_names
                close = difflib.get_close_matches(cleaned_metric, sorted(suggestions), n=5, cutoff=0.35)
                if close:
                    suggested = close[0]
                    if suggested in family_names:
                        suffix = (
                            f" Corrected arguments: use metric={suggested!r} with "
                            f"aggregation={aggregation_name!r}."
                        )
                    else:
                        suffix = f" Close matches: {', '.join(close)}. Corrected argument: metric={suggested!r}."
                else:
                    suffix = ""
                if accepted_family:
                    suffix = ""
                else:
                    return ToolResult(
                        call_id="pending", tool_name="get_metrics", success=False,
                        status=ToolOutcomeStatus.INVALID_QUERY, output=None, evidence_ids=[],
                        error=f"Unknown metric {cleaned_metric!r}; use a discovered metric or compatible family name.{suffix}",
                    )
            if aggregation is not None and aggregation.strip().lower() not in PROMETHEUS_AGGREGATIONS:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_metrics",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=f"aggregation must be one of {', '.join(PROMETHEUS_AGGREGATIONS)}.",
                )
            if window is not None and window.strip().lower() not in PROMETHEUS_WINDOWS:
                return ToolResult(
                    call_id="pending",
                    tool_name="get_metrics",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=f"window must be one of {', '.join(PROMETHEUS_WINDOWS)}.",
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
                start=effective_time_range.start,
                end=effective_time_range.end,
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
            if grafana_mcp is None and hasattr(scenario, "list_metrics"):
                try:
                    metric_rows = scenario.list_metrics(service=cleaned_service)
                except Exception as exc:  # noqa: BLE001 - provider errors are returned as tool outcomes
                    return ToolResult(
                        call_id="pending", tool_name="list_metrics", success=False,
                        status=ToolOutcomeStatus.EXECUTION_FAILURE, error=str(exc),
                    )
                names = {str(row.get("metric") or "").strip() for row in metric_rows if isinstance(row, Mapping) and str(row.get("metric") or "").strip()}
                metric_catalog_cache[cleaned_service] = names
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
            if remote is None and hasattr(scenario, "list_metrics"):
                try:
                    metric_rows = scenario.list_metrics(service=cleaned_service)
                except Exception as exc:  # noqa: BLE001 - provider errors are returned as tool outcomes
                    return ToolResult(
                        call_id="pending", tool_name="list_metrics", success=False,
                        status=ToolOutcomeStatus.EXECUTION_FAILURE, error=str(exc),
                    )
                names = {str(row.get("metric") or "").strip() for row in metric_rows if isinstance(row, Mapping) and str(row.get("metric") or "").strip()}
                metric_catalog_cache[cleaned_service] = names
                return ToolResult(
                    call_id="pending", tool_name="list_metrics", success=True,
                    status=ToolOutcomeStatus.OK if metric_rows else ToolOutcomeStatus.EMPTY,
                    output={"metrics": metric_rows, "count": len(metric_rows)}, evidence_ids=[],
                )
            if remote is None:
                return ToolResult(
                    call_id="pending", tool_name="list_metrics", success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="This telemetry provider does not expose metric catalog discovery.",
                    error="metric catalog unavailable",
                )
            remote.tool_name = "list_metrics"
            if isinstance(remote.output, dict) and isinstance(remote.output.get("metrics"), list):
                names = sorted({
                    str(row.get("metric") or "").strip()
                    for row in remote.output["metrics"]
                    if isinstance(row, dict) and str(row.get("metric") or "").strip()
                })
            else:
                rows = remote.output.get("records", []) if isinstance(remote.output, dict) else []
                names = sorted({
                    str((row.get("metadata") or row.get("data") or {}).get("metric_name") or "").strip()
                    for row in rows if isinstance(row, dict)
                    if str((row.get("metadata") or row.get("data") or {}).get("metric_name") or "").strip()
                })
            metric_catalog_cache[cleaned_service] = set(names)
            activity = remote.output.get("activity") if isinstance(remote.output, dict) else None
            families = (
                remote.output.get("metric_families")
                if isinstance(remote.output, dict) and isinstance(remote.output.get("metric_families"), list)
                else classify_prometheus_metric_names(names)
            )
            remote.output = {
                "metrics": [{"metric": name} for name in names],
                "metric_families": families,
                "count": len(names),
            }
            if activity is not None:
                remote.output["activity"] = activity
            if remote.status == ToolOutcomeStatus.OK and not names:
                remote.status = ToolOutcomeStatus.EMPTY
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
        effective_time_range = _effective_live_time_range(scenario, time_range)
        args = {
            "service": service,
            "time_range": effective_time_range.model_dump(mode="json"),
        }

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=effective_time_range,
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
                start=effective_time_range.start,
                end=effective_time_range.end,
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

    def get_traces(
        service: str,
        time_range: TimeRange,
        trace_id: str | None = None,
        min_duration_ms: int | None = None,
    ) -> dict[str, Any]:
        effective_time_range = _effective_live_time_range(scenario, time_range)
        args: dict[str, Any] = {
            "service": service,
            "time_range": effective_time_range.model_dump(mode="json"),
            "trace_id": trace_id,
        }
        if min_duration_ms is not None:
            args["min_duration_ms"] = min_duration_ms

        def _execute() -> ToolResult:
            scope_error = _validate_scope_and_window(
                scenario,
                service=service,
                time_range=effective_time_range,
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
                start=effective_time_range.start,
                end=effective_time_range.end,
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
                "Search logs for one in-scope service (limit 20, default newest-first). Use severity=['error'] "
                "or direction='forward' / narrowed time_range.end when warnings may hide earlier errors. "
                "Use query only for literal text, or correlation_id/trace_id (omit severity) to trace across services."
            ),
            args_schema=SearchLogsInput,
        ),
        StructuredTool.from_function(
            func=get_metrics,
            name="get_metrics",
            description=(
                "Query a metric or derived PromQL aggregation (aggregation='p50'|'p90'|'p95'|'p99'|'avg'|'rate'|'increase'|'ratio', "
                "optional window='1m'..'15m', denominator_metric for ratio, group_by=['label'] to break down counters by label). "
                "Call list_metrics first to inspect metric families."
            ),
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
            description=(
                "Inspect distributed traces and span timings for an in-scope service. "
                "Prefer trace_id from observed logs/metrics to inspect affected requests, "
                "or min_duration_ms to filter slow traces instead of retrieving arbitrary fast spans."
            ),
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

        def get_database_logs(log_source: str, time_range: TimeRange) -> dict[str, Any]:
            args = {"log_source": log_source, "time_range": time_range.model_dump(mode="json")}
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


    return tools
