"""Read-only LangChain investigation tools backed by an injected ScenarioEnvironment."""

from __future__ import annotations

import json
import inspect
import re
import uuid
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Callable, Sequence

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
_METRIC_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,80}$")


class TimeRange(BaseModel):
    """Inclusive UTC time window for bounded evidence queries."""

    start: datetime = Field(description="ISO-8601 UTC start timestamp (inclusive).")
    end: datetime = Field(description="ISO-8601 UTC end timestamp (inclusive).")


class SearchLogsInput(BaseModel):
    """Arguments for search_logs."""

    service: str = Field(description="In-scope service name to query logs for.")
    time_range: TimeRange = Field(description="Bounded query time window.")
    query: str | None = Field(
        default=None,
        description="Optional literal, case-sensitive substring to find in log messages; never a regex. Omit it for severity-only or ID-only searches.",
    )
    severity: str | list[str] | None = Field(
        default=None,
        description="Optional one or more log levels to filter as structured JSON (debug, info, warn/warning, error, critical). Use this for levels; do not put WARN/ERROR in query. Null or omitted means no severity filter.",
    )
    correlation_id: str | None = Field(
        default=None,
        description="Optional literal correlation ID. Use with the affected or authorized downstream service to find related logs.",
    )
    trace_id: str | None = Field(
        default=None,
        description="Optional literal trace ID. Use with the affected or authorized downstream service to find related logs.",
    )

    @field_validator("severity", mode="before")
    @classmethod
    def _validate_severity(cls, value: Any) -> list[str] | None:
        if value is None:
            return None
        return list(normalize_log_severity_filter(value))


class GetMetricsInput(BaseModel):
    """Arguments for get_metrics."""

    service: str = Field(description="In-scope service name to query metrics for.")
    metric: str = Field(description="Metric name (e.g. db_pool_utilization_pct, request_rate_rps).")
    time_range: TimeRange = Field(description="Bounded query time window.")


class GetDeploymentsInput(BaseModel):
    """Arguments for get_deployments."""

    service: str = Field(description="In-scope service name to query deployment history for.")
    time_range: TimeRange = Field(description="Bounded query time window (up to 7 days).")


class GetTracesInput(BaseModel):
    """Arguments for get_traces."""

    service: str = Field(description="In-scope service name to query distributed traces for.")
    time_range: TimeRange = Field(description="Bounded query time window.")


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
    tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT,
    extra_secrets: Sequence[str] = (),
    max_output_chars: int = MAX_TOOL_OUTPUT_CHARS,
) -> list[StructuredTool]:
    """Build the four read-only LangChain tools bound to a telemetry provider."""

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

    def get_traces(service: str, time_range: TimeRange) -> dict[str, Any]:
        args = {
            "service": service,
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
                    tool_name="get_traces",
                    success=False,
                    status=ToolOutcomeStatus.INVALID_QUERY,
                    error=scope_error,
                )
            if scenario.is_source_unavailable("traces"):
                return ToolResult(
                    call_id="pending",
                    tool_name="get_traces",
                    success=False,
                    status=ToolOutcomeStatus.UNAVAILABLE,
                    message="Distributed trace telemetry is unavailable for this scenario.",
                    error="traces source unavailable",
                )

            records, total = scenario.query_traces(
                service=service.strip(),
                start=time_range.start,
                end=time_range.end,
                limit=MAX_RECORDS_PER_TOOL_CALL,
                max_content_chars=MAX_CONTENT_CHARS,
            )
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

    return [
        StructuredTool.from_function(
            func=search_logs,
            name="search_logs",
            description=(
                "Search logs for one in-scope service in the bounded time window. Use severity=[\"warn\", \"error\"] "
                "for structured log levels; severity accepts one or more of debug, info, warn/warning, error, critical. "
                "Use query only for literal message text (never a regex), and use correlation_id or trace_id as literal "
                "identifiers to follow events across authorized services. Omit query when searching by level or ID alone."
            ),
            args_schema=SearchLogsInput,
        ),
        StructuredTool.from_function(
            func=get_metrics,
            name="get_metrics",
            description="Retrieve time-series metric datapoints for an in-scope service and metric name within a bounded time range.",
            args_schema=GetMetricsInput,
        ),
        StructuredTool.from_function(
            func=get_deployments,
            name="get_deployments",
            description="Retrieve deployment history records for an in-scope service within a bounded time range.",
            args_schema=GetDeploymentsInput,
        ),
        StructuredTool.from_function(
            func=get_traces,
            name="get_traces",
            description="Retrieve distributed traces and span timings for an in-scope service within a bounded time range.",
            args_schema=GetTracesInput,
        ),
    ]
