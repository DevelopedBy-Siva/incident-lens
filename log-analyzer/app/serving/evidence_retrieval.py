"""Fixed, bounded evidence collection through the shared diagnostic tools."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.data.scenarios import ScenarioEnvironment
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.mcp_runtime import MCPSessionPool
from app.serving.tools import build_investigation_tools
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import trace_stage
from app.shared.schemas import EvidenceRecord, IncidentInput, ToolOutcomeStatus, ToolResult

LOG_LOOKBACK_MINUTES = 10
POST_INCIDENT_MINUTES = 5

LOG_SEVERITIES = ("error", "warn")


@dataclass
class PredefinedEvidenceBundle:
    """All evidence, tool audit records, and gaps gathered before reasoning."""

    incident: IncidentInput
    evidence_records: list[EvidenceRecord] = field(default_factory=list)
    tool_results: list[ToolResult] = field(default_factory=list)
    tool_events: list[dict[str, Any]] = field(default_factory=list)
    unavailable_signals: list[str] = field(default_factory=list)
    failed_tools: set[str] = field(default_factory=set)
    tool_call_count: int = 0
    telemetry_start: datetime | None = None
    telemetry_end: datetime | None = None
    deployment_start: datetime | None = None
    deployment_end: datetime | None = None


def _utc(dt: datetime | None, fallback: datetime) -> datetime:
    value = dt or fallback
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _format_window(start: datetime, end: datetime) -> dict[str, str]:
    return {
        "start": start.isoformat().replace("+00:00", "Z"),
        "end": end.isoformat().replace("+00:00", "Z"),
    }


def collect_predefined_evidence(
    scenario: ScenarioEnvironment,
    *,
    investigation_id: str,
    workflow_name: str,
    model_name: str = "deterministic",
    model_provider: str | None = None,
    auth_context: ToolAuthorizationContext | None = None,
    mcp_runtime: MCPSessionPool | None = None,
    mcp_integrations: Sequence[Any] = (),
    extra_secrets: Sequence[str] = (),
) -> PredefinedEvidenceBundle:
    """Gather a stable log, metric, trace, and database diagnostic bundle."""
    incident = scenario.get_initial_incident()
    now = datetime.now(timezone.utc)
    first_seen = _utc(incident.first_seen, now - timedelta(minutes=10))
    last_seen = _utc(incident.last_seen, first_seen + timedelta(minutes=5))

    telemetry_start = first_seen - timedelta(minutes=LOG_LOOKBACK_MINUTES)
    telemetry_end = last_seen + timedelta(minutes=POST_INCIDENT_MINUTES)

    telemetry_range = _format_window(telemetry_start, telemetry_end)

    tools = {
        tool.name: tool
        for tool in build_investigation_tools(
            scenario,
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            auth_context=auth_context,
            mcp_runtime=mcp_runtime,
            mcp_integrations=mcp_integrations,
            extra_secrets=extra_secrets,
        )
    }

    evidence_by_id: dict[str, EvidenceRecord] = {}
    tool_results: list[ToolResult] = []
    tool_events: list[dict[str, Any]] = []
    unavailable_signals: list[str] = []
    failed_tools: set[str] = set()

    def _invoke(tool_name: str, payload: dict[str, Any], gap_label: str) -> ToolResult:
        if tool_name not in tools:
            result = ToolResult(
                call_id=f"unavailable-{tool_name}",
                tool_name=tool_name,
                success=False,
                status=ToolOutcomeStatus.UNAVAILABLE,
                message=f"{tool_name} capability is not configured.",
            )
            tool_results.append(result)
            tool_events.append({"request": {"tool_name": tool_name, "arguments": payload}, "result": result.model_dump(mode="json")})
            unavailable_signals.append(f"{gap_label} (capability unavailable)")
            return result
        raw_result = tools[tool_name].invoke(payload)
        result = ToolResult.model_validate(raw_result)
        tool_results.append(result)
        tool_events.append(
            {
                "request": {
                    "call_id": result.call_id,
                    "tool_name": tool_name,
                    "arguments": payload,
                },
                "result": result.model_dump(mode="json"),
            }
        )
        if result.status == ToolOutcomeStatus.UNAVAILABLE:
            unavailable_signals.append(gap_label)
            return result
        if result.status in (
            ToolOutcomeStatus.EXECUTION_FAILURE,
            ToolOutcomeStatus.INVALID_QUERY,
        ):
            failed_tools.add(tool_name)
            unavailable_signals.append(
                f"{gap_label} (tool error: {result.error or result.status.value})"
            )
            return result
        if result.status == ToolOutcomeStatus.OK and isinstance(result.output, dict):
            for rec in result.output.get("records", []):
                record = EvidenceRecord.model_validate(rec)
                evidence_by_id.setdefault(record.evidence_id, record)
        return result

    with trace_stage(
        stage_name="evidence_retrieval",
        investigation_id=investigation_id,
        workflow_name=workflow_name,
        model_name=model_name,
        model_provider=model_provider,
        prompt_version=POLICY_VERSION,
        inputs={
            "incident_id": incident.incident_id,
            "source": incident.source,
            "telemetry_range": telemetry_range,
        },
    ) as stage_run:
        # Fixed retrieval never uses case labels or reference data to choose its calls.
        _invoke(
            "search_logs",
            {"service": incident.source, "time_range": telemetry_range, "severity": list(LOG_SEVERITIES)},
            f"{incident.source} error and warning logs",
        )
        # Discover only names exposed by the authorized metrics source, then
        # query one representative error, request, pool, and latency series.
        # The selection is source metadata driven and never uses case labels.
        metric_catalog = _invoke("list_metrics", {"service": incident.source}, f"{incident.source} metric catalog")
        metric_rows = (
            (metric_catalog.output or {}).get("metrics", [])
            if isinstance(metric_catalog.output, dict)
            else []
        )
        metric_names = [
            str(item.get("metric") or "").strip()
            for item in metric_rows
            if isinstance(item, dict) and str(item.get("metric") or "").strip()
        ]
        groups = (
            ("error", ("error", "failure", "5xx")),
            ("request", ("request", "throughput", "req_rate")),
            ("pool", ("pool", "connection")),
            ("latency", ("latency", "duration", "p50", "p95", "p99", "slow")),
        )
        selected_metrics: list[str] = []
        for _, tokens in groups:
            match = next(
                (name for name in metric_names if any(token in name.lower() for token in tokens)),
                None,
            )
            if match and match not in selected_metrics:
                selected_metrics.append(match)
        if not metric_names:
            selected_metrics = ["error_rate", "request_rate", "pool_utilization", "p95"]
        for metric in selected_metrics[:4]:
            _invoke(
                "get_metrics",
                {
                    "service": incident.source,
                    "metric": metric,
                    "time_range": telemetry_range,
                },
                f"{incident.source} metric {metric}",
            )

        _invoke("get_traces", {"service": incident.source, "time_range": telemetry_range}, f"{incident.source} traces")

        # These four diagnostics form a stable, read-only database pass. A
        # missing MCP capability is recorded as unavailable and does not stop
        # the other sources.
        db_queries = (
            ("inspect_schema", {"schemas": ["public"]}, "database schema"),
            ("get_connection_stats", {"purpose": "incident diagnostics"}, "database connection stats"),
            ("get_lock_waits", {"purpose": "incident diagnostics"}, "database lock waits"),
            ("get_slow_queries", {"min_duration_ms": 100}, "database slow queries"),
            ("get_database_logs", {"log_source": "postgres", "lookback_minutes": 60}, "database logs"),
        )
        for tool_name, payload, label in db_queries:
            _invoke(tool_name, payload, label)

        # At most twelve dispatches: logs, metric catalog, four metric queries,
        # traces, and five DB checks.

        records = sorted(
            evidence_by_id.values(),
            key=lambda item: (
                item.timestamp or telemetry_start,
                item.source_type,
                item.evidence_id,
            ),
        )
        if stage_run is not None and hasattr(stage_run, "end"):
            stage_run.end(
                outputs={
                    "evidence_count": len(records),
                    "tool_call_count": len(tool_results),
                    "unavailable_signals": unavailable_signals,
                    "failed_tools": sorted(failed_tools),
                    "evidence_ids": [rec.evidence_id for rec in records],
                }
            )

    return PredefinedEvidenceBundle(
        incident=incident,
        evidence_records=records,
        tool_results=tool_results,
        tool_events=tool_events,
        unavailable_signals=unavailable_signals,
        failed_tools=failed_tools,
        tool_call_count=len(tool_results),
        telemetry_start=telemetry_start,
        telemetry_end=telemetry_end,
        deployment_start=None,
        deployment_end=None,
    )
