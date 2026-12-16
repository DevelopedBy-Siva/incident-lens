"""Shared predefined evidence collection through the four investigation tools."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.data.scenarios import ScenarioEnvironment
from app.serving.evidence_provider import GrafanaLiveProvider
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.tools import build_investigation_tools
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import trace_stage
from app.shared.schemas import EvidenceRecord, IncidentInput, ToolOutcomeStatus, ToolResult

LOG_LOOKBACK_MINUTES = 25
POST_INCIDENT_MINUTES = 5
DEPLOYMENT_LOOKBACK_DAYS = 7

SERVICE_METRICS = (
    "http_500_rate_pct",
    "request_rate_rps",
    "concurrent_requests",
    "db_pool_utilization_pct",
)
DB_METRICS = (
    "db_cpu_pct",
    "db_query_latency_ms",
    "db_active_connections",
)
CACHE_METRICS = (
    "memory_utilization_pct",
    "oom_errors_count",
    "evicted_keys_per_sec",
    "cache_hit_rate_pct",
)
PAYMENT_METRICS = (
    "payment_auth_401_rate_pct",
)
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
    extra_secrets: Sequence[str] = (),
) -> PredefinedEvidenceBundle:
    """Gather logs, metrics, deployments, and traces via the shared tools."""
    incident = scenario.get_initial_incident()
    now = datetime.now(timezone.utc)
    first_seen = _utc(incident.first_seen, now - timedelta(minutes=10))
    last_seen = _utc(incident.last_seen, first_seen + timedelta(minutes=5))

    telemetry_start = first_seen - timedelta(minutes=LOG_LOOKBACK_MINUTES)
    telemetry_end = last_seen + timedelta(minutes=POST_INCIDENT_MINUTES)
    deployment_start = telemetry_end - timedelta(hours=DEPLOYMENT_LOOKBACK_DAYS * 24 - 1)
    deployment_end = telemetry_end

    telemetry_range = _format_window(telemetry_start, telemetry_end)
    deployment_range = _format_window(deployment_start, deployment_end)

    tools = {
        tool.name: tool
        for tool in build_investigation_tools(
            scenario,
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            auth_context=auth_context,
            extra_secrets=extra_secrets,
        )
    }

    evidence_by_id: dict[str, EvidenceRecord] = {}
    tool_results: list[ToolResult] = []
    tool_events: list[dict[str, Any]] = []
    unavailable_signals: list[str] = []
    failed_tools: set[str] = set()

    def _invoke(tool_name: str, payload: dict[str, Any], gap_label: str) -> ToolResult:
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

    def _is_db(svc: str) -> bool:
        low = svc.lower()
        return "db" in low or "postgres" in low

    def _is_cache(svc: str) -> bool:
        low = svc.lower()
        return "redis" in low or "cache" in low

    def _is_external(svc: str) -> bool:
        return "external" in svc.lower()

    def _is_app_service(svc: str) -> bool:
        return svc == incident.source or (
            not _is_db(svc) and not _is_cache(svc) and not _is_external(svc)
        )

    ordered_services = [incident.source] + [
        svc for svc in scenario.allowed_services if svc != incident.source
    ]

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
        # 1. Prefer structured severity filtering; level names are not message text.
        for svc in ordered_services:
            levels = LOG_SEVERITIES if (svc == incident.source or not _is_db(svc)) else ("error",)
            sev_result = _invoke(
                "search_logs",
                {
                    "service": svc,
                    "time_range": telemetry_range,
                    "severity": list(levels),
                },
                f"{svc} logs (severity={','.join(levels)})",
            )
            # In live logs-only mode, services like payment may log latency issues at info level.
            if (
                isinstance(scenario, GrafanaLiveProvider)
                and sev_result.status == ToolOutcomeStatus.EMPTY
            ):
                _invoke(
                    "search_logs",
                    {
                        "service": svc,
                        "time_range": telemetry_range,
                    },
                    f"{svc} logs (unfiltered fallback)",
                )

        # 2. Metrics on incident source and role-matched infrastructure/domain services
        for metric in SERVICE_METRICS:
            _invoke(
                "get_metrics",
                {
                    "service": incident.source,
                    "metric": metric,
                    "time_range": telemetry_range,
                },
                f"{incident.source} metric {metric}",
            )

        for svc in ordered_services:
            if svc != incident.source and _is_db(svc):
                for metric in DB_METRICS:
                    _invoke(
                        "get_metrics",
                        {
                            "service": svc,
                            "metric": metric,
                            "time_range": telemetry_range,
                        },
                        f"{svc} metric {metric}",
                    )
            if _is_cache(svc):
                for metric in CACHE_METRICS:
                    _invoke(
                        "get_metrics",
                        {
                            "service": svc,
                            "metric": metric,
                            "time_range": telemetry_range,
                        },
                        f"{svc} metric {metric}",
                    )
            if "payment" in svc.lower() and not _is_external(svc):
                for metric in PAYMENT_METRICS:
                    _invoke(
                        "get_metrics",
                        {
                            "service": svc,
                            "metric": metric,
                            "time_range": telemetry_range,
                        },
                        f"{svc} metric {metric}",
                    )

        # 3. Recent deployments on application services (excluding pure infra/external/gateway)
        app_services = [
            svc
            for svc in ordered_services
            if _is_app_service(svc) and "gateway" not in svc.lower()
        ]
        for svc in app_services:
            _invoke(
                "get_deployments",
                {
                    "service": svc,
                    "time_range": deployment_range,
                },
                f"{svc} deployments",
            )

        # 4. Distributed traces on incident source and peer application services
        for svc in app_services:
            _invoke(
                "get_traces",
                {
                    "service": svc,
                    "time_range": telemetry_range,
                },
                f"{svc} traces",
            )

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
        deployment_start=deployment_start,
        deployment_end=deployment_end,
    )
