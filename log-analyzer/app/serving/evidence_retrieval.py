"""Fixed, bounded evidence collection through the shared diagnostic tools."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.data.scenarios import ScenarioEnvironment
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.mcp_runtime import MCPSessionPool, integration_allows_incident_evidence
from app.serving.tools import build_investigation_tools
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import trace_stage
from app.shared.schemas import EvidenceRecord, IncidentInput, ToolOutcomeStatus, ToolResult

LOG_LOOKBACK_MINUTES = 10
POST_INCIDENT_MINUTES = 5

LOG_SEVERITIES = ("error", "warn")


def normalize_iso_utc(value: Any) -> Any:
    """Normalize ISO-8601 timestamps to UTC Z form for stable tool signatures."""
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, str):
        text = value.strip()
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
            dt = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            return text
    return value


def canonical_tool_signature(tool_name: str, args: dict[str, Any]) -> str:
    """Build a canonical deduplication key shared by Step 0 and the hybrid loop."""
    normalized: dict[str, Any] = {}
    for k, v in sorted(args.items()):
        if isinstance(v, str):
            normalized[k] = v.strip()
        elif isinstance(v, dict) and k == "time_range":
            normalized[k] = {
                "start": normalize_iso_utc(v.get("start")),
                "end": normalize_iso_utc(v.get("end")),
            }
        else:
            normalized[k] = v
    return f"{tool_name}:{json.dumps(normalized, sort_keys=True, separators=(',', ':'))}"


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
    discovered_metrics: dict[str, list[str]] = field(default_factory=dict)
    alert_context: list[str] = field(default_factory=list)
    executed_signatures: list[str] = field(default_factory=list)
    queried_services: list[str] = field(default_factory=list)
    log_query_truncated: bool = False
    attempted_trace_ids: dict[str, str] = field(default_factory=dict)


# Typed alias representing the shared deterministic Step 0 baseline dossier.
BaselineDossier = PredefinedEvidenceBundle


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


def _has_configured_db_capability(
    scenario: ScenarioEnvironment,
    mcp_integrations: Sequence[Any],
) -> bool:
    """Return True only when an opted-in DB integration or direct DB method exists."""
    has_opted_in_supabase = any(
        getattr(row, "enabled", False)
        and getattr(row, "integration_type", None) == "supabase_mcp"
        and integration_allows_incident_evidence(row)
        for row in mcp_integrations
    )
    if has_opted_in_supabase:
        return True
    return any(
        callable(getattr(scenario, attr, None))
        for attr in (
            "inspect_schema",
            "query_database",
            "get_connection_stats",
            "get_lock_waits",
            "get_slow_queries",
            "get_database_logs",
        )
    )


def collect_baseline_dossier(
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
) -> BaselineDossier:
    """Run the deterministic Step 0 dossier sweep shared across workflows.

    Order:
      1. get_alert_details (if available)
      2. list_metrics (if available)
      3. rule-linked metric(s) + non-noise fallback metrics
      4. search_logs (error/warn, compact format, partial-row recovery)
      5. get_traces (diagnostic filter + non_health fallback)
      6. DB diagnostics only when opted-in supabase_mcp or direct DB capability exists
    """
    incident = scenario.get_initial_incident()
    now = datetime.now(timezone.utc)
    first_seen = _utc(incident.first_seen, now - timedelta(minutes=10))
    last_seen = _utc(incident.last_seen, first_seen + timedelta(minutes=5))

    telemetry_start = first_seen - timedelta(minutes=LOG_LOOKBACK_MINUTES)
    telemetry_end = last_seen + timedelta(minutes=POST_INCIDENT_MINUTES)

    telemetry_range = _format_window(telemetry_start, telemetry_end)
    mcp_integrations = tuple(
        row for row in mcp_integrations if integration_allows_incident_evidence(row)
    )
    has_db_capability = _has_configured_db_capability(scenario, mcp_integrations)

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
    executed_signatures: list[str] = []
    discovered_metrics: dict[str, list[str]] = {}
    alert_context: list[str] = []
    log_query_truncated = False
    attempted_trace_ids: dict[str, str] = {}
    queried_services: list[str] = [incident.source] if incident.source else []

    def _invoke(tool_name: str, payload: dict[str, Any], gap_label: str) -> ToolResult:
        sig = canonical_tool_signature(tool_name, payload)
        if sig not in executed_signatures:
            executed_signatures.append(sig)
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
        # 1) Pull alert rule context before metric selection so concrete metrics
        # referenced by the firing rule are preferred over heuristic fallbacks.
        alert_context_parts = [
            str(incident.signature or ""),
            *(str(line) for line in (incident.sample_lines or ())),
        ]
        if "get_alert_details" in tools:
            alert_result = _invoke(
                "get_alert_details",
                {"service": incident.source},
                f"{incident.source} alert details",
            )
            if alert_result.status == ToolOutcomeStatus.OK and isinstance(alert_result.output, dict):
                for rec in alert_result.output.get("records", []):
                    if isinstance(rec, dict):
                        alert_context_parts.append(str(rec.get("summary") or ""))
                        alert_context_parts.append(str(rec.get("content") or ""))
                        meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
                        expr = str(meta.get("alert_expression") or "").strip()
                        state_val = str(meta.get("alert_state") or "unknown")
                        if expr:
                            alert_context.append(f"Current authorized alert rule expression (state={state_val}): {expr}")
        alert_blob = " ".join(alert_context_parts).lower()

        # 2) Discover names exposed by the authorized metrics source.
        metric_names: list[str] = []
        if "list_metrics" in tools:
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
            if metric_names and incident.source:
                discovered_metrics[incident.source] = sorted(set(metric_names))
        else:
            unavailable_signals.append(f"{incident.source} metric catalog (capability unavailable)")

        def _is_heuristic_excluded_metric(name: str) -> bool:
            lower = name.lower()
            return (
                lower == "up"
                or lower.endswith("_created")
                or lower.startswith("scrape_")
                or lower.startswith("promhttp_")
            )

        eligible_metrics = [name for name in metric_names if not _is_heuristic_excluded_metric(name)]
        selected_requests: list[tuple[str, str | None]] = []
        selected_keys: set[str] = set()

        def _histogram_base(name: str) -> str:
            for suffix in ("_bucket", "_sum", "_count"):
                if name.endswith(suffix) and len(name) > len(suffix):
                    return name[: -len(suffix)]
            return name

        # 3a) Alert-rule-linked metrics (longest match first to prefer specific names).
        bucket_bases = {
            name[:-7] for name in eligible_metrics if name.endswith("_bucket") and len(name) > 7
        }
        alert_wants_quantile = any(tok in alert_blob for tok in ("histogram_quantile", "p95", "p99", "p90", "p50"))
        for name in sorted(eligible_metrics, key=len, reverse=True):
            if len(selected_requests) >= 4:
                break
            lower = name.lower()
            base = _histogram_base(name)
            base_lower = base.lower()
            if lower in alert_blob or (base_lower != lower and base_lower in alert_blob):
                target = base if base in bucket_bases else name
                if target in selected_keys:
                    continue
                agg = "p95" if (target in bucket_bases and alert_wants_quantile) else None
                selected_keys.add(target)
                selected_requests.append((target, agg))

        # 3b) Heuristic fallback groups excluding *_created and exporter internals.
        groups = (
            ("error", ("error", "failure", "5xx")),
            ("request", ("request", "throughput", "req_rate")),
            ("pool", ("pool", "connection")),
            ("latency", ("latency", "duration", "p50", "p95", "p99", "slow")),
        )
        for _, tokens in groups:
            if len(selected_requests) >= 4:
                break
            match = next(
                (
                    name for name in eligible_metrics
                    if _histogram_base(name) not in selected_keys
                    and name not in selected_keys
                    and any(token in name.lower() for token in tokens)
                ),
                None,
            )
            if match:
                base = _histogram_base(match)
                if base in bucket_bases:
                    selected_keys.add(base)
                    selected_requests.append((base, "p95"))
                else:
                    selected_keys.add(match)
                    selected_requests.append((match, None))
        if not metric_names:
            selected_requests = [
                ("error_rate", None),
                ("request_rate", None),
                ("pool_utilization", None),
                ("p95", None),
            ]
        for metric, agg in selected_requests[:4]:
            payload: dict[str, Any] = {
                "service": incident.source,
                "metric": metric,
                "time_range": telemetry_range,
            }
            if agg:
                payload["aggregation"] = agg
            _invoke("get_metrics", payload, f"{incident.source} metric {metric}")

        # 4) Logs (error/warn, compact format, partial-row recovery handled in tools.py).
        log_result = _invoke(
            "search_logs",
            {"service": incident.source, "time_range": telemetry_range, "severity": list(LOG_SEVERITIES)},
            f"{incident.source} error and warning logs",
        )
        if isinstance(log_result.output, dict) and log_result.output.get("truncated"):
            log_query_truncated = True

        # 5) Traces (diagnostic filter + non_health fallback handled in tools.py).
        _invoke("get_traces", {"service": incident.source, "time_range": telemetry_range}, f"{incident.source} traces")

        # 6) Opted-in DB diagnostics only — skip completely when no DB integration
        # or direct DB capability is configured so tool_events stays uncluttered.
        if has_db_capability:
            db_queries = (
                ("inspect_schema", {"schemas": ["public"]}, "database schema"),
                ("get_connection_stats", {"purpose": "incident diagnostics"}, "database connection stats"),
                ("get_lock_waits", {"purpose": "incident diagnostics"}, "database lock waits"),
                ("get_slow_queries", {"min_duration_ms": 100}, "database slow queries"),
                ("get_database_logs", {"log_source": "postgres", "time_range": telemetry_range}, "database logs"),
            )
            for tool_name, payload, label in db_queries:
                _invoke(tool_name, payload, label)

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

    return BaselineDossier(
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
        discovered_metrics=discovered_metrics,
        alert_context=alert_context,
        executed_signatures=executed_signatures,
        queried_services=queried_services,
        log_query_truncated=log_query_truncated,
        attempted_trace_ids=attempted_trace_ids,
    )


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
    """Backward-compatible wrapper returning the shared Step 0 baseline dossier."""
    return collect_baseline_dossier(
        scenario,
        investigation_id=investigation_id,
        workflow_name=workflow_name,
        model_name=model_name,
        model_provider=model_provider,
        auth_context=auth_context,
        mcp_runtime=mcp_runtime,
        mcp_integrations=mcp_integrations,
        extra_secrets=extra_secrets,
    )
