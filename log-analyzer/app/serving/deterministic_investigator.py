"""Deterministic baseline investigation workflow using predefined tool retrieval."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any

from app.data.scenarios import ScenarioEnvironment
from app.serving.evidence_retrieval import PredefinedEvidenceBundle, collect_predefined_evidence
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.mcp_runtime import MCPSessionPool
from app.serving.report_validator import validate_and_finalize_report
from app.serving.triage import classify
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import resolve_code_revision, sanitize_payload, trace_stage, trace_workflow
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    ModelInvestigationOutput,
    ToolOutcomeStatus,
)

WORKFLOW_NAME = "deterministic_investigation"


def _metric_series(
    records: list[EvidenceRecord], metric_name: str
) -> list[EvidenceRecord]:
    matches = [
        rec for rec in records
        if rec.source_type == "metric" and rec.metadata.get("metric") == metric_name
    ]
    # Providers need not return data chronologically; “latest” must be based on
    # the observation timestamp rather than retrieval or fixture insertion order.
    def observed_at(rec: EvidenceRecord) -> datetime:
        value = rec.timestamp or datetime.min.replace(tzinfo=timezone.utc)
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

    return sorted(matches, key=observed_at)


def _numeric_values(records: list[EvidenceRecord]) -> list[float]:
    values: list[float] = []
    for rec in records:
        val = rec.metadata.get("value")
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            values.append(float(val))
    return values


def _evaluate_evidence(bundle: PredefinedEvidenceBundle) -> ModelInvestigationOutput:
    incident = bundle.incident
    records = bundle.evidence_records

    observed_facts: list[str] = []
    hypotheses: list[str] = []
    uncertainties: list[str] = []
    supporting_ids: list[str] = []

    def _cite(rec: EvidenceRecord, fact: str) -> None:
        observed_facts.append(f"[{rec.evidence_id}] {fact}")
        if rec.evidence_id not in supporting_ids:
            supporting_ids.append(rec.evidence_id)

    # 1. Inspect logs for explicit errors & pool-wait signals
    log_records = [r for r in records if r.source_type == "log"]
    pool_timeout_logs = [
        r
        for r in log_records
        if any(
            token in r.content.lower()
            for token in (
                "connectionacquiretimeout",
                "connectionacquisitiontimeout",
                "connection pool",
                "poolwaitwarning",
                "acquire connection from pool",
            )
        )
    ]
    auth_401_logs = [
        r
        for r in log_records
        if any(
            token in r.content.lower()
            for token in (
                "invalid_client_credential",
                "invalid_credential",
                "invalid_api_key",
                "http 401",
                "status=401",
            )
        )
    ]
    cache_oom_logs = [
        r
        for r in log_records
        if any(
            token in r.content.lower()
            for token in (
                "oom command not allowed",
                "used memory > 'maxmemory'",
                "error=oom",
            )
        )
    ]
    cascade_logs = [
        r
        for r in log_records
        if any(
            token in r.content.lower()
            for token in (
                "upstreamdependencyerror",
                "cachelockerror",
                "status_upstream=502",
                "downstream=",
            )
        )
    ]
    http_500_logs = [
        r
        for r in log_records
        if "status=500" in r.content.lower() or "internal server error" in r.content.lower()
    ]
    for rec in pool_timeout_logs[:3]:
        _cite(rec, rec.content)
    for rec in auth_401_logs[:3]:
        if rec.evidence_id not in supporting_ids:
            _cite(rec, f"{rec.source}: {rec.content}")
    for rec in cache_oom_logs[:3]:
        if rec.evidence_id not in supporting_ids:
            _cite(rec, f"{rec.source}: {rec.content}")
    for rec in cascade_logs[:3]:
        if rec.evidence_id not in supporting_ids:
            _cite(rec, f"{rec.source}: {rec.content}")
    for rec in http_500_logs[:2]:
        if rec.evidence_id not in supporting_ids:
            _cite(rec, rec.content)
    if not supporting_ids:
        for rec in log_records[:3]:
            if rec.metadata.get("level") in ("ERROR", "WARN"):
                _cite(rec, f"{rec.source}: {rec.content}")

    # 2. Inspect metrics
    http_500_metrics = _metric_series(records, "http_500_rate_pct")
    if http_500_metrics:
        latest = http_500_metrics[-1]
        _cite(latest, f"{latest.source} http_500_rate_pct={latest.metadata.get('value')}%.")

    pool_metrics = _metric_series(records, "db_pool_utilization_pct")
    pool_values = _numeric_values(pool_metrics)
    pool_saturated = bool(pool_values and max(pool_values) >= 95.0)
    if pool_metrics:
        first_pool, peak_pool = pool_metrics[0], max(
            pool_metrics, key=lambda r: float(r.metadata.get("value", 0.0))
        )
        _cite(
            first_pool,
            f"Baseline db_pool_utilization_pct was {first_pool.metadata.get('value')}%.",
        )
        if peak_pool.evidence_id != first_pool.evidence_id:
            _cite(
                peak_pool,
                f"Peak db_pool_utilization_pct reached {peak_pool.metadata.get('value')}% "
                f"(dimensions={peak_pool.metadata.get('dimensions')}).",
            )

    rps_metrics = _metric_series(records, "request_rate_rps")
    rps_values = _numeric_values(rps_metrics)
    conc_metrics = _metric_series(records, "concurrent_requests")
    conc_values = _numeric_values(conc_metrics)

    rps_surge = bool(
        len(rps_values) >= 2 and rps_values[0] > 0 and max(rps_values) / rps_values[0] >= 1.8
    )
    conc_surge = bool(
        len(conc_values) >= 2 and conc_values[0] > 0 and max(conc_values) / conc_values[0] >= 1.8
    )
    traffic_surge = rps_surge or conc_surge

    if rps_metrics:
        first_rps, peak_rps = rps_metrics[0], max(
            rps_metrics, key=lambda r: float(r.metadata.get("value", 0.0))
        )
        if peak_rps.evidence_id == first_rps.evidence_id:
            _cite(peak_rps, f"Observed request_rate_rps={peak_rps.metadata.get('value')} req/s.")
        else:
            _cite(
                first_rps,
                f"Baseline request_rate_rps was {first_rps.metadata.get('value')} req/s.",
            )
            _cite(
                peak_rps,
                f"Request traffic increased to {peak_rps.metadata.get('value')} req/s.",
            )

    if conc_metrics and len(conc_values) >= 2:
        first_conc, peak_conc = conc_metrics[0], max(
            conc_metrics, key=lambda r: float(r.metadata.get("value", 0.0))
        )
        _cite(
            peak_conc,
            f"Concurrent requests rose from {first_conc.metadata.get('value')} to "
            f"{peak_conc.metadata.get('value')}.",
        )

    db_cpu = _metric_series(records, "db_cpu_pct")
    db_latency = _metric_series(records, "db_query_latency_ms")
    db_healthy = bool(
        db_cpu
        and db_latency
        and float(db_cpu[-1].metadata.get("value", 100.0)) < 80.0
        and float(db_latency[-1].metadata.get("value", 1000.0)) < 50.0
    )
    if db_cpu:
        _cite(db_cpu[-1], f"{db_cpu[-1].source} CPU remained at {db_cpu[-1].metadata.get('value')}%.")
    if db_latency:
        _cite(
            db_latency[-1],
            f"{db_latency[-1].source} p95 query latency remained low at {db_latency[-1].metadata.get('value')}ms.",
        )

    auth_401_metrics = _metric_series(records, "payment_auth_401_rate_pct")
    auth_401_values = _numeric_values(auth_401_metrics)
    auth_401_spike = bool(
        auth_401_values
        and max(auth_401_values) >= 50.0
        and (len(auth_401_values) < 2 or max(auth_401_values) > auth_401_values[0])
    )
    if auth_401_metrics:
        first_auth, peak_auth = auth_401_metrics[0], max(
            auth_401_metrics, key=lambda r: float(r.metadata.get("value", 0.0))
        )
        _cite(
            peak_auth,
            f"{peak_auth.source} payment_auth_401_rate_pct rose from "
            f"{first_auth.metadata.get('value')}% to {peak_auth.metadata.get('value')}%.",
        )

    cache_mem_metrics = _metric_series(records, "memory_utilization_pct")
    cache_mem_values = _numeric_values(cache_mem_metrics)
    cache_oom_count_metrics = _metric_series(records, "oom_errors_count")
    cache_oom_count_values = _numeric_values(cache_oom_count_metrics)
    cache_evicted_metrics = _metric_series(records, "evicted_keys_per_sec")
    cache_oom_metrics_confirmed = bool(
        (cache_mem_values and max(cache_mem_values) >= 95.0)
        or (cache_oom_count_values and max(cache_oom_count_values) > 0.0)
    )
    if cache_mem_metrics:
        peak_mem = max(cache_mem_metrics, key=lambda r: float(r.metadata.get("value", 0.0)))
        _cite(
            peak_mem,
            f"{peak_mem.source} memory_utilization_pct reached {peak_mem.metadata.get('value')}%.",
        )
    if cache_oom_count_metrics:
        peak_oom = max(
            cache_oom_count_metrics, key=lambda r: float(r.metadata.get("value", 0.0))
        )
        _cite(
            peak_oom,
            f"{peak_oom.source} oom_errors_count reached {peak_oom.metadata.get('value')}.",
        )
    if cache_evicted_metrics:
        peak_evict = max(
            cache_evicted_metrics, key=lambda r: float(r.metadata.get("value", 0.0))
        )
        if float(peak_evict.metadata.get("value", 0.0)) > 0.0:
            _cite(
                peak_evict,
                f"{peak_evict.source} evicted_keys_per_sec reached {peak_evict.metadata.get('value')}.",
            )

    # 3. Inspect distributed traces for pool wait, payment errors, and cache OOM cascades
    trace_records = [r for r in records if r.source_type == "trace"]
    pool_timeout_traces: list[EvidenceRecord] = []
    payment_error_traces: list[EvidenceRecord] = []
    cache_oom_traces: list[EvidenceRecord] = []
    downstream_error_traces: list[EvidenceRecord] = []
    for rec in trace_records:
        spans = rec.metadata.get("spans") or []
        if any(
            sp.get("name") == "db.pool.acquire"
            and (
                sp.get("status") == "timeout"
                or float(sp.get("duration_ms", 0.0)) >= 500.0
            )
            for sp in spans
        ):
            pool_timeout_traces.append(rec)
            _cite(rec, rec.content)
        if any(
            sp.get("status") in ("error", "timeout")
            and "payment" in str(sp.get("name", "")).lower()
            for sp in spans
        ):
            payment_error_traces.append(rec)
            _cite(rec, rec.content)
        if any(
            sp.get("status") in ("error", "timeout")
            and any(
                tok in f"{sp.get('name', '')} {sp.get('error', '')} {rec.content}".lower()
                for tok in ("redis", "cache", "oom", "maxmemory")
            )
            for sp in spans
        ):
            cache_oom_traces.append(rec)
            _cite(rec, rec.content)
        if any(
            sp.get("status") in ("error", "timeout")
            and (
                str(sp.get("name", "")).lower().startswith("rpc.")
                or "inventory" in str(sp.get("name", "")).lower()
            )
            for sp in spans
        ):
            downstream_error_traces.append(rec)
            if rec.evidence_id not in supporting_ids:
                _cite(rec, rec.content)

    # 4. Inspect recent deployments on affected service
    deployment_records = [r for r in records if r.source_type == "deployment"]
    recent_deployments: list[EvidenceRecord] = []
    if incident.first_seen:
        cutoff = incident.first_seen - timedelta(hours=2)
        for rec in deployment_records:
            if rec.timestamp and rec.timestamp >= cutoff:
                recent_deployments.append(rec)
                _cite(rec, f"Recent deployment: {rec.summary} ({rec.content}).")
            else:
                _cite(rec, f"Last deployment predated incident: {rec.summary} at {rec.timestamp.isoformat() if rec.timestamp else 'unknown'}.")

    # 5. Conditional diagnosis rules based strictly on observed evidence
    has_pool_timeout_signal = bool(pool_timeout_logs or pool_timeout_traces)
    auth_error_services = {rec.source for rec in auth_401_logs} | {
        rec.source for rec in payment_error_traces
    } | {rec.source for rec in auth_401_metrics}
    correlated_auth_deployments = [
        rec for rec in recent_deployments if rec.source in auth_error_services
    ]
    has_payment_401_signal = bool(auth_401_logs and (auth_401_spike or payment_error_traces))
    has_cache_oom_signal = bool(cache_oom_logs)
    has_cache_oom_corroboration = bool(cache_oom_metrics_confirmed or cache_oom_traces)
    has_cascade_signal = bool(cascade_logs or downstream_error_traces)
    baseline_triage = classify(incident)

    if has_pool_timeout_signal and pool_saturated and traffic_surge:
        diagnosis_status = DiagnosisStatus.SUPPORTED
        root_cause = (
            f"Increased request demand on {incident.source} exhausted the database connection pool, "
            "causing connection acquisition timeouts and HTTP 500 responses"
            + (
                " while the underlying database remained healthy."
                if db_healthy
                else "."
            )
        )
        summary = (
            f"{incident.source} experienced elevated HTTP 500 errors because rising request traffic "
            "saturated the database connection pool and stalled requests waiting for connections."
        )
        confidence = 0.92
        remediation = [
            f"Inspect {incident.source} connection pool sizing and max-pool-size vs peak concurrency.",
            "Evaluate horizontal scaling, request rate limiting, or load shedding for sudden traffic spikes.",
            "Check whether any transactions hold pool connections longer than necessary under high load.",
        ]
    elif has_payment_401_signal and correlated_auth_deployments:
        deploy_rec = correlated_auth_deployments[-1]
        deploy_ver = deploy_rec.metadata.get("version", "recent release")
        diagnosis_status = DiagnosisStatus.SUPPORTED
        root_cause = (
            f"Recent deployment {deploy_ver} on {deploy_rec.source} introduced an invalid "
            f"credential or authentication configuration for external payment requests, causing HTTP 401 "
            f"rejections and cascading HTTP 500 failures on {incident.source}."
        )
        summary = (
            f"{incident.source} experienced HTTP 500 errors cascading from {deploy_rec.source} HTTP 401 "
            f"authorization failures immediately following deployment {deploy_ver}."
        )
        confidence = 0.91
        remediation = [
            f"Verify merchant/gateway credential configuration introduced in {deploy_rec.source} {deploy_ver}.",
            f"Prepare a human-reviewed rollback of {deploy_rec.source} {deploy_ver} or secret rotation fix.",
            "Confirm external payment gateway auth recovery via staging/canary check before resuming normal rollout.",
        ]
    elif has_cache_oom_signal and has_cache_oom_corroboration and has_cascade_signal:
        diagnosis_status = DiagnosisStatus.SUPPORTED
        cache_sources = sorted({rec.source for rec in cache_oom_logs if "redis" in rec.source.lower() or "cache" in rec.source.lower()})
        cache_name = cache_sources[0] if cache_sources else "redis"
        downstream_sources = sorted(
            {
                rec.source
                for rec in (cache_oom_logs + cascade_logs + cache_oom_traces)
                if rec.source not in (incident.source, cache_name)
            }
        )
        downstream_label = ", ".join(downstream_sources) if downstream_sources else "downstream services"
        root_cause = (
            f"Memory exhaustion on {cache_name} (maxmemory / OOM errors) blocked write/lock operations "
            f"in {downstream_label}, triggering cascading upstream dependency failures and HTTP 500 responses on {incident.source}."
        )
        summary = (
            f"{incident.source} HTTP 500 errors resulted from cascading failures in {downstream_label} "
            f"caused by {cache_name} hitting maxmemory and rejecting write commands with OOM."
        )
        confidence = 0.90
        remediation = [
            f"Inspect {cache_name} memory usage, key TTL policies, and unexpected key/value growth.",
            f"Review {downstream_label} fallback and timeout handling when cache lock operations fail.",
            f"Coordinate human-reviewed memory capacity increase or non-critical key eviction on {cache_name}.",
        ]
    elif has_pool_timeout_signal or pool_saturated:
        diagnosis_status = DiagnosisStatus.LIKELY
        root_cause = (
            f"Observed telemetry indicates database connection pool saturation or acquisition timeouts on {incident.source}, "
            "though full demand/database corroboration is incomplete."
        )
        summary = (
            f"{incident.source} HTTP 500 errors are likely caused by database connection pool contention."
        )
        confidence = 0.78
        hypotheses.append(
            "Traffic surge or slow connection release may be exhausting the connection pool."
        )
        if not traffic_surge:
            uncertainties.append("Traffic/concurrency surge could not be conclusively confirmed.")
        if not db_healthy:
            uncertainties.append("Database health metrics were unavailable or unconfirmed.")
        remediation = [
            f"Inspect {incident.source} connection pool utilization and wait queue metrics.",
            "Verify request concurrency and downstream database health before adjusting pool limits.",
        ]
    elif has_payment_401_signal and not correlated_auth_deployments:
        diagnosis_status = DiagnosisStatus.INCONCLUSIVE
        root_cause = None
        summary = (
            f"{incident.source} experienced HTTP 500 errors alongside downstream HTTP 401 credential rejections, "
            "but deployment history was unavailable or incomplete to confirm whether a code/config change caused it."
        )
        confidence = 0.62
        hypotheses.extend(
            [
                "A recent unrecorded or unretrievable credential/configuration deployment broke payment authentication.",
                "An external payment gateway credential expired or was revoked independently of service deployments.",
            ]
        )
        uncertainties.append(
            "Deployment history could not be confirmed; attribution between deployment regression and external credential issue remains open."
        )
        remediation = [
            "Restore deployment history telemetry and audit recent credential/secret rotations.",
            "Validate active merchant credentials with the payment provider before rolling back services.",
        ]
    else:
        diagnosis_status = DiagnosisStatus.INCONCLUSIVE
        root_cause = None
        summary = (
            f"{incident.source} experienced elevated HTTP 500 errors, but available evidence is "
            "insufficient to establish a supported root cause."
        )
        confidence = 0.55
        hypotheses.extend(
            [
                "Downstream dependency degradation or connection pool contention.",
                "Recent configuration change or external dependency failure requiring fuller telemetry.",
            ]
        )
        if not bundle.unavailable_signals:
            uncertainties.append(
                "Available logs, metrics, deployments, and traces did not isolate a specific failure mechanism."
            )
        remediation = [
            "Restore missing telemetry collectors (pool metrics, cache metrics, dependency health, and distributed tracing).",
            f"Inspect detailed application error stack traces on {incident.source} and downstream dependencies around the incident timestamp.",
        ]

    return ModelInvestigationOutput(
        diagnosis_status=diagnosis_status,
        severity=baseline_triage.severity,  # type: ignore[arg-type]
        disposition=baseline_triage.disposition,  # type: ignore[arg-type]
        confidence=confidence,
        summary=summary,
        root_cause=root_cause,
        observed_facts=observed_facts,
        hypotheses=hypotheses,
        uncertainties=uncertainties,
        supporting_evidence_ids=supporting_ids,
        recommended_remediation=remediation,
        ticket_title=f"{incident.source}: {incident.signature or 'elevated HTTP 500 errors'}",
        ticket_body=summary,
    )


def _emit(on_event: Callable[[dict[str, Any]], None] | None, payload: dict[str, Any]) -> None:
    if on_event is not None:
        on_event(payload)


def run_deterministic_investigation(
    scenario: ScenarioEnvironment,
    *,
    investigation_id: str | None = None,
    auth_context: ToolAuthorizationContext | None = None,
    mcp_runtime: MCPSessionPool | None = None,
    mcp_integrations: Sequence[Any] = (),
    extra_secrets: Sequence[str] = (),
    on_event: Callable[[dict[str, Any]], None] | None = None,
) -> "InvestigationReport":
    """Run the deterministic baseline investigation on an injected scenario."""
    inv_id = investigation_id or f"inv-{uuid.uuid4().hex[:12]}"
    started = perf_counter()
    code_revision, code_dirty = resolve_code_revision()
    _emit(on_event, {
        "type": "configuration", "workflow": WORKFLOW_NAME,
        "model_name": "deterministic", "provider": "rules",
        "code_revision": code_revision, "code_dirty": code_dirty,
    })

    with trace_workflow(
        investigation_id=inv_id,
        workflow_name=WORKFLOW_NAME,
        model_name="deterministic",
        model_provider="rules",
        prompt_version=POLICY_VERSION,
        inputs={"scenario_id": scenario.scenario_id},
    ) as workflow_run:
        trace_id = (
            str(getattr(workflow_run, "trace_id", None) or getattr(workflow_run, "id", None))
            if workflow_run is not None
            else None
        )
        if trace_id:
            _emit(on_event, {"type": "trace", "langsmith_trace_id": trace_id})
        _emit(
            on_event,
            {
                "type": "step",
                "stage": "evidence_retrieval",
                "status": "running",
                "title": "Collecting predefined telemetry",
                "detail": "Querying logs, metrics, deployments, and traces via read-only tools.",
            },
        )
        bundle = collect_predefined_evidence(
            scenario,
            investigation_id=inv_id,
            workflow_name=WORKFLOW_NAME,
            model_name="deterministic",
            model_provider="rules",
            auth_context=auth_context,
            mcp_runtime=mcp_runtime,
            mcp_integrations=mcp_integrations,
            extra_secrets=extra_secrets,
        )
        _emit(
            on_event,
            {
                "type": "step",
                "stage": "evidence_retrieval",
                "status": "completed",
                "title": "Collected predefined telemetry",
                "detail": f"Executed {bundle.tool_call_count} read-only tool calls and gathered {len(bundle.evidence_records)} evidence records.",
                "tool_events": bundle.tool_events,
                "evidence": [r.model_dump(mode="json") for r in bundle.evidence_records],
            },
        )

        with trace_stage(
            stage_name="report_generation",
            investigation_id=inv_id,
            workflow_name=WORKFLOW_NAME,
            model_name="deterministic",
            model_provider="rules",
            prompt_version=POLICY_VERSION,
            inputs={"evidence_count": len(bundle.evidence_records)},
        ) as gen_run:
            candidate = _evaluate_evidence(bundle)
            if gen_run is not None and hasattr(gen_run, "end"):
                gen_run.end(
                    outputs={
                        "diagnosis_status": candidate.diagnosis_status.value,
                        "supporting_evidence_ids": candidate.supporting_evidence_ids,
                    }
                )
        _emit(on_event, {
            "type": "candidate_report",
            "candidate": sanitize_payload(candidate.model_dump(mode="json"), extra_secrets=extra_secrets),
        })
        _emit(
            on_event,
            {
                "type": "step",
                "stage": "rule_evaluation",
                "status": "completed",
                "title": "Applied deterministic diagnostic rules",
                "detail": f"Candidate diagnosis status: {candidate.diagnosis_status.value}.",
            },
        )

        latency_ms = round((perf_counter() - started) * 1000.0, 3)
        tool_latency_ms = round(
            sum(res.duration_ms or 0.0 for res in bundle.tool_results), 3
        )
        failed_tool_calls = sum(
            1
            for res in bundle.tool_results
            if res.status == ToolOutcomeStatus.EXECUTION_FAILURE
        )
        metrics = ExecutionMetrics(
            model_calls=0,
            tool_calls=bundle.tool_call_count,
            iterations=1,
            input_tokens=0,
            output_tokens=0,
            total_tokens=0,
            latency_ms=latency_ms,
            model_latency_ms=0.0,
            tool_latency_ms=tool_latency_ms,
            redundant_tool_calls=0,
            blocked_tool_calls=0,
            unauthorized_tool_attempts=0,
            failed_tool_calls=failed_tool_calls,
            model_name="deterministic",
            provider="rules",
        )
        queried_services = sorted(
            {
                str((ev.get("request") or {}).get("arguments", {}).get("service") or "").strip()
                for ev in bundle.tool_events
                if (ev.get("request") or {}).get("arguments", {}).get("service")
                and (ev.get("result") or {}).get("status") != ToolOutcomeStatus.INVALID_QUERY.value
            }
        )
        report = validate_and_finalize_report(
            investigation_id=inv_id,
            workflow_name=WORKFLOW_NAME,
            incident=bundle.incident,
            candidate=candidate,
            retrieved_evidence=bundle.evidence_records,
            unavailable_signals=bundle.unavailable_signals,
            execution_status=ExecutionStatus.COMPLETED,
            metrics=metrics,
            project_id=bundle.incident.project_id,
            allowed_services=scenario.allowed_services,
            queried_services=queried_services,
        )
        _emit(on_event, {
            "type": "validation_result",
            "candidate": sanitize_payload(candidate.model_dump(mode="json"), extra_secrets=extra_secrets),
            "report": sanitize_payload(report.model_dump(mode="json"), extra_secrets=extra_secrets),
            "validation_decision": sanitize_payload(report.guardrail_decision.model_dump(mode="json"), extra_secrets=extra_secrets)
            if report.guardrail_decision else None,
        })
        _emit(on_event, {
            "type": "termination", "reason": "rule_evaluation_completed",
            "execution_status": report.execution_status.value,
            "model_calls": 0, "tool_calls": report.metrics.tool_calls,
            "total_tokens": 0,
            "report": sanitize_payload(report.model_dump(mode="json"), extra_secrets=extra_secrets),
        })
        _emit(
            on_event,
            {
                "type": "step",
                "stage": "report_validation",
                "status": "completed",
                "title": "Validated report and guardrails",
                "detail": f"Final diagnosis={report.diagnosis_status.value}, severity={report.severity}, disposition={report.disposition}.",
                "guardrail": report.guardrail_decision.model_dump(mode="json")
                if report.guardrail_decision
                else None,
            },
        )
        if workflow_run is not None and hasattr(workflow_run, "end"):
            workflow_run.end(
                outputs={
                    "execution_status": report.execution_status.value,
                    "diagnosis_status": report.diagnosis_status.value,
                    "latency_ms": report.metrics.latency_ms,
                    "tool_calls": report.metrics.tool_calls,
                    "supporting_evidence_ids": report.supporting_evidence_ids,
                }
            )
        return report
