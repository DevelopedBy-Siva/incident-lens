"""Live alert-driven incident investigation helpers and enforced agent safety policies."""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.control.models import (
    AgentSafetyPolicy,
    Project,
    ProjectIntegration,
)
from app.data.models import Incident, IncidentAlertEvent
from app.serving.agentic_investigator import run_agentic_investigation
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.evidence_provider import GrafanaLiveProvider, resolve_project_grafana_config
from app.serving.mcp_guardrails import (
    DEFAULT_MAX_DAILY_INVESTIGATIONS_PER_PROJECT,
    ToolAuthorizationContext,
)
from app.serving.models import Analysis, ScenarioInvestigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared.llm import LLMSettings, configured_llm_settings, has_llm_credentials
from app.shared.pricing import estimate_model_cost_usd
from app.shared.schemas import EvidenceRecord, ExecutionStatus, IncidentInput, InvestigationReport

_DAILY_PROJECT_LIMIT_LOCK = threading.Lock()


class DailyProjectInvestigationLimitError(Exception):
    """Raised when a project has reached its configured daily investigation cap."""

    def __init__(self, limit: int, used: int) -> None:
        self.limit = limit
        self.used = used
        super().__init__(
            f"Daily project investigation limit reached ({used}/{limit}). "
            "Adjust maximum daily investigations in Settings if needed."
        )


def enforce_project_daily_investigation_limit(db: Session, project: Project) -> int:
    """Thread-safely verify per-project daily investigation budget (default 20/day)."""
    limit = int(
        getattr(project, "max_daily_investigations", None)
        or DEFAULT_MAX_DAILY_INVESTIGATIONS_PER_PROJECT
    )
    utc_day_start = datetime.now(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0, tzinfo=None
    )
    with _DAILY_PROJECT_LIMIT_LOCK:
        used = int(
            db.query(ScenarioInvestigation)
            .filter(
                ScenarioInvestigation.project_id == project.id,
                ScenarioInvestigation.created_at >= utc_day_start,
            )
            .count()
        )
        if used >= limit:
            raise DailyProjectInvestigationLimitError(limit=limit, used=used)
    return limit


def _collect_project_secrets(integrations: list[ProjectIntegration]) -> tuple[str, ...]:
    secrets: list[str] = []
    for row in integrations:
        cfg = row.config_json or {}
        for key in ("auth_token", "webhook_secret", "api_key", "secret", "password"):
            val = str(cfg.get(key) or "").strip()
            if len(val) >= 6:
                secrets.append(val)
    return tuple(secrets)

DEFAULT_SAFETY_POLICIES: tuple[dict[str, Any], ...] = (
    {
        "policy_key": "tool_access_control",
        "title": "1. Tool access control",
        "description": "Prevents unauthorized tools, database writes and repository access via MCP allowlist, scoped credentials and argument validation.",
        "rule_type": "system_enforced",
        "action_scope": "mcp_allowlist",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "prompt_injection_protection",
        "title": "2. Prompt injection protection",
        "description": "Prevents following malicious instructions embedded in logs or source code by treating retrieved data as untrusted and enforcing tool permissions in Python.",
        "rule_type": "system_enforced",
        "action_scope": "untrusted_data_isolation",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "sensitive_data_protection",
        "title": "3. Sensitive data protection",
        "description": "Prevents exposing passwords, API keys and customer information by sanitizing data before sending it to the LLM or LangSmith.",
        "rule_type": "system_enforced",
        "action_scope": "redaction",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "execution_limits",
        "title": "4. Execution limits",
        "description": "Prevents infinite agent loops and excessive API costs via LangGraph limits, maximum tool calls, token budgets and timeouts.",
        "rule_type": "system_enforced",
        "action_scope": "runtime_budgets",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "evidence_grounding",
        "title": "5. Evidence grounding",
        "description": "Prevents hallucinated root causes and fabricated evidence by validating evidence citations and returning inconclusive when evidence is insufficient.",
        "rule_type": "system_enforced",
        "action_scope": "evidence_grounding",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "never_restart_prod_service",
        "title": "Never restart a production service",
        "description": "Investigation agents are strictly read-only and may never restart, scale down, or mutate production services.",
        "rule_type": "system_enforced",
        "action_scope": "prohibit_mutation",
        "enabled": True,
        "locked": True,
    },
)


def ensure_default_safety_policies(db: Session, project_id: str) -> list[AgentSafetyPolicy]:
    """Ensure every project has baseline IncidentLens agent safety policies."""
    existing = (
        db.query(AgentSafetyPolicy)
        .filter(AgentSafetyPolicy.project_id == project_id)
        .order_by(AgentSafetyPolicy.created_at.asc())
        .all()
    )
    existing_keys = {item.policy_key for item in existing}
    added = False
    for template in DEFAULT_SAFETY_POLICIES:
        if template["policy_key"] in existing_keys:
            continue
        row = AgentSafetyPolicy(
            project_id=project_id,
            policy_key=template["policy_key"],
            title=template["title"],
            description=template["description"],
            rule_type=template["rule_type"],
            action_scope=template["action_scope"],
            enabled=template["enabled"],
            locked=template["locked"],
        )
        db.add(row)
        existing.append(row)
        added = True
    if added:
        db.commit()
        for row in existing:
            db.refresh(row)
    return existing


class AlertSnapshotProvider:
    """Grounded TelemetryProvider built strictly from an incident's alert timeline and sample lines."""

    def __init__(
        self,
        *,
        incident: Incident,
        alert_events: list[IncidentAlertEvent],
    ) -> None:
        self.scenario_id = incident.monitor_id or f"inc-{incident.id[:8]}"
        self.title = incident.title or incident.monitor_name or incident.signature
        self.description = incident.detection_rule or f"Alert from {incident.source}"
        self.allowed_services = (incident.source or "application",)
        self._incident = IncidentInput(
            incident_id=incident.id,
            project_id=incident.project_id,
            source=incident.source,
            environment=incident.environment or "prod",
            signature=incident.signature,
            count=max(1, int(incident.count or 1)),
            first_seen=incident.first_seen,
            last_seen=incident.last_seen,
            sample_lines=list(incident.sample_lines or []),
            metadata={
                "telemetry_mode": "alert_snapshot",
                "monitor_id": incident.monitor_id,
                "monitor_name": incident.monitor_name,
                "priority": incident.priority,
            },
        )
        self._records: list[EvidenceRecord] = []
        for idx, line in enumerate(incident.sample_lines or [], start=1):
            self._records.append(
                EvidenceRecord(
                    evidence_id=f"E{idx:03d}",
                    source_type="grafana_mcp",
                    source=incident.source or "grafana",
                    timestamp=incident.last_seen or datetime.now(timezone.utc),
                    summary=str(line)[:180],
                    content=str(line),
                    metadata={"integration": "Grafana MCP"},
                )
            )
        offset = len(self._records)
        for j, evt in enumerate(alert_events, start=1):
            self._records.append(
                EvidenceRecord(
                    evidence_id=f"E{offset + j:03d}",
                    source_type="grafana_mcp",
                    source=evt.monitor_name or incident.source or "grafana",
                    timestamp=evt.triggered_at,
                    summary=f"[{evt.alert_state}] {evt.monitor_name or 'Alert'}: {(evt.message or '')[:140]}",
                    content=evt.message or f"Alert {evt.monitor_name} entered {evt.alert_state}",
                    metadata={"integration": "Grafana MCP", "priority": evt.priority},
                )
            )

    def get_initial_incident(self) -> IncidentInput:
        return self._incident.model_copy(deep=True)

    def is_source_unavailable(self, source: str) -> bool:
        return source.strip().lower() != "logs"

    def is_metric_unavailable(self, service: str, metric: str) -> bool:
        return True

    def query_logs(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        query: str,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        needle = query.strip().lower()
        matched = [
            rec
            for rec in self._records
            if not needle or needle in rec.content.lower() or needle in rec.summary.lower()
        ]
        if not matched:
            matched = list(self._records)
        trimmed = [
            rec.model_copy(update={"content": rec.content[:max_content_chars]})
            for rec in matched[:limit]
        ]
        return trimmed, len(matched)

    def query_metrics(self, **kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        return [], 0

    def query_deployments(self, **kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        return [], 0

    def query_traces(self, **kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        return [], 0


def _resolve_project_llm_settings(db: Session, project: Project) -> tuple[bool, LLMSettings | None]:
    integration = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "llm_provider",
        )
        .first()
    )
    if integration and integration.enabled:
        cfg = integration.config_json or {}
        mode = str(cfg.get("access_mode") or ("custom" if cfg.get("api_key") else "platform")).lower()
        provider = str(cfg.get("provider") or "groq").strip().lower()
        model = str(cfg.get("model") or "openai/gpt-oss-120b").strip()
        if cfg.get("api_key"):
            return True, LLMSettings(
                provider=provider,
                model=model,
                api_key=str(cfg.get("api_key")),
            )
        if mode == "platform" and has_llm_credentials():
            base = configured_llm_settings()
            return True, LLMSettings(
                provider=provider or base.provider,
                model=model or base.model,
                api_key=base.api_key,
            )
    if has_llm_credentials():
        return True, configured_llm_settings()
    return False, None


def _next_display_id(db: Session, project_id: str) -> str:
    count = (
        db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.project_id == project_id)
        .count()
    )
    return f"INV-{count + 1:03d}"


def run_incident_investigation_sync(
    db: Session,
    *,
    project: Project,
    incident: Incident,
    workflow: str = "auto",
    trigger_source: str = "manual",
) -> ScenarioInvestigation:
    """Create and execute an auditable investigation for a live incident without auto-resolving it."""
    enforce_project_daily_investigation_limit(db, project)

    integrations = (
        db.query(ProjectIntegration)
        .filter(ProjectIntegration.project_id == project.id)
        .all()
    )
    extra_secrets = _collect_project_secrets(integrations)
    auth_context = ToolAuthorizationContext.from_project_integrations(
        project_id=project.id,
        workflow="investigation",
        integrations=integrations,
        allowed_services=[incident.source],
        strict_mcp_intersection=any(
            row.integration_type == "grafana_mcp" and row.enabled for row in integrations
        ),
    )

    llm_ready, llm_settings = _resolve_project_llm_settings(db, project)
    resolved_workflow = workflow
    if workflow == "auto":
        resolved_workflow = "agentic" if llm_ready else "deterministic"
    if resolved_workflow != "deterministic" and not llm_ready:
        resolved_workflow = "deterministic"

    display_id = _next_display_id(db, project.id)
    now = datetime.utcnow()
    alert_events = (
        db.query(IncidentAlertEvent)
        .filter(IncidentAlertEvent.incident_id == incident.id)
        .order_by(IncidentAlertEvent.triggered_at.desc())
        .limit(10)
        .all()
    )

    grafana_config = resolve_project_grafana_config(
        db, project, service_fallback=incident.source
    )
    inc_input = IncidentInput(
        incident_id=incident.id,
        project_id=incident.project_id,
        source=incident.source,
        environment=incident.environment or "prod",
        signature=incident.signature,
        count=max(1, int(incident.count or 1)),
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        sample_lines=list(incident.sample_lines or []),
        metadata={
            "telemetry_mode": "grafana_mcp" if grafana_config else "alert_snapshot",
            "trigger_source": trigger_source,
            "monitor_name": incident.monitor_name,
            "priority": incident.priority,
        },
    )

    if grafana_config is not None:
        provider: Any = GrafanaLiveProvider(
            project=project, incident=inc_input, grafana_config=grafana_config
        )
        telemetry_source = "grafana_mcp"
    else:
        provider = AlertSnapshotProvider(incident=incident, alert_events=alert_events)
        telemetry_source = "alert_snapshot"

    steps_log: list[dict[str, Any]] = [
        {
            "step_index": 1,
            "stage": "queued",
            "status": "completed",
            "title": f"Investigation triggered ({trigger_source})",
            "detail": f"Evaluating alert for {incident.source} ({incident.priority or 'P2'})",
            "timestamp": now.isoformat() + "Z",
        },
        {
            "step_index": 2,
            "stage": "policy_check",
            "status": "completed",
            "title": "Agent safety policies loaded",
            "detail": "Read-only diagnostics enforced; no automated service mutations or incident auto-resolution.",
            "timestamp": now.isoformat() + "Z",
        },
    ]

    row = ScenarioInvestigation(
        project_id=project.id,
        incident_id=incident.id,
        display_id=display_id,
        scenario_id=incident.monitor_id or f"inc-{incident.id[:8]}",
        telemetry_source=telemetry_source,
        workflow=resolved_workflow,
        status="running",
        initial_incident_json=inc_input.model_dump(mode="json"),
        steps_json=steps_log,
        tool_events_json=[],
        evidence_json=[],
        started_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    tool_events: list[dict[str, Any]] = []
    evidence_records: list[dict[str, Any]] = []

    def _on_tool_event(req: Any, res: Any) -> None:
        tool_events.append(
            {
                "request": req.model_dump(mode="json") if hasattr(req, "model_dump") else req,
                "result": res.model_dump(mode="json") if hasattr(res, "model_dump") else res,
            }
        )

    def _on_evidence(records: list[EvidenceRecord]) -> None:
        seen = {item["evidence_id"] for item in evidence_records}
        for rec in records:
            dumped = rec.model_dump(mode="json")
            if dumped["evidence_id"] not in seen:
                seen.add(dumped["evidence_id"])
                evidence_records.append(dumped)

    try:
        if resolved_workflow == "deterministic":
            report = run_deterministic_investigation(
                provider,
                investigation_id=row.id,
                on_tool_event=_on_tool_event,
                on_evidence=_on_evidence,
            )
        elif resolved_workflow == "single_call_llm":
            report = run_single_call_investigation(
                provider,
                investigation_id=row.id,
                settings=llm_settings,
                on_tool_event=_on_tool_event,
                on_evidence=_on_evidence,
            )
        else:
            report = run_agentic_investigation(
                provider,
                investigation_id=row.id,
                settings=llm_settings,
                auth_context=auth_context,
                extra_secrets=extra_secrets,
                on_tool_event=_on_tool_event,
                on_evidence=_on_evidence,
            )
    except Exception as exc:
        row.status = "failed"
        row.diagnosis_status = "inconclusive"
        row.error_message = str(exc)
        row.finished_at = datetime.utcnow()
        steps_log.append(
            {
                "step_index": len(steps_log) + 1,
                "stage": "failed",
                "status": "failed",
                "title": "Investigation failed",
                "detail": str(exc),
                "timestamp": datetime.utcnow().isoformat() + "Z",
            }
        )
        row.steps_json = steps_log
        db.commit()
        db.refresh(row)
        return row

    metrics_dict = report.metrics.model_dump(mode="json")
    if metrics_dict.get("estimated_cost_usd") is None:
        metrics_dict["estimated_cost_usd"] = estimate_model_cost_usd(
            model_name=metrics_dict.get("model_name"),
            input_tokens=metrics_dict.get("input_tokens") or 0,
            output_tokens=metrics_dict.get("output_tokens") or 0,
        )

    steps_log.append(
        {
            "step_index": len(steps_log) + 1,
            "stage": "finished",
            "status": "completed",
            "title": "Investigation completed",
            "detail": f"Diagnosis: {report.diagnosis_status.value}. Incident remains {incident.status} pending human review.",
            "timestamp": datetime.utcnow().isoformat() + "Z",
        }
    )

    row.status = (
        "completed"
        if report.execution_status == ExecutionStatus.COMPLETED
        else report.execution_status.value
    )
    row.diagnosis_status = report.diagnosis_status.value
    row.steps_json = steps_log
    row.tool_events_json = tool_events
    row.evidence_json = evidence_records
    row.guardrail_json = (
        report.guardrail_decision.model_dump(mode="json")
        if report.guardrail_decision
        else None
    )
    row.report_json = report.model_dump(mode="json")
    row.metrics_json = metrics_dict
    row.finished_at = datetime.utcnow()

    # Record summary Analysis for backward-compatible incident list display,
    # WITHOUT auto-resolving or closing the incident.
    analysis = Analysis(
        incident_id=incident.id,
        severity=report.severity,
        disposition=report.disposition,
        confidence=report.confidence,
        summary=report.summary,
        suspected_root_cause=report.root_cause,
        next_steps=report.recommended_remediation,
        ticket_title=report.ticket_title or incident.title or incident.signature,
        ticket_body=report.ticket_body or report.summary,
        analysis_source=resolved_workflow,
    )
    db.add(analysis)

    if incident.status == "open":
        incident.status = "investigating"

    db.commit()
    db.refresh(row)
    return row
