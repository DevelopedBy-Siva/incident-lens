"""
app/api/routes_investigation.py

New endpoints for IncidentLens agent visibility:

  GET  /api/incidents/{id}/evidence      — evidence bundle used for this incident
  GET  /api/incidents/{id}/actions       — action log + verifier outcome
  GET  /api/incidents/{id}/investigation — full InvestigationRun audit trail
Register in app/main.py:
    from app.api import routes_investigation
    app.include_router(routes_investigation.router, prefix="/api", tags=["investigation"])
"""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Any, Literal, Optional

from app.control.models import Project, ProjectIntegration
from app.data.models import Incident
from app.serving.live_incident_runner import (
    DailyProjectInvestigationLimitError,
    _collect_project_secrets,
    _resolve_project_llm_settings,
    enforce_project_daily_investigation_limit,
)
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.models import Analysis, ScenarioInvestigation
from app.serving.remediation import RemediationPatch, run_remediation_workflow
from app.shared.database import get_db
from app.shared.llm import configured_llm_settings, has_llm_credentials
from app.shared.schemas import IncidentInput
from app.api.routes_auth import get_current_project


def _iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()

router = APIRouter()


@router.post("/incidents/{incident_id}/analyze")
def analyze_existing_incident(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Run an incident through the deterministic investigation pipeline on demand."""
    incident = _get_incident_or_404(incident_id, project.id, db)

    try:
        from app.serving.orchestrator import analyze_incident

        existing = (
            db.query(Analysis)
            .filter(Analysis.incident_id == incident_id)
            .order_by(Analysis.created_at.desc())
            .first()
        )
        analysis = analyze_incident(
            incident,
            project=project,
            force=bool(existing and not str(existing.summary or "").strip()),
        )
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Analysis did not complete: {exc}",
        ) from exc
    return {
        "incident_id": incident.id,
        "analysis": {
            "severity": analysis.severity,
            "disposition": analysis.disposition,
            "confidence": analysis.confidence,
            "summary": analysis.summary,
            "suspected_root_cause": analysis.suspected_root_cause,
            "next_steps": analysis.next_steps,
            "ticket_title": analysis.ticket_title,
            "ticket_body": analysis.ticket_body,
            "analysis_source": analysis.analysis_source,
        },
    }


class LiveInvestigateRequest(BaseModel):
    workflow: Literal["deterministic", "single_call_llm", "agentic"] = "deterministic"


@router.post("/live/incidents/{incident_id}/investigate", status_code=202)
def investigate_live_incident(
    incident_id: str,
    body: LiveInvestigateRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Run an authenticated live investigation using the project's configured observability provider (Grafana by default)."""
    from app.serving.evidence_provider import (
        resolve_project_grafana_config,
    )
    from app.serving.scenario_runner import (
        InvestigationRejectedError,
        get_investigation_manager,
    )

    incident = _get_incident_or_404(incident_id, project.id, db)
    duplicate = (
        db.query(ScenarioInvestigation)
        .filter(
            ScenarioInvestigation.project_id == project.id,
            ScenarioInvestigation.incident_id == incident.id,
            ScenarioInvestigation.workflow == body.workflow,
            ScenarioInvestigation.status.in_(("queued", "running")),
        )
        .order_by(ScenarioInvestigation.created_at.desc())
        .first()
    )
    if duplicate is not None:
        return {
            "investigation_id": duplicate.id,
            "incident_id": incident.id,
            "telemetry_mode": "live_grafana_loki",
            "workflow": duplicate.workflow,
            "status": duplicate.status,
            "created_at": _iso_utc(duplicate.created_at),
        }
    try:
        enforce_project_daily_investigation_limit(db, project)
    except DailyProjectInvestigationLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc

    grafana_config = resolve_project_grafana_config(
        db, project, service_fallback=incident.source
    )
    if grafana_config is None:
        raise HTTPException(
            status_code=422,
            detail="Configure project observability integration (Grafana MCP) in Integrations before running a live investigation.",
        )

    llm_ready, project_llm_settings = _resolve_project_llm_settings(db, project)
    if body.workflow != "deterministic" and not llm_ready:
        selected_provider = project_llm_settings.provider if project_llm_settings else "llm"
        raise HTTPException(
            status_code=503,
            detail=f"LLM credentials ({selected_provider}) are not configured in Settings or environment.",
        )

    integrations = (
        db.query(ProjectIntegration)
        .filter(ProjectIntegration.project_id == project.id)
        .all()
    )
    grafana_integration = next(
        (item for item in integrations if item.integration_type == "grafana_mcp" and item.enabled),
        None,
    )
    grafana_settings = dict(grafana_integration.config_json or {}) if grafana_integration else {}
    service_scope = grafana_settings.get("service_scope") or grafana_settings.get("authorized_services") or grafana_settings.get("service") or [incident.source]
    if isinstance(service_scope, str):
        service_scope = [value.strip() for value in service_scope.split(",") if value.strip()]
    authorized_services = {str(value).strip() for value in service_scope if str(value).strip()}
    if incident.source not in authorized_services:
        raise HTTPException(
            status_code=403,
            detail=f"Affected service {incident.source!r} is outside the project's authorized Grafana service scope.",
        )
    inc_input = IncidentInput(
        incident_id=incident.id,
        project_id=incident.project_id,
        source=incident.source,
        environment=incident.environment or "unknown",
        signature=incident.signature,
        count=int(incident.count or 1),
        first_seen=incident.first_seen,
        last_seen=incident.last_seen,
        sample_lines=list(incident.sample_lines or []),
        metadata={"telemetry_mode": "live_grafana_loki"},
    )
    try:
        row = get_investigation_manager().submit_live_investigation(
            db,
            incident=inc_input,
            project_id=project.id,
            workflow=body.workflow,
        )
    except InvestigationRejectedError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return {
        "investigation_id": row.id,
        "incident_id": incident.id,
        "telemetry_mode": "live_grafana_loki",
        "workflow": row.workflow,
        "status": row.status,
        "created_at": _iso_utc(row.created_at),
    }


class RemediateInvestigationRequest(BaseModel):
    repository: str = Field(..., min_length=3, max_length=200)
    base_branch: str = "main"
    base_sha: str = Field(..., min_length=4, max_length=80)
    title: str = ""
    summary: str = ""
    changed_files: dict[str, str] = Field(default_factory=dict)
    test_command: list[str] = Field(default_factory=list)


@router.post("/investigations/{investigation_id}/remediate")
def remediate_investigation(
    investigation_id: str,
    body: RemediateInvestigationRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Validate and optionally create a draft PR for an evidence-supported investigation."""
    inv = (
        db.query(ScenarioInvestigation)
        .filter(
            ScenarioInvestigation.id == investigation_id,
            ScenarioInvestigation.project_id == project.id,
        )
        .first()
    )
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation not found")

    incident = (
        db.query(Incident)
        .filter(Incident.id == inv.incident_id, Incident.project_id == project.id)
        .first()
        if inv.incident_id
        else None
    )
    patch = RemediationPatch(
        repository=body.repository,
        base_branch=body.base_branch,
        base_sha=body.base_sha,
        title=body.title,
        summary=body.summary,
        changed_files=body.changed_files,
        test_command=body.test_command,
    )
    return run_remediation_workflow(
        db,
        project=project,
        investigation=inv,
        patch=patch,
        incident=incident,
    )


# ---------------------------------------------------------------------------
# /incidents/{id}/evidence
# ---------------------------------------------------------------------------


@router.get("/incidents/{incident_id}/evidence")
def get_evidence(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """
    Returns the evidence bundle snapshot used during investigation.
    Falls back to building it live if no InvestigationRun exists yet.
    """
    incident = _get_incident_or_404(incident_id, project.id, db)

    # Try to return stored snapshot from InvestigationRun
    try:
        from app.serving.models import InvestigationRun

        run = (
            db.query(InvestigationRun)
            .filter(InvestigationRun.incident_id == incident_id)
            .order_by(InvestigationRun.started_at.desc())
            .first()
        )
        if run and run.evidence_snapshot:
            return {
                "incident_id": incident_id,
                "source": "investigation_run",
                "gathered_at": _iso_utc(run.started_at),
                "evidence_samples": run.evidence_samples,
                "evidence_related_count": run.evidence_related_count,
                "snapshot": run.evidence_snapshot,
                "tool_calls": run.tool_calls or [],
                "iterations": run.iterations,
                "fallback_used": run.fallback_used,
            }
    except Exception:
        pass

    # Live build
    from app.serving.evidence import build_serving_evidence

    evidence = build_serving_evidence(incident, project)

    return {
        "incident_id": incident_id,
        "source": "live",
        "gathered_at": _iso_utc(evidence.gathered_at),
        "evidence_samples": len(evidence.sample_lines),
        "evidence_related_count": len(evidence.related_incidents),
        "snapshot": evidence.as_prompt_context(),
        "tool_calls": [],
        "iterations": 0,
        "fallback_used": False,
        "sample_lines": evidence.sample_lines,
        "related_incidents": [
            {
                "id": r.id,
                "source": r.source,
                "signature": r.signature,
                "count": r.count,
                "severity": r.severity,
                "disposition": r.disposition,
                "first_seen": _iso_utc(r.first_seen),
            }
            for r in evidence.related_incidents
        ],
        "root_cause": (
            {
                "incident_id": evidence.root_cause_id,
                "signature": evidence.root_cause_signature,
                "explanation": evidence.root_cause_explanation,
            }
            if evidence.root_cause_id
            else None
        ),
    }


# ---------------------------------------------------------------------------
# /incidents/{id}/actions
# ---------------------------------------------------------------------------


@router.get("/incidents/{incident_id}/actions")
def get_actions(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """
    Returns the action log for this incident — what the agent did and why,
    plus the verifier outcome.
    """
    _get_incident_or_404(incident_id, project.id, db)

    try:
        from app.serving.models import ActionLog

        logs = (
            db.query(ActionLog)
            .filter(ActionLog.incident_id == incident_id)
            .order_by(ActionLog.actioned_at.desc())
            .all()
        )
        return {
            "incident_id": incident_id,
            "action_count": len(logs),
            "actions": [
                {
                    "id": log.id,
                    "actioned_at": _iso_utc(log.actioned_at),
                    "requested_actions": getattr(log, "requested_actions", None) or [],
                    "allowed_actions": getattr(log, "allowed_actions", None) or [],
                    "blocked_actions": getattr(log, "blocked_actions", None) or [],
                    "actions_taken": log.actions_taken or [],
                    "disposition": log.disposition,
                    "severity": log.severity,
                    "confidence": log.confidence,
                    "policy_reason": getattr(log, "policy_reason", None),
                    "policy_tags": log.policy_tags or [],
                    "outcome": log.outcome,
                    "resolved_at": (
                        _iso_utc(log.resolved_at)
                    ),
                }
                for log in logs
            ],
        }
    except Exception as e:
        return {
            "incident_id": incident_id,
            "action_count": 0,
            "actions": [],
            "note": f"ActionLog table not yet migrated: {e}",
        }


# ---------------------------------------------------------------------------
# /incidents/{id}/investigation  — full audit trail
# ---------------------------------------------------------------------------


@router.get("/incidents/{incident_id}/investigation")
def get_investigation(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """
    Full InvestigationRun audit trail — the complete "why did the agent do this?"
    record including evidence, tool calls, policy decision, actions, and verifier result.
    """
    incident = _get_incident_or_404(incident_id, project.id, db)

    # Fetch latest analysis
    analysis = (
        db.query(Analysis)
        .filter(Analysis.incident_id == incident_id)
        .order_by(Analysis.created_at.desc())
        .first()
    )

    result = {
        "incident_id": incident_id,
        "signature": incident.signature,
        "status": incident.status,
        "count": incident.count,
    }

    if analysis:
        result["analysis"] = {
            "severity": analysis.severity,
            "disposition": analysis.disposition,
            "confidence": analysis.confidence,
            "summary": analysis.summary,
            "suspected_root_cause": analysis.suspected_root_cause,
            "next_steps": analysis.next_steps,
            "ticket_title": analysis.ticket_title,
            "ticket_body": analysis.ticket_body,
            "analysis_source": analysis.analysis_source,
        }

    try:
        from app.serving.models import InvestigationRun, ActionLog

        run = (
            db.query(InvestigationRun)
            .filter(InvestigationRun.incident_id == incident_id)
            .order_by(InvestigationRun.started_at.desc())
            .first()
        )
        if run:
            result["investigation"] = {
                "started_at": _iso_utc(run.started_at),
                "finished_at": _iso_utc(run.finished_at),
                "evidence": {
                    "samples": run.evidence_samples,
                    "related_incidents": run.evidence_related_count,
                },
                "agent": {
                    "iterations": run.iterations,
                    "tool_calls": run.tool_calls or [],
                    "fallback_used": run.fallback_used,
                    "analysis_source": run.analysis_source,
                },
                "policy": {
                    "allowed": run.policy_allowed,
                    "reason": run.policy_reason,
                    "tags": run.policy_tags or [],
                    "effective_disposition": run.effective_disposition,
                },
                "actions": run.actions_taken or [],
                "verifier": {
                    "outcome": run.verifier_outcome,
                    "checked_at": (
                        _iso_utc(run.verifier_checked_at)
                    ),
                },
                "result": {
                    "severity": run.final_severity,
                    "disposition": run.final_disposition,
                    "confidence": run.final_confidence,
                    "summary": run.final_summary,
                },
            }
        else:
            result["investigation"] = None

        action_logs = (
            db.query(ActionLog)
            .filter(ActionLog.incident_id == incident_id)
            .order_by(ActionLog.actioned_at.desc())
            .limit(5)
            .all()
        )
        result["action_log"] = [
            {
                "actioned_at": _iso_utc(al.actioned_at),
                "requested_actions": getattr(al, "requested_actions", None) or [],
                "allowed_actions": getattr(al, "allowed_actions", None) or [],
                "blocked_actions": getattr(al, "blocked_actions", None) or [],
                "actions_taken": al.actions_taken or [],
                "outcome": al.outcome,
                "policy_reason": getattr(al, "policy_reason", None),
                "policy_tags": al.policy_tags or [],
            }
            for al in action_logs
        ]

    except Exception as e:
        result["investigation"] = None
        result["action_log"] = []
        result["note"] = f"InvestigationRun table not yet migrated: {e}"

    return result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _get_incident_or_404(incident_id: str, project_id: str, db: Session) -> Incident:
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project_id)
        .first()
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident
