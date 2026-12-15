from typing import Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import Session

from app.api.routes_auth import get_current_project
from app.control.maintenance import cleanup_project_data
from app.control.models import Project
from app.data.models import Incident, IncidentAlertEvent
from app.serving.live_incident_runner import (
    DailyProjectInvestigationLimitError,
    run_incident_investigation_sync,
)
from app.serving.models import Analysis, ScenarioInvestigation
from app.shared.database import get_db

router = APIRouter()

ALLOWED_LIFECYCLE_STATUSES = ("open", "investigating", "resolved", "mitigated", "closed", "ignored")


class IncidentStatusUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved", "mitigated", "closed", "ignored"]


class ManualIncidentInvestigateRequest(BaseModel):
    workflow: Literal["auto", "deterministic", "single_call_llm", "agentic"] = "auto"


@router.delete("/incidents")
def clear_project_incident_data(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Clear incident-processing data for the authenticated project."""
    try:
        deleted = cleanup_project_data(db, project.id)
    except Exception as exc:
        db.rollback()
        raise HTTPException(
            status_code=500, detail="Failed to clear project incident data"
        ) from exc
    return {"status": "cleared", "project_id": project.id, "deleted": deleted}


def _incident_to_dict(
    inc: Incident,
    analysis: Optional[Analysis],
    *,
    latest_inv: Optional[ScenarioInvestigation] = None,
) -> dict:
    """Shared serializer used by list and detail endpoints."""
    result = {
        "id": inc.id,
        "display_id": f"INC-{inc.id[:8].upper()}",
        "source": inc.source,
        "environment": inc.environment,
        "signature": inc.signature,
        "title": inc.title or inc.monitor_name or inc.signature,
        "priority": inc.priority,
        "monitor_id": inc.monitor_id,
        "monitor_name": inc.monitor_name,
        "detection_rule": inc.detection_rule,
        "first_seen": inc.first_seen.isoformat(),
        "last_seen": inc.last_seen.isoformat(),
        "count": inc.count,
        "status": inc.status,
        "sample_lines": inc.sample_lines,
        "root_cause_incident_id": inc.root_cause_incident_id,
        "cause_explanation": inc.cause_explanation,
        "linked_prs": list(inc.linked_prs_json or []),
    }

    if latest_inv is not None:
        result["latest_investigation"] = {
            "investigation_id": latest_inv.id,
            "display_id": latest_inv.display_id or latest_inv.id,
            "status": latest_inv.status,
            "diagnosis_status": latest_inv.diagnosis_status,
            "root_cause": (latest_inv.report_json or {}).get("root_cause"),
            "linked_pr": latest_inv.linked_pr_json,
            "created_at": latest_inv.created_at.isoformat() if latest_inv.created_at else None,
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

    return result


@router.get("/incidents")
def list_incidents(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=50),
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """List incidents with optional filters."""
    query = db.query(Incident).filter(Incident.project_id == project.id)

    if status:
        status = status.strip().lower()
        query = query.filter(func.lower(Incident.status) == status)

    if page_size not in {5, 10, 20, 50}:
        raise HTTPException(status_code=422, detail="Invalid page size")

    if severity or search:
        latest_analysis = db.query(
            Analysis.incident_id,
            Analysis.id.label("analysis_id"),
            func.row_number()
            .over(
                partition_by=Analysis.incident_id, order_by=Analysis.created_at.desc()
            )
            .label("rn"),
        ).subquery()

        query = query.outerjoin(
            latest_analysis,
            and_(
                Incident.id == latest_analysis.c.incident_id,
                latest_analysis.c.rn == 1,
            ),
        ).outerjoin(Analysis, Analysis.id == latest_analysis.c.analysis_id)

        if severity:
            severities = {
                value.strip().lower() for value in severity.split(",") if value.strip()
            }
            invalid = severities - {"low", "medium", "high", "critical"}
            if invalid:
                raise HTTPException(status_code=422, detail="Invalid severity filter")
            fallback_severity = case(
                (Incident.count >= 10, "critical"),
                (Incident.count >= 5, "high"),
                (Incident.count >= 2, "medium"),
                else_="low",
            )
            effective_severity = func.lower(
                func.coalesce(Analysis.severity, fallback_severity)
            )
            query = query.filter(effective_severity.in_(severities))

        if search and search.strip():
            search_term = search.strip().lower()
            query = query.filter(
                or_(
                    func.lower(Incident.source).contains(search_term),
                    func.lower(Incident.signature).contains(search_term),
                    func.lower(func.coalesce(Analysis.ticket_title, "")).contains(
                        search_term
                    ),
                    func.lower(func.coalesce(Analysis.summary, "")).contains(
                        search_term
                    ),
                )
            )

    total = query.count()
    total_pages = (total + page_size - 1) // page_size
    incidents = (
        query.order_by(Incident.last_seen.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )

    result = []
    for inc in incidents:
        analysis = (
            db.query(Analysis)
            .filter(Analysis.incident_id == inc.id)
            .order_by(Analysis.created_at.desc())
            .first()
        )
        latest_inv = (
            db.query(ScenarioInvestigation)
            .filter(ScenarioInvestigation.incident_id == inc.id)
            .order_by(ScenarioInvestigation.created_at.desc())
            .first()
        )
        result.append(_incident_to_dict(inc, analysis, latest_inv=latest_inv))

    return {
        "items": result,
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Get single incident by ID."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )

    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    analysis = (
        db.query(Analysis)
        .filter(Analysis.incident_id == incident_id)
        .order_by(Analysis.created_at.desc())
        .first()
    )

    investigations = (
        db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.incident_id == incident_id)
        .order_by(ScenarioInvestigation.created_at.desc())
        .all()
    )
    alert_events = (
        db.query(IncidentAlertEvent)
        .filter(IncidentAlertEvent.incident_id == incident_id)
        .order_by(IncidentAlertEvent.triggered_at.desc())
        .all()
    )

    result = _incident_to_dict(
        incident,
        analysis,
        latest_inv=investigations[0] if investigations else None,
    )
    result["lifecycle_transitions"] = list(ALLOWED_LIFECYCLE_STATUSES)
    result["alert_timeline"] = [
        {
            "id": evt.id,
            "source_system": evt.source_system,
            "monitor_id": evt.monitor_id,
            "monitor_name": evt.monitor_name,
            "alert_state": evt.alert_state,
            "priority": evt.priority,
            "message": evt.message,
            "triggered_at": evt.triggered_at.isoformat() if evt.triggered_at else None,
        }
        for evt in alert_events
    ]
    result["investigations"] = [
        {
            "investigation_id": inv.id,
            "display_id": inv.display_id or inv.id,
            "workflow": inv.workflow,
            "status": inv.status,
            "diagnosis_status": inv.diagnosis_status,
            "root_cause": (inv.report_json or {}).get("root_cause"),
            "summary": (inv.report_json or {}).get("summary"),
            "linked_pr": inv.linked_pr_json,
            "human_feedback": inv.human_feedback,
            "latency_ms": (inv.metrics_json or {}).get("latency_ms"),
            "total_tokens": (inv.metrics_json or {}).get("total_tokens"),
            "estimated_cost_usd": (inv.metrics_json or {}).get("estimated_cost_usd"),
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
            "finished_at": inv.finished_at.isoformat() if inv.finished_at else None,
        }
        for inv in investigations
    ]

    linked_prs = list(incident.linked_prs_json or [])
    seen_pr_nums = {pr.get("pr_number") for pr in linked_prs if isinstance(pr, dict)}
    for inv in investigations:
        if isinstance(inv.linked_pr_json, dict):
            pr_num = inv.linked_pr_json.get("pr_number")
            if pr_num not in seen_pr_nums:
                linked_prs.append({**inv.linked_pr_json, "investigation_id": inv.id})
                seen_pr_nums.add(pr_num)
    result["linked_prs"] = linked_prs

    if incident.root_cause_incident_id:
        cause = (
            db.query(Incident)
            .filter(
                Incident.id == incident.root_cause_incident_id,
                Incident.project_id == project.id,
            )
            .first()
        )
        if cause:
            cause_analysis = (
                db.query(Analysis)
                .filter(Analysis.incident_id == cause.id)
                .order_by(Analysis.created_at.desc())
                .first()
            )
            result["root_cause_incident"] = {
                "id": cause.id,
                "signature": cause.signature,
                "first_seen": cause.first_seen.isoformat(),
                "ticket_title": cause_analysis.ticket_title if cause_analysis else None,
                "severity": cause_analysis.severity if cause_analysis else None,
            }

    return result


@router.post("/incidents/{incident_id}/resolve")
def resolve_incident(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Mark incident as resolved."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )

    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.status = "resolved"
    db.commit()
    return {"status": "resolved"}


@router.post("/incidents/{incident_id}/close")
def close_incident(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Mark incident as closed."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )

    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.status = "closed"
    db.commit()
    return {"status": "closed"}


@router.post("/incidents/{incident_id}/ignore")
def ignore_incident(
    incident_id: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Mark incident as ignored."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )

    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.status = "ignored"
    db.commit()
    return {"status": "ignored"}


@router.post("/incidents/{incident_id}/status")
def update_incident_status(
    incident_id: str,
    body: IncidentStatusUpdate,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Explicit human lifecycle transition for an incident."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    incident.status = body.status
    db.commit()
    return {"id": incident.id, "status": incident.status}


@router.post("/incidents/{incident_id}/investigate")
def trigger_manual_investigation(
    incident_id: str,
    body: ManualIncidentInvestigateRequest = ManualIncidentInvestigateRequest(),
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Manually trigger an investigation for an incident without auto-resolving it."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    try:
        row = run_incident_investigation_sync(
            db,
            project=project,
            incident=incident,
            workflow=body.workflow,
            trigger_source="manual",
        )
    except DailyProjectInvestigationLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return {
        "investigation_id": row.id,
        "display_id": row.display_id or row.id,
        "incident_id": incident.id,
        "incident_status": incident.status,
        "status": row.status,
        "diagnosis_status": row.diagnosis_status,
    }
