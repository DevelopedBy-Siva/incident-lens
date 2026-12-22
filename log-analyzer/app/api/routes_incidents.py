from datetime import datetime, timezone
import os
from typing import Any, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import and_, case, func, or_
from sqlalchemy.orm import Session

from app.api.routes_auth import get_current_project
from app.api.routes_investigations import metrics_with_cost_estimate
from app.control.maintenance import cleanup_project_data
from app.control.models import Project, ProjectIntegration
from app.data.alert_normalization import (
    canonical_telemetry_service,
    normalize_alert_metadata,
    parse_utc_timestamp,
    safe_grafana_link,
    utc_now,
)
from app.data.models import Incident, IncidentAlertEvent
from app.serving.investigation_queue import (
    QueueNotConfiguredError,
    QueuePublishError,
)
from app.serving.live_incident_runner import (
    DailyProjectInvestigationLimitError,
    enqueue_incident_investigation,
)
from app.serving.models import Analysis, ScenarioInvestigation
from app.shared.database import get_db

router = APIRouter()

ALLOWED_LIFECYCLE_STATUSES = ("open", "investigating", "resolved", "mitigated", "closed", "ignored")
ACTIVE_INVESTIGATION_STATUSES = ("queued", "running")


def _incident_status_for_display(status: str | None, investigation_status: str | None) -> str:
    """Show investigating only while an associated investigation is active."""
    normalized = str(status or "open").strip().lower()
    if normalized in {"open", "investigating"}:
        active_status = str(investigation_status or "").strip().lower()
        return "investigating" if active_status in ACTIVE_INVESTIGATION_STATUSES else "open"
    return normalized


def _iso_utc(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def _alertname_from_tags(tags: Any) -> str | None:
    if isinstance(tags, dict):
        return str(tags.get("alertname") or "").strip() or None
    if isinstance(tags, list):
        for tag in tags:
            text = str(tag)
            if text.startswith("alertname:"):
                return text[len("alertname:"):].strip() or None
    return None


def _event_alert(raw_payload: Any, event: IncidentAlertEvent) -> dict[str, Any]:
    if not isinstance(raw_payload, dict):
        return {}
    alerts = raw_payload.get("alerts")
    if not isinstance(alerts, list):
        return raw_payload if "labels" in raw_payload else {}
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        labels = alert.get("labels") or {}
        if event.monitor_name and labels.get("alertname") == event.monitor_name:
            return alert
    return next((item for item in alerts if isinstance(item, dict)), {})


def _event_normalized(event: IncidentAlertEvent) -> dict[str, Any]:
    if isinstance(event.normalized_json, dict):
        return dict(event.normalized_json)
    raw_payload = event.raw_payload_json if isinstance(event.raw_payload_json, dict) else {}
    alert = _event_alert(raw_payload, event)
    return normalize_alert_metadata(
        raw_payload,
        alert,
        provider=event.source_system or "grafana",
        integration_service=None,
        received_at=event.received_at or event.triggered_at or utc_now(),
    )


def _display_alert_state(value: Any) -> str | None:
    raw = str(value or "").strip()
    return {"Alert": "Firing", "Recovered": "Resolved", "Warn": "Warning"}.get(raw, raw or None)


class IncidentStatusUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved", "mitigated", "closed", "ignored"]


class ManualIncidentInvestigateRequest(BaseModel):
    workflow: Literal["deterministic", "single_call_llm", "agentic"] = "agentic"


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
    alert_event_count: Optional[int] = None,
) -> dict:
    """Shared serializer used by list and detail endpoints."""
    title = _alertname_from_tags(inc.auto_tags) or inc.title or inc.monitor_name or inc.signature
    result = {
        "id": inc.id,
        "display_id": f"INC-{inc.id[:8].upper()}",
        "source": canonical_telemetry_service(inc.source),
        "environment": inc.environment,
        "signature": inc.signature,
        "title": title,
        "priority": inc.priority,
        "monitor_id": inc.monitor_id,
        "monitor_name": inc.monitor_name,
        "detection_rule": inc.detection_rule,
        "first_seen": _iso_utc(inc.first_seen),
        "last_seen": _iso_utc(inc.last_seen),
        "count": inc.count,
        "alert_event_count": alert_event_count,
        "status": _incident_status_for_display(
            inc.status,
            latest_inv.status if latest_inv is not None else None,
        ),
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
            "created_at": _iso_utc(latest_inv.created_at),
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
        active_investigation = (
            db.query(ScenarioInvestigation.id)
            .filter(
                ScenarioInvestigation.incident_id == Incident.id,
                func.lower(ScenarioInvestigation.status).in_(ACTIVE_INVESTIGATION_STATUSES),
            )
            .exists()
        )
        raw_status = func.lower(Incident.status)
        effective_status = case(
            (
                and_(raw_status.in_(("open", "investigating")), active_investigation),
                "investigating",
            ),
            (raw_status.in_(("open", "investigating")), "open"),
            else_=raw_status,
        )
        query = query.filter(effective_status == status)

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
    incident_ids = [inc.id for inc in incidents]
    event_counts = {}
    if incident_ids:
        event_counts = {
            incident_id: count
            for incident_id, count in (
                db.query(IncidentAlertEvent.incident_id, func.count(IncidentAlertEvent.id))
                .filter(IncidentAlertEvent.incident_id.in_(incident_ids))
                .group_by(IncidentAlertEvent.incident_id)
                .all()
            )
        }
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
        result.append(
            _incident_to_dict(
                inc,
                analysis,
                latest_inv=latest_inv,
                alert_event_count=event_counts.get(inc.id, 0),
            )
        )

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
        .all()
    )
    alert_events.sort(
        key=lambda evt: (parse_utc_timestamp(evt.received_at or evt.triggered_at) or utc_now()).timestamp(),
        reverse=True,
    )
    integration = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    integration_config = integration.config_json or {} if integration else {}
    internal_grafana_url = str(
        integration_config.get("grafana_url") or integration_config.get("mcp_endpoint") or ""
    ).strip() or None
    public_grafana_url = os.getenv("GRAFANA_PUBLIC_URL", "http://localhost:3001").strip()

    result = _incident_to_dict(
        incident,
        analysis,
        latest_inv=investigations[0] if investigations else None,
    )
    result["lifecycle_transitions"] = list(ALLOWED_LIFECYCLE_STATUSES)
    timeline: list[dict[str, Any]] = []
    for evt in alert_events:
        normalized = _event_normalized(evt)
        raw_payload = evt.raw_payload_json if isinstance(evt.raw_payload_json, dict) else {}
        raw_alert = _event_alert(raw_payload, evt)
        source_link = safe_grafana_link(
            normalized.get("generator_url"),
            internal_url=internal_grafana_url,
            public_url=public_grafana_url,
        )
        dashboard_link = safe_grafana_link(
            normalized.get("dashboard_url"),
            internal_url=internal_grafana_url,
            public_url=public_grafana_url,
        )
        panel_link = safe_grafana_link(
            normalized.get("panel_url"),
            internal_url=internal_grafana_url,
            public_url=public_grafana_url,
        )
        event_received_at = evt.received_at or parse_utc_timestamp(normalized.get("received_at"))
        event_ends_at = parse_utc_timestamp(normalized.get("ends_at"))
        if event_ends_at and event_ends_at.year <= 1:
            event_ends_at = None
        timeline.append(
            {
                "id": evt.id,
                "provider": normalized.get("provider") or evt.source_system,
                "source_system": evt.source_system,
                "monitor_id": evt.monitor_id,
                "alert_name": normalized.get("alert_name") or evt.monitor_name,
                "monitor_name": normalized.get("alert_name") or evt.monitor_name,
                "service": normalized.get("telemetry_service") or canonical_telemetry_service(incident.source),
                "telemetry_service": normalized.get("telemetry_service") or canonical_telemetry_service(incident.source),
                "application_operation": normalized.get("application_operation"),
                "alert_service_label": normalized.get("alert_service_label") or normalized.get("service"),
                "folder": normalized.get("folder"),
                "alert_state": _display_alert_state(normalized.get("state") or evt.alert_state),
                "priority": evt.priority,
                "severity": normalized.get("severity"),
                "summary": normalized.get("summary") or evt.message,
                "description": normalized.get("description"),
                "condition": normalized.get("condition"),
                "metric_name": normalized.get("metric_name"),
                "metric_unit": normalized.get("metric_unit"),
                "metric_ref": normalized.get("metric_ref"),
                "observed_value": normalized.get("observed_value"),
                "comparator": normalized.get("comparator"),
                "threshold": normalized.get("threshold"),
                "triggered_at": _iso_utc(evt.triggered_at),
                "starts_at": _iso_utc(
                    parse_utc_timestamp(raw_alert.get("startsAt"))
                    or parse_utc_timestamp(raw_payload.get("triggered_at"))
                ),
                "ends_at": _iso_utc(event_ends_at),
                "received_at": _iso_utc(event_received_at),
                "fingerprint": normalized.get("fingerprint"),
                "generator_url": source_link,
                "dashboard_url": dashboard_link,
                "panel_url": panel_link,
                "message": normalized.get("summary") or normalized.get("description") or evt.message,
                "raw_alert": raw_alert,
                "raw_payload": raw_payload,
            }
        )
    result["alert_timeline"] = timeline
    result["alert_event_count"] = len(timeline)
    latest_alert = timeline[0] if timeline else None
    if latest_alert:
        result["telemetry_service"] = latest_alert.get("telemetry_service")
        result["application_operation"] = latest_alert.get("application_operation")
        result["alert_service_label"] = latest_alert.get("alert_service_label")
    latest_metric_event = next(
        (item for item in timeline if item.get("observed_value") is not None),
        latest_alert,
    )
    first_firing_alert = next(
        (
            item
            for item in reversed(timeline)
            if str(item.get("alert_state") or "").lower() in {"firing", "alert"}
        ),
        None,
    )
    if first_firing_alert:
        result["firing_metric"] = {
            "name": first_firing_alert.get("metric_name"),
            "unit": first_firing_alert.get("metric_unit"),
            "value": first_firing_alert.get("observed_value"),
            "comparator": first_firing_alert.get("comparator"),
            "threshold": first_firing_alert.get("threshold"),
            "received_at": first_firing_alert.get("received_at"),
        }
    if latest_alert:
        result["title"] = latest_alert.get("alert_name") or result["title"]
        result["monitor_name"] = latest_alert.get("alert_name") or result.get("monitor_name")
        result["alert_provider"] = latest_alert.get("provider")
        result["alert_state"] = latest_alert.get("alert_state")
        result["folder"] = latest_alert.get("folder")
        result["alert_summary"] = latest_alert.get("summary")
        result["description"] = latest_alert.get("description")
        result["detection_rule"] = result.get("detection_rule") or latest_alert.get("condition")
    if latest_metric_event:
        result["latest_metric"] = {
            "name": latest_metric_event.get("metric_name"),
            "unit": latest_metric_event.get("metric_unit"),
            "ref": latest_metric_event.get("metric_ref"),
            "value": latest_metric_event.get("observed_value"),
            "comparator": latest_metric_event.get("comparator"),
            "threshold": latest_metric_event.get("threshold"),
            "received_at": latest_metric_event.get("received_at"),
        }
    result["investigations"] = []
    for inv in investigations:
        inv_metrics = metrics_with_cost_estimate(inv, db) or {}
        result["investigations"].append(
            {
                "investigation_id": inv.id,
                "display_id": inv.display_id or inv.id,
                "workflow": inv.workflow,
                "status": inv.status,
                "diagnosis_status": inv.diagnosis_status,
                "root_cause": (inv.report_json or {}).get("root_cause"),
                "summary": (inv.report_json or {}).get("summary"),
                "error_message": inv.error_message,
                "linked_pr": inv.linked_pr_json,
                "human_feedback": inv.human_feedback,
                "latency_ms": inv_metrics.get("latency_ms"),
                "total_tokens": inv_metrics.get("total_tokens"),
                "estimated_cost_usd": inv_metrics.get("estimated_cost_usd"),
                "created_at": _iso_utc(inv.created_at),
                "finished_at": _iso_utc(inv.finished_at),
            }
        )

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
                "first_seen": _iso_utc(cause.first_seen),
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


@router.post("/incidents/{incident_id}/investigate", status_code=status.HTTP_202_ACCEPTED)
def trigger_manual_investigation(
    incident_id: str,
    body: ManualIncidentInvestigateRequest = ManualIncidentInvestigateRequest(),
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Queue an incident investigation on AWS SQS without blocking FastAPI or auto-resolving it."""
    incident = (
        db.query(Incident)
        .filter(Incident.id == incident_id, Incident.project_id == project.id)
        .first()
    )
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    try:
        row, message_id = enqueue_incident_investigation(
            db,
            project=project,
            incident=incident,
            workflow=body.workflow,
            trigger_source="manual",
        )
    except QueueNotConfiguredError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except QueuePublishError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except DailyProjectInvestigationLimitError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return {
        "investigation_id": row.id,
        "display_id": row.display_id or row.id,
        "incident_id": incident.id,
        "incident_status": incident.status,
        "workflow": row.workflow,
        "status": row.status,
        "diagnosis_status": row.diagnosis_status,
        "queue_message_id": message_id,
        "created_at": _iso_utc(row.created_at),
    }
