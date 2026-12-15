"""API routes for observability monitor sync (Grafana default), alert webhooks, and enforced safety policies."""

from __future__ import annotations

import hmac
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.routes_auth import get_current_project
from app.control.models import (
    AgentSafetyPolicy,
    Project,
    ProjectIntegration,
)
from app.data.ingestion.grafana_connector import GrafanaAlertConnector, normalize_priority
from app.data.ingestion.log_source import (
    LogSourceAuthenticationError,
    LogSourceError,
)
from app.data.models import AlertMonitor, Incident, IncidentAlertEvent
from app.serving.live_incident_runner import (
    DailyProjectInvestigationLimitError,
    ensure_default_safety_policies,
    run_incident_investigation_sync,
)
from app.shared.database import get_db

router = APIRouter()


class SyncMonitorsRequest(BaseModel):
    folder_uid: Optional[str] = None
    create_incidents_for_alerting: bool = True


class MonitorPreferencePayload(BaseModel):
    auto_investigate: bool


class AlertWebhookPayload(BaseModel):
    id: Optional[str | int] = None
    monitor_id: Optional[str | int] = None
    ruleUid: Optional[str] = None
    title: Optional[str] = None
    monitor_name: Optional[str] = None
    alert_transition: Optional[str] = None
    alert_state: Optional[str] = None
    state: Optional[str] = None
    status: Optional[str] = None
    priority: Optional[str | int] = None
    service: Optional[str] = None
    environment: Optional[str] = "prod"
    tags: list[str] | str = Field(default_factory=list)
    labels: dict[str, Any] = Field(default_factory=dict)
    query: Optional[str] = None
    detection_rule: Optional[str] = None
    body: Optional[str] = None
    message: Optional[str] = None
    triggered_at: Optional[str] = None


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _serialize_monitor(row: AlertMonitor) -> dict[str, Any]:
    return {
        "id": row.id,
        "provider": row.provider,
        "external_monitor_id": row.external_monitor_id,
        "name": row.name,
        "monitor_type": row.monitor_type,
        "query": row.query,
        "priority": row.priority or "P2",
        "overall_state": row.overall_state,
        "service": row.service or "application",
        "tags": list(row.tags_json or []),
        "group_states": dict(row.group_states_json or {}),
        "auto_investigate": bool(row.auto_investigate),
        "message": row.message,
        "last_synced_at": _iso_utc(row.last_synced_at),
    }


def _serialize_policy(row: AgentSafetyPolicy) -> dict[str, Any]:
    return {
        "id": row.id,
        "policy_key": row.policy_key,
        "title": row.title,
        "description": row.description,
        "rule_type": row.rule_type,
        "action_scope": row.action_scope,
        "enabled": bool(row.enabled),
        "locked": bool(row.locked),
        "created_at": _iso_utc(row.created_at),
    }


def _parse_tags(raw_tags: list[str] | str, labels: dict[str, Any]) -> list[str]:
    tags = (
        [t.strip() for t in raw_tags.split(",") if t.strip()]
        if isinstance(raw_tags, str)
        else [str(t).strip() for t in raw_tags if str(t).strip()]
    )
    for k, v in (labels or {}).items():
        tag = f"{k}:{v}"
        if tag not in tags:
            tags.append(tag)
    return tags


def _tag_value(tags: list[str], name: str) -> str | None:
    prefix = f"{name}:"
    for t in tags:
        if t.startswith(prefix):
            return t[len(prefix) :]
    return None


def _normalize_alert_state(raw_state: str | None) -> str:
    val = (raw_state or "Alert").strip().lower()
    if val in {"firing", "triggered", "alert", "alerting", "error", "critical"}:
        return "Alert"
    if val in {"warn", "warning", "pending"}:
        return "Warn"
    if val in {"resolved", "recovered", "ok"}:
        return "Recovered"
    if val in {"no data", "nodata", "no_data"}:
        return "No Data"
    return raw_state.strip() if raw_state else "Alert"


def _project_observability_config(db: Session, project_id: str) -> tuple[str, ProjectIntegration | None]:
    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project_id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    provider = str((row.config_json or {}).get("provider") or "grafana") if row else "grafana"
    return provider, row


def _ingest_monitor_alert(
    db: Session,
    *,
    project: Project,
    source_system: str,
    monitor_id: str,
    monitor_name: str,
    alert_state: str,
    priority: str,
    service: str,
    environment: str,
    detection_rule: str | None,
    message: str,
    tags: list[str],
    raw_payload: dict[str, Any],
    triggered_at: datetime,
) -> dict[str, Any]:
    signature = f"alert:{monitor_id}" if monitor_id else f"alert:{monitor_name[:60]}"
    incident = (
        db.query(Incident)
        .filter(
            Incident.project_id == project.id,
            Incident.signature == signature,
            Incident.status.in_(["open", "investigating", "mitigated"]),
        )
        .order_by(Incident.last_seen.desc())
        .first()
    )

    created = False
    if incident is None:
        if alert_state == "Recovered":
            return {
                "incident_id": None,
                "created": False,
                "alert_state": alert_state,
                "auto_investigated": False,
                "investigation_id": None,
            }
        incident = Incident(
            project_id=project.id,
            source=service or "application",
            environment=environment or "prod",
            signature=signature,
            title=monitor_name,
            priority=priority,
            monitor_id=monitor_id,
            monitor_name=monitor_name,
            detection_rule=detection_rule,
            first_seen=triggered_at,
            last_seen=triggered_at,
            count=1,
            sample_lines=[message] if message else [f"[{alert_state}] {monitor_name}"],
            status="open",
            auto_tags=tags,
        )
        db.add(incident)
        db.flush()
        created = True
    else:
        incident.last_seen = max(incident.last_seen or triggered_at, triggered_at)
        incident.count = int(incident.count or 0) + 1
        if monitor_name and not incident.title:
            incident.title = monitor_name
        if priority:
            incident.priority = priority
        if detection_rule and not incident.detection_rule:
            incident.detection_rule = detection_rule
        existing_lines = list(incident.sample_lines or [])
        if message and message not in existing_lines:
            incident.sample_lines = ([message] + existing_lines)[:5]

    alert_event = IncidentAlertEvent(
        incident_id=incident.id,
        project_id=project.id,
        source_system=source_system,
        monitor_id=monitor_id,
        monitor_name=monitor_name,
        alert_state=alert_state,
        priority=priority,
        message=message,
        raw_payload_json=raw_payload,
        triggered_at=triggered_at,
    )
    db.add(alert_event)
    db.commit()
    db.refresh(incident)

    auto_investigated = False
    investigation_id = None

    if alert_state in {"Alert", "Warn"}:
        mon = (
            db.query(AlertMonitor)
            .filter(
                AlertMonitor.project_id == project.id,
                AlertMonitor.external_monitor_id == str(monitor_id),
            )
            .first()
        )
        if mon and mon.auto_investigate:
            try:
                inv = run_incident_investigation_sync(
                    db,
                    project=project,
                    incident=incident,
                    workflow="auto",
                    trigger_source=f"monitor:{mon.name}",
                )
                auto_investigated = True
                investigation_id = inv.id
            except DailyProjectInvestigationLimitError:
                auto_investigated = False
                investigation_id = None

    return {
        "incident_id": incident.id,
        "created": created,
        "alert_state": alert_state,
        "auto_investigated": auto_investigated,
        "investigation_id": investigation_id,
    }


@router.get("/monitors")
def list_monitors(
    service: Optional[str] = None,
    state: Optional[str] = None,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    query = db.query(AlertMonitor).filter(AlertMonitor.project_id == project.id)
    if service and service.strip():
        query = query.filter(AlertMonitor.service == service.strip())
    if state and state.strip():
        query = query.filter(AlertMonitor.overall_state == state.strip())

    monitors = query.order_by(AlertMonitor.last_synced_at.desc()).all()
    provider, row = _project_observability_config(db, project.id)
    cfg = row.config_json if row else {}
    connected = bool(row and row.enabled and (cfg.get("grafana_url") or cfg.get("mcp_endpoint")) and cfg.get("auth_token"))
    return {
        "monitors": [_serialize_monitor(m) for m in monitors],
        "provider": provider,
        "observability_connected": connected,
    }


@router.post("/monitors/sync")
def sync_monitors(
    body: SyncMonitorsRequest = SyncMonitorsRequest(),
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Fetch monitors/alert rules from the project's configured observability provider (Grafana by default)."""
    provider, row = _project_observability_config(db, project.id)
    cfg = row.config_json if row else {}
    grafana_url = str(cfg.get("grafana_url") or cfg.get("mcp_endpoint") or "").strip()
    auth_token = str(cfg.get("auth_token") or "").strip()

    if not row or not row.enabled or not grafana_url or not auth_token:
        raise HTTPException(
            status_code=422,
            detail="Connect Grafana MCP in Integrations before syncing alert rules.",
        )

    try:
        with GrafanaAlertConnector(grafana_url=grafana_url, auth_token=auth_token) as connector:
            remote_monitors = connector.list_monitors(folder_uid=body.folder_uid)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except LogSourceAuthenticationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LogSourceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    now = datetime.utcnow()
    synced: list[AlertMonitor] = []
    incidents_triggered = 0

    for item in remote_monitors:
        ext_id = item["external_monitor_id"]
        mon = (
            db.query(AlertMonitor)
            .filter(
                AlertMonitor.project_id == project.id,
                AlertMonitor.external_monitor_id == ext_id,
            )
            .first()
        )
        if mon is None:
            mon = AlertMonitor(
                project_id=project.id,
                provider=provider,
                external_monitor_id=ext_id,
                name=item["name"],
                monitor_type=item["monitor_type"],
                query=item["query"],
                priority=item["priority"],
                overall_state=item["overall_state"],
                service=item["service"],
                tags_json=item["tags"],
                group_states_json=item["group_states"],
                message=item["message"],
                last_synced_at=now,
            )
            db.add(mon)
        else:
            mon.provider = provider
            mon.name = item["name"]
            mon.monitor_type = item["monitor_type"]
            mon.query = item["query"]
            mon.priority = item["priority"]
            mon.overall_state = item["overall_state"]
            mon.service = item["service"]
            mon.tags_json = item["tags"]
            mon.group_states_json = item["group_states"]
            mon.message = item["message"]
            mon.last_synced_at = now
        synced.append(mon)

    db.commit()
    for mon in synced:
        db.refresh(mon)

    if body.create_incidents_for_alerting:
        for mon in synced:
            if mon.overall_state in {"Alert", "Warn"}:
                result = _ingest_monitor_alert(
                    db,
                    project=project,
                    source_system=provider,
                    monitor_id=mon.external_monitor_id,
                    monitor_name=mon.name,
                    alert_state=mon.overall_state,
                    priority=mon.priority or "P2",
                    service=mon.service or "application",
                    environment="prod",
                    detection_rule=mon.query,
                    message=mon.message or f"Monitor {mon.name} is in {mon.overall_state} state",
                    tags=list(mon.tags_json or []),
                    raw_payload={"source": f"{provider}_sync", "monitor_id": mon.external_monitor_id},
                    triggered_at=now,
                )
                if result["created"]:
                    incidents_triggered += 1

    return {
        "provider": provider,
        "synced_count": len(synced),
        "incidents_triggered": incidents_triggered,
        "monitors": [_serialize_monitor(m) for m in synced],
    }


@router.patch("/monitors/{monitor_id}")
def update_monitor_preference(
    monitor_id: str,
    body: MonitorPreferencePayload,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Toggle per-monitor auto-investigation preference."""
    mon = (
        db.query(AlertMonitor)
        .filter(
            AlertMonitor.id == monitor_id,
            AlertMonitor.project_id == project.id,
        )
        .first()
    )
    if not mon:
        raise HTTPException(status_code=404, detail="Monitor not found")
    mon.auto_investigate = body.auto_investigate
    db.commit()
    db.refresh(mon)
    return {"monitor": _serialize_monitor(mon)}


@router.post("/webhooks/grafana/{project_id}")
@router.post("/webhooks/alerts/{project_id}")
def receive_alert_webhook(
    project_id: str,
    payload: AlertWebhookPayload,
    x_webhook_secret: Optional[str] = Header(default=None),
    secret: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Consume incoming alert webhook notifications for a project."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    provider, integration = _project_observability_config(db, project.id)
    configured_secret = (
        (integration.config_json or {}).get("webhook_secret") if integration else None
    )
    if configured_secret:
        presented = (x_webhook_secret or secret or "").strip()
        if not presented or not hmac.compare_digest(str(configured_secret), presented):
            raise HTTPException(status_code=401, detail="Invalid webhook secret")

    tags = _parse_tags(payload.tags, payload.labels)
    monitor_id = str(payload.monitor_id or payload.ruleUid or payload.id or "manual-alert")
    monitor_name = payload.monitor_name or payload.title or f"Alert {monitor_id}"
    alert_state = _normalize_alert_state(
        payload.alert_transition or payload.alert_state or payload.state or payload.status
    )
    raw_pri = payload.priority or payload.labels.get("priority") or payload.labels.get("severity") or _tag_value(tags, "priority")
    priority = normalize_priority(raw_pri)
    service = (
        payload.service
        or payload.labels.get("service")
        or _tag_value(tags, "service")
        or (integration.config_json or {}).get("service") if integration else None
        or "application"
    )
    message = payload.message or payload.body or f"[{alert_state}] {monitor_name}"
    triggered_at = datetime.utcnow()
    if payload.triggered_at:
        try:
            triggered_at = datetime.fromisoformat(
                payload.triggered_at.replace("Z", "+00:00")
            ).replace(tzinfo=None)
        except ValueError:
            triggered_at = datetime.utcnow()

    result = _ingest_monitor_alert(
        db,
        project=project,
        source_system=provider,
        monitor_id=monitor_id,
        monitor_name=monitor_name,
        alert_state=alert_state,
        priority=priority,
        service=str(service),
        environment=payload.environment or payload.labels.get("env") or _tag_value(tags, "env") or "prod",
        detection_rule=payload.detection_rule or payload.query,
        message=message,
        tags=tags,
        raw_payload=payload.model_dump(mode="json"),
        triggered_at=triggered_at,
    )
    return {"status": "accepted", "provider": provider, **result}


@router.get("/safety-policies")
def list_safety_policies(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Return baseline enforced agent safety policies (read-only)."""
    policies = ensure_default_safety_policies(db, project.id)
    return {"policies": [_serialize_policy(p) for p in policies]}
