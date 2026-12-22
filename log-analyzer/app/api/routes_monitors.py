"""API routes for observability monitor sync (Grafana default), alert webhooks, and enforced safety policies."""

from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timezone
from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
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
from app.data.alert_normalization import as_utc, canonical_telemetry_service, normalize_alert_metadata, parse_utc_timestamp, utc_now
from app.data.models import AlertMonitor, Incident, IncidentAlertEvent
from app.serving.live_incident_runner import ensure_default_safety_policies
from app.shared.database import get_db

router = APIRouter()


class SyncMonitorsRequest(BaseModel):
    folder_uid: Optional[str] = None
    create_incidents_for_alerting: bool = True


class AlertWebhookPayload(BaseModel):
    model_config = ConfigDict(extra="allow")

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
    environment: Optional[str] = None
    tags: list[str] | str = Field(default_factory=list)
    labels: dict[str, Any] = Field(default_factory=dict)
    query: Optional[str] = None
    detection_rule: Optional[str] = None
    body: Optional[str] = None
    message: Optional[str] = None
    triggered_at: Optional[str] = None
    receiver: Optional[str] = None
    alerts: list[dict[str, Any]] = Field(default_factory=list)
    commonLabels: dict[str, Any] = Field(default_factory=dict)
    commonAnnotations: dict[str, Any] = Field(default_factory=dict)
    groupLabels: dict[str, Any] = Field(default_factory=dict)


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


def _latest_alert_event(db: Session, incident_id: str) -> IncidentAlertEvent | None:
    return (
        db.query(IncidentAlertEvent)
        .filter(IncidentAlertEvent.incident_id == incident_id)
        .order_by(IncidentAlertEvent.received_at.desc(), IncidentAlertEvent.triggered_at.desc())
        .first()
    )


def _split_legacy_alert_episode(
    db: Session,
    *,
    incident: Incident,
    episode_started_at: datetime,
    monitor_id: str,
    monitor_id_aliases: tuple[str, ...],
    signature: str,
) -> Incident:
    """Fork one episode from a legacy incident that already contains several starts.

    Existing incident and investigation history stays attached to its original row.
    Matching alert events move to the new episode so one notification belongs to
    exactly one incident and retains its original identity and payload.
    """
    episode_events = (
        db.query(IncidentAlertEvent)
        .filter(
            IncidentAlertEvent.project_id == incident.project_id,
            IncidentAlertEvent.incident_id == incident.id,
            IncidentAlertEvent.monitor_id.in_(monitor_id_aliases),
            IncidentAlertEvent.triggered_at == episode_started_at,
        )
        .order_by(IncidentAlertEvent.received_at.asc())
        .all()
    )
    if not episode_events:
        return incident
    episode_event_ids = [event.id for event in episode_events]
    retained_events = (
        db.query(IncidentAlertEvent)
        .filter(
            IncidentAlertEvent.project_id == incident.project_id,
            IncidentAlertEvent.incident_id == incident.id,
            ~IncidentAlertEvent.id.in_(episode_event_ids),
        )
        .all()
    )
    firing_events = [event for event in episode_events if event.alert_state != "Recovered"]
    last_seen = max(
        (as_utc(event.received_at, event.triggered_at) for event in episode_events),
        default=episode_started_at,
    )
    messages = list(dict.fromkeys(event.message for event in reversed(episode_events) if event.message))[:5]
    fork = Incident(
        project_id=incident.project_id,
        source=incident.source,
        environment=incident.environment,
        signature=signature,
        title=incident.title,
        priority=incident.priority,
        monitor_id=monitor_id,
        monitor_name=incident.monitor_name,
        detection_rule=incident.detection_rule,
        first_seen=episode_started_at,
        last_seen=last_seen,
        count=max(1, len(firing_events)),
        sample_lines=messages or list(incident.sample_lines or [])[:1],
        status="open",
        auto_tags=list(incident.auto_tags or []),
    )
    db.add(fork)
    db.flush()
    for event in episode_events:
        event.incident_id = fork.id
    if retained_events:
        incident.first_seen = min(as_utc(event.triggered_at, event.received_at) for event in retained_events)
        incident.last_seen = max(as_utc(event.received_at, event.triggered_at) for event in retained_events)
        incident.count = sum(1 for event in retained_events if event.alert_state != "Recovered")
        incident.sample_lines = list(dict.fromkeys(
            event.message for event in reversed(retained_events) if event.message
        ))[:5]
    db.flush()
    return fork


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
    episode_started_at: datetime | None = None,
    monitor_id_aliases: tuple[str, ...] = (),
    received_at: datetime | None = None,
    normalized_metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    triggered_at = as_utc(triggered_at)
    received_at = as_utc(received_at, triggered_at)
    signature = f"alert:{monitor_id}" if monitor_id else f"alert:{monitor_name[:60]}"
    identity_aliases = tuple(dict.fromkeys((monitor_id, *monitor_id_aliases)))
    signature_aliases = tuple(f"alert:{identity}" for identity in identity_aliases if identity)
    delivery_id = str((normalized_metadata or {}).get("delivery_id") or "").strip()
    if delivery_id:
        # Only provider-issued delivery IDs identify a transport retry. Similar
        # payloads can be legitimate repeat notifications and remain separate.
        prior_events = (
            db.query(IncidentAlertEvent)
            .filter(
                IncidentAlertEvent.project_id == project.id,
                IncidentAlertEvent.source_system == source_system,
            )
            .all()
        )
        for event in prior_events:
            stored = event.normalized_json if isinstance(event.normalized_json, dict) else {}
            same_alert = (
                event.monitor_id == monitor_id
                or (
                    (normalized_metadata or {}).get("fingerprint")
                    and stored.get("fingerprint") == (normalized_metadata or {}).get("fingerprint")
                )
            )
            if same_alert and str(stored.get("delivery_id") or "").strip() == delivery_id:
                return {
                    "incident_id": event.incident_id,
                    "created": False,
                    "alert_state": event.alert_state,
                    "manual_action_required": True,
                    "investigation_id": None,
                    "duplicate_delivery": True,
                }
    candidates = (
        db.query(Incident)
        .filter(
            Incident.project_id == project.id,
            Incident.signature.in_(signature_aliases or (signature,)),
        )
        .order_by(Incident.last_seen.desc())
        .all()
    )
    incident = None
    if episode_started_at is not None:
        possible_episode_events = (
            db.query(IncidentAlertEvent, Incident)
            .join(Incident, Incident.id == IncidentAlertEvent.incident_id)
            .filter(
                IncidentAlertEvent.project_id == project.id,
                IncidentAlertEvent.monitor_id.in_(identity_aliases or (monitor_id,)),
                IncidentAlertEvent.triggered_at == episode_started_at,
                Incident.signature.in_(signature_aliases or (signature,)),
            )
            .order_by(Incident.last_seen.desc())
            .all()
        )
        expected_fingerprint = str((normalized_metadata or {}).get("fingerprint") or "").strip()
        expected_service = canonical_telemetry_service(
            (normalized_metadata or {}).get("telemetry_service")
            or (normalized_metadata or {}).get("service") or service
        ).strip().lower()
        exact_episode_events = []
        for event, candidate in possible_episode_events:
            stored = event.normalized_json if isinstance(event.normalized_json, dict) else {}
            stored_fingerprint = str(stored.get("fingerprint") or "").strip()
            stored_service = canonical_telemetry_service(
                stored.get("telemetry_service") or stored.get("service") or candidate.source
            ).strip().lower()
            # Legacy identifiers were based on alert name/rule UID. Use those
            # aliases only when their stored fingerprint/service still identify
            # this exact Grafana alert instance.
            if expected_fingerprint and stored_fingerprint and stored_fingerprint != expected_fingerprint:
                continue
            if expected_service and stored_service and stored_service != expected_service:
                continue
            exact_episode_events.append((event, candidate))
        exact_incidents = [candidate for _event, candidate in exact_episode_events]
        incident = next(
            (candidate for candidate in exact_incidents
             if as_utc(candidate.first_seen) == episode_started_at),
            None,
        )
        if incident is None and exact_incidents:
            # Older ingestion versions attached multiple Grafana starts to one
            # incident. Fork this episode on replay while preserving old history.
            incident = _split_legacy_alert_episode(
                db, incident=exact_incidents[0], episode_started_at=episode_started_at,
                monitor_id=monitor_id, monitor_id_aliases=identity_aliases,
                signature=signature,
            )

    if incident is None:
        active_candidates = []
        for candidate in candidates:
            if candidate.status not in {"open", "investigating", "mitigated"}:
                continue
            latest_event = _latest_alert_event(db, candidate.id)
            latest_state = latest_event.alert_state if latest_event else None
            if latest_state != "Recovered":
                active_candidates.append(candidate)
        # For alerts without a provider start timestamp, retain the prior
        # active-episode dedupe behavior based on the most recent alert state.
        if episode_started_at is None and active_candidates:
            incident = active_candidates[0]
        # An unmatched recovery is ambiguous. Never append it to another episode.

    created = False
    if incident is None:
        if alert_state == "Recovered":
            return {
                "incident_id": None,
                "created": False,
                "alert_state": alert_state,
                "manual_action_required": True,
                "investigation_id": None,
            }
        incident = Incident(
            project_id=project.id,
            source=canonical_telemetry_service(service),
            environment=environment or "unknown",
            signature=signature,
            title=monitor_name,
            priority=priority,
            monitor_id=monitor_id,
            monitor_name=monitor_name,
            detection_rule=detection_rule,
            first_seen=triggered_at,
            last_seen=max(triggered_at, received_at),
            count=1,
            sample_lines=[message] if message else [f"[{alert_state}] {monitor_name}"],
            status="open",
            auto_tags=tags,
        )
        db.add(incident)
        db.flush()
        created = True
    else:
        incident.last_seen = max(as_utc(incident.last_seen), triggered_at, received_at)
        if alert_state != "Recovered":
            incident.count = int(incident.count or 0) + 1
        if monitor_name:
            incident.title = monitor_name
            incident.monitor_name = monitor_name
        if service:
            incident.source = canonical_telemetry_service(service)
        if priority:
            incident.priority = priority
        if detection_rule:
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
        received_at=received_at,
        normalized_json=normalized_metadata,
    )
    db.add(alert_event)
    db.commit()
    db.refresh(incident)

    return {
        "incident_id": incident.id,
        "created": created,
        "alert_state": alert_state,
        "manual_action_required": True,
        "investigation_id": None,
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

    now = utc_now()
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
                    environment=(
                        _tag_value(list(mon.tags_json or []), "environment")
                        or _tag_value(list(mon.tags_json or []), "env")
                        or "unknown"
                    ),
                    detection_rule=mon.query,
                    message=mon.message or f"Monitor {mon.name} is in {mon.overall_state} state",
                    tags=list(mon.tags_json or []),
                    raw_payload={"source": f"{provider}_sync", "monitor_id": mon.external_monitor_id},
                    triggered_at=now,
                    received_at=now,
                    normalized_metadata={
                        "provider": provider,
                        "alert_name": mon.name,
                        "service": mon.service or "application",
                        "severity": mon.priority,
                        "state": mon.overall_state,
                        "summary": mon.message,
                        "condition": mon.query,
                        "starts_at": now.isoformat(),
                        "received_at": now.isoformat(),
                    },
                )
                if result["created"]:
                    incidents_triggered += 1

    return {
        "provider": provider,
        "synced_count": len(synced),
        "incidents_triggered": incidents_triggered,
        "monitors": [_serialize_monitor(m) for m in synced],
    }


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
    if integration and not str(configured_secret or "").strip():
        integration_config = dict(integration.config_json or {})
        configured_secret = f"whsec_{secrets.token_urlsafe(32)}"
        integration_config["webhook_secret"] = configured_secret
        integration.config_json = integration_config
        db.commit()
    if configured_secret:
        presented = (x_webhook_secret or secret or "").strip()
        if not presented or not hmac.compare_digest(str(configured_secret), presented):
            raise HTTPException(status_code=401, detail="Invalid webhook secret")

    notification = payload.model_dump(mode="json")
    raw_alerts = payload.alerts or [{}]
    received_at = utc_now()
    integration_service = (integration.config_json or {}).get("service") if integration else None
    normalized_results: list[dict[str, Any]] = []

    for alert in raw_alerts:
        if not isinstance(alert, dict):
            alert = {}
        metadata = normalize_alert_metadata(
            notification,
            alert,
            provider=provider,
            integration_service=integration_service,
            received_at=received_at,
        )
        labels = metadata.get("labels") or {}
        alert_name = str(metadata["alert_name"])
        rule_uid = (
            alert.get("ruleUid")
            or labels.get("__rule_uid__")
            or notification.get("ruleUid")
            or notification.get("monitor_id")
        )
        if not rule_uid and len(raw_alerts) == 1:
            rule_uid = notification.get("id")
        monitor_id_aliases = tuple(
            str(value).strip()
            for value in (rule_uid, metadata.get("fingerprint"), alert_name)
            if value is not None and str(value).strip()
        )
        monitor_id = str(metadata.get("fingerprint") or rule_uid or alert_name or "manual-alert")
        alert_state = str(metadata["state"])
        priority = normalize_priority(metadata.get("severity"))
        service = str(metadata.get("telemetry_service") or metadata.get("service") or "application")
        tags = _parse_tags(payload.tags, labels)
        message = (
            metadata.get("summary")
            or metadata.get("description")
            or f"{alert_state}: {alert_name}"
        )
        episode_started_at = (
            parse_utc_timestamp(metadata.get("starts_at"))
            or parse_utc_timestamp(alert.get("startsAt"))
            or parse_utc_timestamp(notification.get("triggered_at"))
        )
        started_at = episode_started_at or received_at
        result = _ingest_monitor_alert(
            db,
            project=project,
            source_system=provider,
            monitor_id=monitor_id,
            monitor_name=alert_name,
            alert_state=alert_state,
            priority=priority,
            service=service,
            environment=str(
                labels.get("environment")
                or labels.get("env")
                or payload.environment
                or _tag_value(tags, "environment")
                or _tag_value(tags, "env")
                or "unknown"
            ),
            detection_rule=metadata.get("condition") or payload.detection_rule or payload.query,
            message=message,
            tags=tags,
            raw_payload=notification,
            triggered_at=started_at,
            episode_started_at=episode_started_at,
            monitor_id_aliases=monitor_id_aliases,
            received_at=received_at,
            normalized_metadata=metadata,
        )
        normalized_results.append(
            {
                **result,
                "title": alert_name,
                "service": service,
                "priority": priority,
                "alert_state": alert_state,
            }
        )

    if len(normalized_results) == 1:
        return {"status": "accepted", "provider": provider, **normalized_results[0]}
    return {
        "status": "accepted",
        "provider": provider,
        "alerts": normalized_results,
        "incident_ids": [item["incident_id"] for item in normalized_results if item["incident_id"]],
    }


@router.get("/safety-policies")
def list_safety_policies(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Return baseline enforced agent safety policies (read-only)."""
    policies = ensure_default_safety_policies(db, project.id)
    return {"policies": [_serialize_policy(p) for p in policies]}
