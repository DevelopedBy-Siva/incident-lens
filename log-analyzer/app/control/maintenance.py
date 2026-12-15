"""Control-plane maintenance commands for incident-processing data."""

import logging

from app.control.models import (
    AgentSafetyPolicy,
    InvestigationRule,
    Project,
    ProjectIntegration,
)
from app.data.models import AlertMonitor, Incident, IncidentAlertEvent
from app.serving.models import ActionLog, Analysis, InvestigationRun, ScenarioInvestigation
from app.shared.database import SessionLocal

logger = logging.getLogger(__name__)


def cleanup_all_data():
    """Empty incident-processing tables used for demos and local reset flows."""
    db = SessionLocal()

    try:
        db.query(ActionLog).delete()
        db.query(InvestigationRun).delete()
        db.query(Analysis).delete()
        db.query(Incident).delete()

        db.commit()
        logger.info("All incident-processing data deleted")

    except Exception as e:
        db.rollback()
        logger.error("Cleanup failed: %s", e)

    finally:
        db.close()


def cleanup_project_data(db, project_id: str) -> dict[str, int]:
    """Delete incident-processing records owned by one project."""
    incident_ids = db.query(Incident.id).filter(Incident.project_id == project_id)
    counts = {
        "action_logs": db.query(ActionLog)
        .filter(ActionLog.project_id == project_id)
        .delete(synchronize_session=False),
        "investigation_runs": db.query(InvestigationRun)
        .filter(InvestigationRun.project_id == project_id)
        .delete(synchronize_session=False),
        "scenario_investigations": db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.project_id == project_id)
        .delete(synchronize_session=False),
        "incident_alert_events": db.query(IncidentAlertEvent)
        .filter(IncidentAlertEvent.project_id == project_id)
        .delete(synchronize_session=False),
        "analyses": db.query(Analysis)
        .filter(Analysis.incident_id.in_(incident_ids))
        .delete(synchronize_session=False),
        "incidents": db.query(Incident)
        .filter(Incident.project_id == project_id)
        .delete(synchronize_session=False),
    }
    db.commit()
    return counts


def delete_project(db, project_id: str) -> dict[str, int]:
    """Delete a project and all owned database records."""
    project = db.query(Project).filter(Project.id == project_id).first()
    if project is None:
        raise LookupError("Project not found")

    incident_ids = db.query(Incident.id).filter(Incident.project_id == project_id)
    counts = {
        "action_logs": db.query(ActionLog)
        .filter(ActionLog.project_id == project_id)
        .delete(synchronize_session=False),
        "investigation_runs": db.query(InvestigationRun)
        .filter(InvestigationRun.project_id == project_id)
        .delete(synchronize_session=False),
        "scenario_investigations": db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.project_id == project_id)
        .delete(synchronize_session=False),
        "incident_alert_events": db.query(IncidentAlertEvent)
        .filter(IncidentAlertEvent.project_id == project_id)
        .delete(synchronize_session=False),
        "alert_monitors": db.query(AlertMonitor)
        .filter(AlertMonitor.project_id == project_id)
        .delete(synchronize_session=False),
        "investigation_rules": db.query(InvestigationRule)
        .filter(InvestigationRule.project_id == project_id)
        .delete(synchronize_session=False),
        "agent_safety_policies": db.query(AgentSafetyPolicy)
        .filter(AgentSafetyPolicy.project_id == project_id)
        .delete(synchronize_session=False),
        "project_integrations": db.query(ProjectIntegration)
        .filter(ProjectIntegration.project_id == project_id)
        .delete(synchronize_session=False),
        "analyses": db.query(Analysis)
        .filter(Analysis.incident_id.in_(incident_ids))
        .delete(synchronize_session=False),
        "incidents": db.query(Incident)
        .filter(Incident.project_id == project_id)
        .delete(synchronize_session=False),
    }
    db.delete(project)
    db.commit()
    return counts
