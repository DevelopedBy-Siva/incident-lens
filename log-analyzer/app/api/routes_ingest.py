import os
import requests
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.routes_auth import get_current_project
from app.control.models import Project, ProjectIntegration
from app.shared.database import get_db

router = APIRouter()

LOG_SERVER_URL = os.getenv("LOG_SERVER_URL", "http://localhost:5001").rstrip("/")


def _url(path: str) -> str:
    return f"{LOG_SERVER_URL}{path}"


@router.post("/log-server/start")
def start_log_server(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    integration = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    cfg = (integration.config_json or {}) if integration else {}
    loki_url = str(cfg.get("loki_url") or cfg.get("grafana_url") or os.getenv("GRAFANA_LOKI_URL", "")).strip()
    service = str(cfg.get("service") or project.name).strip()
    token = str(cfg.get("auth_token") or os.getenv("GRAFANA_TOKEN", "")).strip()

    if not loki_url:
        raise HTTPException(
            status_code=422,
            detail="Configure Grafana Loki URL in Integrations first",
        )
    try:
        headers = {
            "X-Grafana-Loki-Url": loki_url,
            "X-Grafana-Service": service,
        }
        if token:
            headers["X-Grafana-Token"] = token
        resp = requests.post(
            _url("/api/start"),
            headers=headers,
            timeout=10,
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Log server unreachable: {e}")


@router.post("/log-server/stop")
def stop_log_server(project: Project = Depends(get_current_project)):
    _ = project
    try:
        resp = requests.post(_url("/api/stop"), timeout=10)
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return resp.json()
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Log server unreachable: {e}")


@router.post("/eval/ingest")
def eval_ingest(
    data: dict,
    project: Project = Depends(get_current_project),
):
    if not project.is_test:
        raise HTTPException(
            status_code=403, detail="Eval ingest is only available for the demo project"
        )
    from app.data.pipeline import process_log_batch

    result = process_log_batch(
        {
            "project_id": str(project.id),
            "source": data.get("source", "eval"),
            "environment": data.get("environment", "eval"),
            "logs": data.get("logs", []),
            "_project": project,
        }
    )
    return result or {"incidents_created": 0, "incidents_updated": 0, "failed": 0}
