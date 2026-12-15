from fastapi import APIRouter, Depends, HTTPException

from app.api.routes_auth import get_current_project
from app.control.models import Project
from app.shared.database import get_db

router = APIRouter()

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
