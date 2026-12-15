import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, validator
from sqlalchemy.orm import Session

from app.control.auth import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from app.control.maintenance import delete_project
from app.control.models import Project, ProjectIntegration
from app.shared.database import get_db
from app.shared.observability import trace_operation

router = APIRouter()
security = HTTPBearer()
optional_security = HTTPBearer(auto_error=False)

HIDDEN = "HIDDEN CREDENTIAL"


class ProjectRegister(BaseModel):
    name: str
    password: str

    @validator("name")
    def validate_name(cls, v):
        if len(v) < 3:
            raise ValueError("Name must be at least 3 characters")
        if len(v) > 50:
            raise ValueError("Name must be less than 50 characters")
        if not re.match(r"^[a-zA-Z0-9_-]+$", v):
            raise ValueError(
                "Name can only contain letters, numbers, hyphens, underscores"
            )
        return v

    @validator("password")
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v


class ProjectLogin(BaseModel):
    name: str
    password: str


class ProjectSettings(BaseModel):
    user_email: Optional[str] = None
    password: Optional[str] = None
    auto_create_draft_prs: Optional[bool] = None
    max_daily_investigations: Optional[int] = None
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None

    @validator("password")
    def validate_password(cls, v):
        if v is not None and len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v

    @validator("max_daily_investigations")
    def validate_max_daily(cls, v):
        if v is not None and not (1 <= int(v) <= 100):
            raise ValueError("max_daily_investigations must be between 1 and 100")
        return v

    @validator("llm_provider")
    def validate_llm_provider(cls, v):
        if v is None:
            return None
        cleaned = str(v).strip().lower()
        if cleaned != "groq":
            raise ValueError("Only 'groq' is supported as an LLM provider right now")
        return cleaned


def _project_observability_status(project: Project, db: Session | None) -> tuple[str, bool]:
    if db is None:
        return "grafana", False
    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    if not row:
        return "grafana", False
    cfg = row.config_json or {}
    provider = str(cfg.get("provider") or "grafana")
    configured = bool(row.enabled and (cfg.get("grafana_url") or cfg.get("mcp_endpoint")))
    return provider, configured


def _project_llm_status(project: Project, db: Session | None) -> dict:
    default = {
        "provider": "groq",
        "model": "openai/gpt-oss-120b",
        "api_key_configured": False,
        "api_key": None,
    }
    if db is None:
        return default
    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "llm_provider",
        )
        .first()
    )
    if not row:
        return default
    cfg = row.config_json or {}
    has_key = bool(str(cfg.get("api_key") or "").strip())
    return {
        "provider": str(cfg.get("provider") or "groq"),
        "model": str(cfg.get("model") or "openai/gpt-oss-120b"),
        "api_key_configured": has_key,
        "api_key": (HIDDEN if project.is_test else "••••••") if has_key else None,
    }


def _project_to_dict(project: Project, db: Session | None = None) -> dict:
    t = project.is_test
    provider, obs_configured = _project_observability_status(project, db)
    llm_info = _project_llm_status(project, db)
    return {
        "id": project.id,
        "name": project.name,
        "created_at": project.created_at.isoformat(),
        "is_test": t,
        "user_email": HIDDEN if t else project.user_email,
        "auto_create_draft_prs": bool(getattr(project, "auto_create_draft_prs", False)),
        "max_daily_investigations": int(getattr(project, "max_daily_investigations", 20) or 20),
        "llm_provider": llm_info["provider"],
        "llm_model": llm_info["model"],
        "llm_api_key_configured": llm_info["api_key_configured"],
        "llm_api_key": llm_info["api_key"],
        "observability": {
            "provider": provider,
            "configured": obs_configured,
        },
        "setup_complete": obs_configured,
        "setup_status": {
            "observability": obs_configured,
            "notifications": bool(project.user_email),
        },
    }


def get_current_project(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_db),
) -> Project:
    payload = decode_access_token(credentials.credentials)
    if not payload:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials"
        )
    project = db.query(Project).filter(Project.id == payload.get("project_id")).first()
    if not project:
        raise HTTPException(status_code=401, detail="Project not found")
    return project


def get_optional_project(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(optional_security),
    db: Session = Depends(get_db),
) -> Optional[Project]:
    """Return the authenticated project when valid Bearer JWT is sent, else None."""
    if credentials is None or not credentials.credentials:
        return None
    payload = decode_access_token(credentials.credentials)
    if not payload:
        return None
    return db.query(Project).filter(Project.id == payload.get("project_id")).first()


@router.post("/register")
def register_project(data: ProjectRegister, db: Session = Depends(get_db)):
    if db.query(Project).filter(Project.name == data.name).first():
        raise HTTPException(status_code=400, detail="Project name already exists")

    with trace_operation(
        "project_creation",
        plane="control",
        metadata={"result": "started"},
    ) as span:
        project = Project(
            name=data.name,
            password_hash=hash_password(data.password),
        )
        try:
            db.add(project)
            db.commit()
            db.refresh(project)
            span.tags({"project_id": project.id, "result": "created"})
            token = create_access_token(
                {"project_id": project.id, "project_name": project.name}
            )
            return {
                "access_token": token,
                "token_type": "bearer",
                "project": _project_to_dict(project, db),
                "message": "Project created. Configure your tools in Integrations.",
            }
        except Exception:
            db.rollback()
            raise HTTPException(status_code=500, detail="Failed to create project")


@router.post("/login")
def login_project(credentials: ProjectLogin, db: Session = Depends(get_db)):
    project = db.query(Project).filter(Project.name == credentials.name).first()
    if not project or not verify_password(credentials.password, project.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect name or password")
    if not project.is_active:
        raise HTTPException(status_code=403, detail="Project is inactive")
    token = create_access_token(
        {"project_id": project.id, "project_name": project.name}
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "project": _project_to_dict(project, db),
    }


@router.get("/me")
def get_me(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    return _project_to_dict(project, db)


@router.put("/settings")
def update_settings(
    settings: ProjectSettings,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    if project.is_test:
        raise HTTPException(
            status_code=403, detail="Test project settings are read-only"
        )

    if settings.user_email is not None:
        project.user_email = settings.user_email.strip() or None

    if settings.auto_create_draft_prs is not None:
        project.auto_create_draft_prs = bool(settings.auto_create_draft_prs)

    if settings.max_daily_investigations is not None:
        project.max_daily_investigations = int(settings.max_daily_investigations)

    if any(
        val is not None
        for val in (settings.llm_provider, settings.llm_model, settings.llm_api_key)
    ):
        llm_row = (
            db.query(ProjectIntegration)
            .filter(
                ProjectIntegration.project_id == project.id,
                ProjectIntegration.integration_type == "llm_provider",
            )
            .first()
        )
        cfg = dict(llm_row.config_json or {}) if llm_row else {}
        cfg["provider"] = settings.llm_provider or cfg.get("provider") or "groq"
        if settings.llm_model is not None and settings.llm_model.strip():
            cfg["model"] = settings.llm_model.strip()
        else:
            cfg.setdefault("model", "openai/gpt-oss-120b")
        if settings.llm_api_key is not None and settings.llm_api_key not in {"••••••", HIDDEN}:
            cleaned_key = settings.llm_api_key.strip()
            if cleaned_key:
                cfg["api_key"] = cleaned_key
                cfg["access_mode"] = "custom"
            else:
                cfg.pop("api_key", None)
                cfg["access_mode"] = "platform"
        if llm_row is None:
            db.add(
                ProjectIntegration(
                    project_id=project.id,
                    integration_type="llm_provider",
                    enabled=True,
                    status="connected" if cfg.get("api_key") else "not_connected",
                    config_json=cfg,
                )
            )
        else:
            llm_row.enabled = True
            llm_row.config_json = cfg
            llm_row.status = "connected" if cfg.get("api_key") else "not_connected"

    if settings.password:
        project.password_hash = hash_password(settings.password)

    try:
        db.commit()
        db.refresh(project)
        return {
            "message": "Settings updated successfully",
            "project": _project_to_dict(project, db),
        }
    except Exception:
        db.rollback()
        raise HTTPException(status_code=500, detail="Failed to update settings")


@router.delete("/project")
def remove_project(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Permanently delete the authenticated project and all of its data."""
    project_id = project.id
    try:
        deleted = delete_project(db, project_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        db.rollback()
        raise HTTPException(status_code=500, detail="Failed to delete project") from exc
    return {"status": "deleted", "project_id": project_id, "deleted": deleted}


@router.get("/settings/status")
def settings_status(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    provider, obs_configured = _project_observability_status(project, db)
    return {
        "observability": {
            "provider": provider,
            "configured": obs_configured,
        },
        "notifications": {
            "configured": bool(project.user_email),
        },
        "setup_complete": obs_configured,
    }
