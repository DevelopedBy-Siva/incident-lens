import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, root_validator, validator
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
from app.shared.llm import (
    DEFAULT_LLM_MODEL,
    DEFAULT_LLM_PROVIDER,
    SUPPORTED_PROJECT_LLM_PROVIDERS,
    LLMSettings,
    default_model_for_provider,
    extract_project_llm_providers,
    normalize_llm_error,
    normalize_project_llm_provider,
    provider_env_api_key,
    test_llm_connection,
)
from app.shared.observability import trace_operation
from app.shared.pricing import ModelPricing, resolve_model_pricing
from app.serving.mcp_guardrails import DEFAULT_MAX_TOTAL_TOKENS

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
    max_daily_investigations: Optional[int] = None
    max_total_tokens: Optional[int] = None
    llm_provider: Optional[str] = None
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None
    input_cost_per_1m_usd: Optional[float] = None
    output_cost_per_1m_usd: Optional[float] = None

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

    @validator("max_total_tokens")
    def validate_max_total_tokens(cls, v):
        if v is not None and not (1_000 <= int(v) <= 200_000):
            raise ValueError("max_total_tokens must be between 1000 and 200000")
        return v

    @validator("input_cost_per_1m_usd", "output_cost_per_1m_usd")
    def validate_token_cost(cls, v):
        if v is not None and not (0 <= float(v) <= 100_000):
            raise ValueError("token cost must be between 0 and 100000 USD per 1M tokens")
        return v

    @root_validator(skip_on_failure=True)
    def validate_pricing_pair(cls, values):
        input_cost = values.get("input_cost_per_1m_usd")
        output_cost = values.get("output_cost_per_1m_usd")
        if (input_cost is None) != (output_cost is None):
            raise ValueError("Set both token costs or leave both blank to use model pricing")
        return values

    @validator("llm_provider")
    def validate_llm_provider(cls, v):
        if v is None:
            return None
        return normalize_project_llm_provider(v)


class LLMConnectionTestRequest(BaseModel):
    llm_provider: str
    llm_model: Optional[str] = None
    llm_api_key: Optional[str] = None

    @validator("llm_provider")
    def validate_llm_provider(cls, v):
        return normalize_project_llm_provider(v)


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
    providers_map = extract_project_llm_providers(None)
    active_provider = DEFAULT_LLM_PROVIDER
    max_total_tokens = DEFAULT_MAX_TOTAL_TOKENS

    if db is not None:
        row = (
            db.query(ProjectIntegration)
            .filter(
                ProjectIntegration.project_id == project.id,
                ProjectIntegration.integration_type == "llm_provider",
            )
            .first()
        )
        if row and isinstance(row.config_json, dict):
            cfg = row.config_json
            try:
                configured_budget = int(cfg.get("max_total_tokens"))
                if 1_000 <= configured_budget <= 200_000:
                    max_total_tokens = configured_budget
            except (TypeError, ValueError):
                pass
            raw_prov = str(cfg.get("provider") or DEFAULT_LLM_PROVIDER).strip().lower()
            if raw_prov in SUPPORTED_PROJECT_LLM_PROVIDERS:
                active_provider = raw_prov
            providers_map = extract_project_llm_providers(cfg)

    active_entry = providers_map.get(active_provider, {})
    has_key = bool(str(active_entry.get("api_key") or "").strip())
    masked_providers = {
        prov_id: _masked_project_provider(prov_id, entry)
        for prov_id, entry in providers_map.items()
    }
    return {
        "provider": active_provider,
        "model": active_entry.get("model") or default_model_for_provider(active_provider),
        "api_key_configured": has_key,
        "api_key": (HIDDEN if project.is_test else "••••••") if has_key else None,
        "providers": masked_providers,
        "max_total_tokens": max_total_tokens,
    }


def _masked_project_provider(prov_id: str, entry: dict) -> dict:
    model = entry.get("model") or default_model_for_provider(prov_id)
    input_cost = entry.get("input_cost_per_1m_usd")
    output_cost = entry.get("output_cost_per_1m_usd")
    custom_pricing = (
        ModelPricing(input_per_1m_usd=input_cost, output_per_1m_usd=output_cost)
        if input_cost is not None and output_cost is not None
        else None
    )
    pricing = resolve_model_pricing(model, custom_pricing=custom_pricing)
    return {
        "provider": prov_id,
        "label": SUPPORTED_PROJECT_LLM_PROVIDERS[prov_id]["label"],
        "default_model": SUPPORTED_PROJECT_LLM_PROVIDERS[prov_id]["default_model"],
        "model": model,
        "api_key_configured": bool(str(entry.get("api_key") or "").strip()),
        "input_cost_per_1m_usd": pricing.input_per_1m_usd if pricing else None,
        "output_cost_per_1m_usd": pricing.output_per_1m_usd if pricing else None,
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
        "max_daily_investigations": int(getattr(project, "max_daily_investigations", 20) or 20),
        "max_total_tokens": llm_info["max_total_tokens"],
        "llm_provider": llm_info["provider"],
        "llm_model": llm_info["model"],
        "llm_api_key_configured": llm_info["api_key_configured"],
        "llm_api_key": llm_info["api_key"],
        "llm_providers": llm_info["providers"],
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

    if settings.max_daily_investigations is not None:
        project.max_daily_investigations = int(settings.max_daily_investigations)

    fields_set = settings.model_fields_set
    if any(
        val is not None
        for val in (
            settings.llm_provider,
            settings.llm_model,
            settings.llm_api_key,
            settings.max_total_tokens,
            settings.input_cost_per_1m_usd,
            settings.output_cost_per_1m_usd,
        )
    ) or "input_cost_per_1m_usd" in fields_set or "output_cost_per_1m_usd" in fields_set:
        llm_row = (
            db.query(ProjectIntegration)
            .filter(
                ProjectIntegration.project_id == project.id,
                ProjectIntegration.integration_type == "llm_provider",
            )
            .first()
        )
        cfg = dict(llm_row.config_json or {}) if llm_row else {}
        providers_map = extract_project_llm_providers(cfg)

        raw_current_prov = str(cfg.get("provider") or DEFAULT_LLM_PROVIDER).strip().lower()
        current_prov = raw_current_prov if raw_current_prov in SUPPORTED_PROJECT_LLM_PROVIDERS else DEFAULT_LLM_PROVIDER
        target_provider = settings.llm_provider or current_prov
        entry = dict(providers_map.get(target_provider) or {})

        if settings.llm_model is not None and settings.llm_model.strip():
            entry["model"] = settings.llm_model.strip()
        elif not entry.get("model"):
            entry["model"] = default_model_for_provider(target_provider)

        if settings.llm_api_key is not None and settings.llm_api_key not in {"••••••", HIDDEN}:
            cleaned_key = settings.llm_api_key.strip()
            if cleaned_key:
                entry["api_key"] = cleaned_key
            else:
                entry.pop("api_key", None)

        if "input_cost_per_1m_usd" in fields_set or "output_cost_per_1m_usd" in fields_set:
            if settings.input_cost_per_1m_usd is None or settings.output_cost_per_1m_usd is None:
                entry.pop("input_cost_per_1m_usd", None)
                entry.pop("output_cost_per_1m_usd", None)
            else:
                entry["input_cost_per_1m_usd"] = float(settings.input_cost_per_1m_usd)
                entry["output_cost_per_1m_usd"] = float(settings.output_cost_per_1m_usd)

        providers_map[target_provider] = entry
        cfg["providers"] = providers_map
        cfg["provider"] = target_provider
        cfg["model"] = entry["model"]
        if settings.max_total_tokens is not None:
            cfg["max_total_tokens"] = int(settings.max_total_tokens)
        if entry.get("api_key"):
            cfg["api_key"] = entry["api_key"]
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


@router.post("/settings/llm/test")
def test_llm_settings(
    body: LLMConnectionTestRequest,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Test unsaved or stored LLM provider settings with a lightweight inference request."""
    llm_row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "llm_provider",
        )
        .first()
    )
    providers_map = extract_project_llm_providers(llm_row.config_json if llm_row else None)
    saved_entry = providers_map.get(body.llm_provider) or {}

    target_model = (
        (body.llm_model or "").strip()
        or str(saved_entry.get("model") or "").strip()
        or default_model_for_provider(body.llm_provider)
    )

    candidate_key = (
        ""
        if body.llm_api_key in {None, "••••••", HIDDEN}
        else str(body.llm_api_key).strip()
    )
    resolved_key = candidate_key or str(saved_entry.get("api_key") or "").strip() or (provider_env_api_key(body.llm_provider) or "")
    label = SUPPORTED_PROJECT_LLM_PROVIDERS[body.llm_provider]["label"]
    if not resolved_key:
        raise HTTPException(
            status_code=400,
            detail=f"Enter an API key for {label} or save credentials first.",
        )

    extra_secrets = tuple(k for k in (resolved_key,) if len(k) >= 6)
    try:
        result = test_llm_connection(
            LLMSettings(
                provider=body.llm_provider,
                model=target_model,
                api_key=resolved_key,
            ),
            extra_secrets=extra_secrets,
        )
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=normalize_llm_error(
                exc,
                provider=body.llm_provider,
                model=target_model,
                extra_secrets=extra_secrets,
            ),
        ) from exc
    return result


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
