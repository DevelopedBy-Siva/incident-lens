"""API routes for managing per-project integrations (Grafana MCP, Supabase MCP, GitHub MCP, LangSmith)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import secrets
from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.routes_auth import HIDDEN, get_current_project
from app.control.models import Project, ProjectIntegration
from app.data.ingestion.grafana_connector import GrafanaConfig, GrafanaLogConnector
from app.data.ingestion.log_source import (
    LogSourceAuthenticationError,
    LogSourceError,
)
from app.serving.mcp_guardrails import sanitize_mcp_tools_for_storage
from app.serving.mcp_discovery import (
    MCPDiscoveryError,
    discover_grafana_tools_and_datasources,
    discover_mcp_tools,
)
from app.serving.mcp_runtime import build_auth_headers, endpoint_for_integration, validate_github_mcp_endpoint
from app.serving.supabase_sql_policy import validate_and_normalize_supabase_config
from app.shared.database import SessionLocal, get_db

router = APIRouter()
logger = logging.getLogger(__name__)

MASKED_VALUE = "••••••"

INTEGRATION_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "key": "grafana_mcp",
        "name": "Grafana MCP",
        "description": "Observability alerts, logs, metrics, and traces",
        "required": True,
        "secret_fields": ("auth_token", "auth_headers", "mcp_auth_token", "mcp_auth_headers", "webhook_secret"),
    },
    {
        "key": "supabase_mcp",
        "name": "Supabase MCP",
        "description": "Customer application database",
        "required": False,
        "secret_fields": ("auth_token", "auth_headers"),
    },
    {
        "key": "github_mcp",
        "name": "GitHub MCP",
        "description": "Read-only application source investigation",
        "required": False,
        "secret_fields": ("auth_token", "auth_headers"),
    },
    {
        "key": "langsmith",
        "name": "LangSmith",
        "description": "Agent tracing and run visibility",
        "required": False,
        "secret_fields": ("api_key",),
    },
)

MCP_INTEGRATION_ENDPOINTS = {
    "grafana_mcp": "mcp_endpoint",
    "supabase_mcp": "endpoint",
    "github_mcp": "server_url",
}
TOOL_CATALOG_REFRESH_SECONDS = 300

CATALOG_BY_KEY = {item["key"]: item for item in INTEGRATION_CATALOG}


class IntegrationConfigPayload(BaseModel):
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


def _is_masked(val: Any) -> bool:
    return val in {MASKED_VALUE, HIDDEN}


def _mask_secret(value: Any, is_test: bool) -> Optional[str]:
    if not value:
        return None
    if is_test:
        return HIDDEN
    return MASKED_VALUE


def _generate_webhook_secret() -> str:
    return f"whsec_{secrets.token_urlsafe(32)}"


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _catalog_is_stale(config: dict[str, Any]) -> bool:
    checked_at = config.get("tools_discovery_checked_at") or config.get("tools_discovered_at")
    if not checked_at:
        return True
    try:
        checked = datetime.fromisoformat(str(checked_at).replace("Z", "+00:00"))
        if checked.tzinfo is None:
            checked = checked.replace(tzinfo=timezone.utc)
        age = (datetime.now(timezone.utc) - checked.astimezone(timezone.utc)).total_seconds()
        return age >= TOOL_CATALOG_REFRESH_SECONDS
    except (TypeError, ValueError):
        return True


def _refresh_tool_catalog(row: ProjectIntegration) -> str | None:
    """Refresh one project's MCP catalog; fail closed if the server is unreachable."""
    config = dict(row.config_json or {})
    config.pop("server_exposed_tools", None)
    now = datetime.now(timezone.utc)
    config["tools_discovery_checked_at"] = now.isoformat()
    endpoint_field = MCP_INTEGRATION_ENDPOINTS.get(row.integration_type)
    endpoint = str(config.get(endpoint_field) or "").strip() if endpoint_field else ""
    if not endpoint:
        error = "MCP server endpoint is not configured."
        config["tools_discovery_error"] = error
        config["server_tool_names"] = []
        row.config_json = config
        return error

    if row.integration_type == "supabase_mcp":
        try:
            config = validate_and_normalize_supabase_config(config, require_endpoint=True)
            endpoint = str(config.get("endpoint") or "").strip()
        except ValueError as exc:
            error = str(exc)[:500]
            config["tools_discovery_error"] = error
            config["server_tool_names"] = []
            row.config_json = config
            return error
    if row.integration_type == "github_mcp":
        try:
            endpoint = endpoint_for_integration(row)
            config["read_only"] = True
        except Exception:
            error = "GitHub MCP must use the official hosted read-only repos endpoint."
            config["tools_discovery_error"] = error
            config["server_tool_names"] = []
            row.config_json = config
            return error

    try:
        if row.integration_type == "grafana_mcp":
            discovered, data_sources = discover_grafana_tools_and_datasources(
                endpoint, headers=build_auth_headers(config, row.integration_type),
            )
            config["discovered_datasources"] = data_sources
            type_fields = {
                "loki": "loki_datasource_uid",
                "prometheus": "prometheus_datasource_uid",
                "tempo": "tempo_datasource_uid",
            }
            for ds_type, field_name in type_fields.items():
                matches = [item["uid"] for item in data_sources if item.get("type", "").lower() == ds_type]
                if not config.get(field_name) and len(matches) == 1:
                    config[field_name] = matches[0]
        else:
            discovered = discover_mcp_tools(
                endpoint,
                str(config.get("auth_token") or ""),
                headers=build_auth_headers(config, row.integration_type),
            )
    except MCPDiscoveryError as exc:
        config["tools_discovery_error"] = str(exc)[:500]
        config["server_tool_names"] = []
        config.pop("server_exposed_tools", None)
        row.config_json = config
        return str(exc)[:500]

    approved = config.get("authorized_mcp_tools") or []
    config["tools"] = sanitize_mcp_tools_for_storage(row.integration_type, discovered, approved)
    config["server_tool_names"] = [tool["name"] for tool in config["tools"]]
    config.pop("server_exposed_tools", None)
    config["tools_source"] = "mcp_discovery"
    config["tools_discovered_at"] = now.isoformat()
    config.pop("tools_discovery_error", None)
    row.config_json = config
    row.last_verified_at = now
    return None


def _persist_catalog_refresh(detached_row: ProjectIntegration, session: Session | None = None) -> None:
    """Persist a catalog result after the remote request, using a fresh DB session."""
    db = session or SessionLocal()
    owns_session = session is None
    try:
        row = db.query(ProjectIntegration).filter(ProjectIntegration.id == detached_row.id).first()
        if row is None:
            return
        row.config_json = dict(detached_row.config_json or {})
        row.last_verified_at = detached_row.last_verified_at
        db.commit()
    finally:
        if owns_session:
            db.close()


def refresh_all_mcp_tool_catalogs() -> None:
    """Refresh enabled tenant MCP catalogs after the API process starts."""
    db = SessionLocal()
    try:
        rows = (
            db.query(ProjectIntegration)
            .filter(ProjectIntegration.enabled.is_(True))
            .all()
        )
        detached_rows = []
        for row in rows:
            if row.integration_type not in MCP_INTEGRATION_ENDPOINTS:
                continue
            endpoint_field = MCP_INTEGRATION_ENDPOINTS[row.integration_type]
            if not str((row.config_json or {}).get(endpoint_field) or "").strip():
                continue
            detached_rows.append(row)
        db.expunge_all()
    finally:
        db.close()

    refreshed = 0
    for row in detached_rows:
        try:
            error = _refresh_tool_catalog(row)
            _persist_catalog_refresh(row)
            if error:
                logger.warning(
                    "MCP catalog refresh failed for project %s integration %s: %s",
                    row.project_id,
                    row.integration_type,
                    error,
                )
            else:
                refreshed += 1
        except Exception:
            logger.exception(
                "MCP catalog refresh failed for project %s integration %s",
                row.project_id,
                row.integration_type,
            )
    logger.info("MCP startup discovery completed for %d integration(s)", refreshed)


def _merge_secrets(
    incoming: dict[str, Any],
    existing: dict[str, Any],
    secret_fields: tuple[str, ...],
) -> dict[str, Any]:
    merged = dict(existing)
    for k, v in incoming.items():
        if k in secret_fields:
            if v is None or _is_masked(v):
                continue
            if k == "auth_headers":
                if not isinstance(v, dict):
                    continue
                merged[k] = {str(name).strip(): str(value).strip() for name, value in v.items()}
                continue
            cleaned = str(v).strip()
            if cleaned:
                merged[k] = cleaned
            else:
                merged.pop(k, None)
        else:
            merged[k] = v
    return merged


def _verify_langsmith_connection(config: dict[str, Any]) -> None:
    """Make an authenticated read request before reporting LangSmith as connected."""
    from langsmith import Client as LangSmithClient

    endpoint = str(config.get("endpoint") or "https://api.smith.langchain.com").strip()
    api_key = str(config.get("api_key") or "").strip()
    if not api_key:
        raise HTTPException(status_code=422, detail="LangSmith API key is required.")
    if not endpoint.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=422,
            detail="LangSmith endpoint must start with http:// or https://.",
        )

    client = None
    try:
        client = LangSmithClient(api_url=endpoint, api_key=api_key)
        next(client.list_projects(limit=1), None)
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code in {401, 403}:
            detail = "LangSmith rejected the API key or workspace access."
        else:
            detail = "Could not reach LangSmith. Check the endpoint and try again."
        raise HTTPException(status_code=502, detail=detail) from exc
    finally:
        if client is not None:
            client.close()


def _build_view(
    meta: dict[str, Any],
    project: Project,
    row: ProjectIntegration | None,
) -> dict[str, Any]:
    key = meta["key"]
    stored = dict(row.config_json or {}) if row else {}
    t = bool(project.is_test)
    config = dict(stored)

    for sf in meta["secret_fields"]:
        config[sf] = _mask_secret(stored.get(sf), t)

    if key in {"grafana_mcp", "supabase_mcp", "github_mcp"}:
        discovered_tools = stored.get("tools") if stored.get("tools_source") == "mcp_discovery" else []
        config["tools"] = sanitize_mcp_tools_for_storage(
            key, discovered_tools, stored.get("authorized_mcp_tools") or []
        )
    else:
        config.pop("tools", None)
    if key == "langsmith":
        config.pop("tracing_enabled", None)
        config.pop("evaluations_enabled", None)

    if key == "grafana_mcp":
        config.setdefault("provider", "grafana")
        config.setdefault("grafana_url", "")
        config.setdefault("loki_url", "")
        config.setdefault("mcp_endpoint", "")
        config.setdefault("service", "")
        config.setdefault("loki_datasource_uid", "")
        config.setdefault("prometheus_datasource_uid", "")
        config.setdefault("tempo_datasource_uid", "")
        config.setdefault("alert_folder_uid", "")
        config["webhook_url"] = f"/api/webhooks/grafana/{project.id}"
        direct_connection_configured = bool(
            str(stored.get("grafana_url") or "").strip()
            and str(stored.get("auth_token") or "").strip()
        )
        mcp_connection_configured = bool(
            str(stored.get("mcp_endpoint") or "").strip()
            and stored.get("tools_source") == "mcp_discovery"
            and not stored.get("tools_discovery_error")
        )
        connected = bool(
            row
            and row.enabled
            and (direct_connection_configured or mcp_connection_configured)
        )
    elif key == "supabase_mcp":
        config.setdefault("project_ref", "")
        config.setdefault("endpoint", "")
        config.setdefault("allowed_schemas", ["public"])
        config.setdefault("allowed_tables", [])
        connected = bool(
            row
            and row.enabled
            and stored.get("endpoint")
            and stored.get("project_ref")
            and stored.get("tools_source") == "mcp_discovery"
            and not stored.get("tools_discovery_error")
        )
    elif key == "github_mcp":
        repos = config.get("repositories") or []
        config["repositories"] = repos
        config.setdefault("server_url", "https://api.githubcopilot.com/mcp/x/repos/readonly")
        config.setdefault("repository_owner", "")
        config.setdefault("repository_name", "")
        config.setdefault("authorized_ref", config.get("base_branch", ""))
        config.setdefault("authorized_refs", [config.get("authorized_ref")] if config.get("authorized_ref") else [])
        config.setdefault("source_directories", [])
        connected = bool(
            row
            and row.enabled
            and config.get("server_url")
            and (config.get("repository_owner") and config.get("repository_name") or repos)
            and stored.get("auth_token")
            and stored.get("tools_source") == "mcp_discovery"
            and not stored.get("tools_discovery_error")
        )
    elif key == "langsmith":
        config.setdefault("project", "incident-lens")
        config.setdefault("workspace_id", "")
        connected = bool(row and row.enabled and stored.get("api_key") and config.get("project"))
    else:
        connected = False

    return {
        "key": key,
        "name": meta["name"],
        "description": meta["description"],
        "required": meta["required"],
        "connected": connected,
        "status": "connected" if connected else "not_connected",
        "last_verified_at": _iso_utc(row.last_verified_at) if row else None,
        "config": config,
    }


@router.get("/integrations")
def list_integrations(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    rows = {
        row.integration_type: row
        for row in db.query(ProjectIntegration)
        .filter(ProjectIntegration.project_id == project.id)
        .all()
    }
    dirty = False
    refresh_rows: list[ProjectIntegration] = []
    for key, row in rows.items():
        config = dict(row.config_json or {})
        if key == "grafana_mcp" and not str(config.get("webhook_secret") or "").strip():
            config["webhook_secret"] = _generate_webhook_secret()
            row.config_json = config
            dirty = True
        endpoint_field = MCP_INTEGRATION_ENDPOINTS.get(key)
        if (
            row.enabled
            and endpoint_field
            and str(config.get(endpoint_field) or "").strip()
            and _catalog_is_stale(config)
        ):
            refresh_rows.append(row)
            dirty = True
    if dirty:
        db.commit()
    db.expunge_all()
    db.close()
    for row in refresh_rows:
        _refresh_tool_catalog(row)
        _persist_catalog_refresh(row, db)
    # Read the completed snapshots in a fresh session after all network calls.
    read_db = db
    try:
        rows = {
            row.integration_type: row
            for row in read_db.query(ProjectIntegration)
            .filter(ProjectIntegration.project_id == project.id)
            .all()
        }
        read_db.expunge_all()
    finally:
        read_db.close()
    items = [
        _build_view(meta, project, rows.get(meta["key"]))
        for meta in INTEGRATION_CATALOG
    ]
    by_key = {item["key"]: item for item in items}
    return {
        "integrations": items,
        "observability_provider": by_key["grafana_mcp"]["config"].get("provider", "grafana"),
        "live_workflow_ready": bool(by_key["grafana_mcp"]["connected"]),
    }


@router.get("/integrations/grafana_mcp/webhook-secret")
def get_grafana_webhook_secret(
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Reveal the current project's webhook secret to its authenticated owner."""
    if project.is_test:
        raise HTTPException(status_code=403, detail="Test project credentials are unavailable")
    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Grafana integration is not configured")
    config = dict(row.config_json or {})
    secret = str(config.get("webhook_secret") or "").strip()
    if not secret:
        secret = _generate_webhook_secret()
        config["webhook_secret"] = secret
        row.config_json = config
        db.commit()
    return {"webhook_secret": secret}


class WebhookSecretRotationPayload(BaseModel):
    confirm: bool = False


@router.post("/integrations/grafana_mcp/webhook-secret/rotate")
def regenerate_grafana_webhook_secret(
    body: WebhookSecretRotationPayload,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    """Rotate the webhook credential after an explicit project-owner confirmation."""
    if project.is_test:
        raise HTTPException(status_code=403, detail="Test project integrations are read-only")
    if not body.confirm:
        raise HTTPException(status_code=400, detail="Secret rotation confirmation is required")
    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Grafana integration is not configured")
    config = dict(row.config_json or {})
    config["webhook_secret"] = _generate_webhook_secret()
    row.config_json = config
    db.commit()
    return {"rotated": True}


@router.put("/integrations/{integration_key}")
def update_integration(
    integration_key: str,
    body: IntegrationConfigPayload,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    if project.is_test:
        raise HTTPException(
            status_code=403, detail="Test project integrations are read-only"
        )
    meta = CATALOG_BY_KEY.get(integration_key)
    if not meta:
        raise HTTPException(status_code=404, detail="Unknown integration")

    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == integration_key,
        )
        .first()
    )
    existing_cfg = dict(row.config_json or {}) if row else {}
    merged = _merge_secrets(body.config, existing_cfg, meta["secret_fields"])

    if integration_key == "grafana_mcp":
        merged.setdefault("provider", "grafana")
        merged.pop("webhook_url", None)
        # Preserve provisioned credentials; only the backend may create or rotate them.
        merged["webhook_secret"] = (
            str(existing_cfg.get("webhook_secret") or "").strip()
            or _generate_webhook_secret()
        )
    elif integration_key == "supabase_mcp":
        try:
            merged = validate_and_normalize_supabase_config(
                merged,
                require_endpoint=body.enabled or bool(str(merged.get("endpoint") or "").strip()),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    elif integration_key == "langsmith":
        merged.pop("tracing_enabled", None)
        merged.pop("evaluations_enabled", None)

    if integration_key == "github_mcp" and isinstance(merged.get("repositories"), str):
        merged["repositories"] = [
            r.strip() for r in merged["repositories"].split(",") if r.strip()
        ]
    if integration_key == "github_mcp":
        merged.setdefault("server_url", "https://api.githubcopilot.com/mcp/x/repos/readonly")
        for field in ("authorized_refs", "source_directories"):
            if isinstance(merged.get(field), str):
                merged[field] = [item.strip() for item in merged[field].split(",") if item.strip()]
        if merged.get("authorized_ref") and not merged.get("authorized_refs"):
            merged["authorized_refs"] = [merged["authorized_ref"]]
        owner = str(merged.get("repository_owner") or "").strip()
        name = str(merged.get("repository_name") or "").strip()
        if owner and name:
            merged["repositories"] = [f"{owner}/{name}"]
        endpoint = str(merged.get("server_url") or "").strip()
        try:
            merged["server_url"] = validate_github_mcp_endpoint(endpoint)
        except Exception as exc:
            raise HTTPException(status_code=422, detail="GitHub MCP must use the official hosted read-only endpoint.") from exc
        if str(merged.get("read_only", "true")).lower() in {"false", "0", "no", "off"}:
            raise HTTPException(status_code=422, detail="GitHub MCP is read-only and cannot be configured for writes.")
        merged["read_only"] = True
        if owner and name:
            if not all(__import__("re").fullmatch(r"[A-Za-z0-9_.-]{1,100}", part) for part in (owner, name)):
                raise HTTPException(status_code=422, detail="Invalid authorized GitHub repository owner or name.")
        else:
            raise HTTPException(status_code=422, detail="Authorized GitHub repository owner and name are required.")
        if not merged.get("authorized_ref") or not merged.get("authorized_refs"):
            raise HTTPException(status_code=422, detail="At least one authorized branch or reference is required.")
        if not merged.get("source_directories"):
            raise HTTPException(status_code=422, detail="At least one authorized source-code directory is required.")

    if integration_key in MCP_INTEGRATION_ENDPOINTS:
        requested = body.config.get("authorized_mcp_tools", existing_cfg.get("authorized_mcp_tools", []))
        if not isinstance(requested, list):
            requested = []
        merged["authorized_mcp_tools"] = sorted({str(name).strip() for name in requested if str(name).strip()})

    if integration_key == "langsmith" and body.enabled:
        _verify_langsmith_connection(merged)

    if integration_key in {"grafana_mcp", "supabase_mcp", "github_mcp"}:
        endpoint_field = {
            "grafana_mcp": "mcp_endpoint",
            "supabase_mcp": "endpoint",
            "github_mcp": "server_url",
        }[integration_key]
        connection_changed = (
            str(existing_cfg.get(endpoint_field) or "").strip()
            != str(merged.get(endpoint_field) or "").strip()
            or str(existing_cfg.get("project_ref") or "").strip()
            != str(merged.get("project_ref") or "").strip()
            or str(existing_cfg.get("auth_token") or "")
            != str(merged.get("auth_token") or "")
            or dict(existing_cfg.get("auth_headers") or {})
            != dict(merged.get("auth_headers") or {})
            or str(existing_cfg.get("mcp_auth_token") or "")
            != str(merged.get("mcp_auth_token") or "")
            or dict(existing_cfg.get("mcp_auth_headers") or {})
            != dict(merged.get("mcp_auth_headers") or {})
        )
        catalog_is_current = (
            existing_cfg.get("tools_source") == "mcp_discovery"
            and not connection_changed
        )
        discovered_tools = existing_cfg.get("tools") or []
        if not catalog_is_current:
            discovered_tools = []
        merged["tools"] = sanitize_mcp_tools_for_storage(
            integration_key, discovered_tools, merged.get("authorized_mcp_tools") or []
        )
        merged["server_tool_names"] = [tool["name"] for tool in discovered_tools]
        merged.pop("server_exposed_tools", None)
        if catalog_is_current:
            merged["tools_source"] = "mcp_discovery"
        else:
            merged.pop("tools_source", None)
            merged.pop("tools_discovered_at", None)
            merged.pop("tools_discovery_checked_at", None)
            merged.pop("tools_discovery_error", None)
    else:
        merged.pop("tools", None)

    if row is None:
        row = ProjectIntegration(
            project_id=project.id,
            integration_type=integration_key,
            enabled=body.enabled,
            config_json=merged,
            status="connected" if body.enabled else "not_connected",
        )
        db.add(row)
    else:
        row.enabled = body.enabled
        row.config_json = merged
        row.status = "connected" if body.enabled else "not_connected"

    discovery_error = None
    has_mcp_endpoint = bool(
        str(merged.get(MCP_INTEGRATION_ENDPOINTS.get(integration_key, "")) or "").strip()
    )
    if integration_key == "grafana_mcp" and not has_mcp_endpoint:
        # Grafana's direct API/Loki integration works without Grafana MCP.
        # Do not turn an omitted optional MCP endpoint into a connection error.
        saved_config = dict(row.config_json or {})
        saved_config.pop("tools_discovery_error", None)
        saved_config.pop("tools_discovery_checked_at", None)
        row.config_json = saved_config

    db.commit()
    if body.enabled and integration_key in MCP_INTEGRATION_ENDPOINTS and has_mcp_endpoint:
        # Commit config first, release its DB connection during the remote MCP call,
        # then persist the catalog in a fresh transaction.
        db.expunge(row)
        db.close()
        discovery_error = _refresh_tool_catalog(row)
        _persist_catalog_refresh(row, db)
        read_db = db
        try:
            row = read_db.query(ProjectIntegration).filter(ProjectIntegration.id == row.id).first()
            if row is not None:
                read_db.expunge(row)
        finally:
            read_db.close()
    else:
        db.refresh(row)
    return {
        "integration": _build_view(meta, project, row),
        "connect_error": discovery_error,
    }


@router.post("/integrations/{integration_key}/verify")
def verify_integration(
    integration_key: str,
    body: IntegrationConfigPayload,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    meta = CATALOG_BY_KEY.get(integration_key)
    if not meta:
        raise HTTPException(status_code=404, detail="Unknown integration")

    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == integration_key,
        )
        .first()
    )
    existing_cfg = dict(row.config_json or {}) if row else {}
    merged = _merge_secrets(body.config, existing_cfg, meta["secret_fields"])

    if integration_key == "grafana_mcp":
        grafana_url = str(merged.get("grafana_url") or merged.get("mcp_endpoint") or "").strip()
        token = str(merged.get("auth_token") or "").strip()
        loki_url = str(merged.get("loki_url") or "").strip() or None
        try:
            cfg = GrafanaConfig(
                grafana_url=grafana_url,
                auth_token=token,
                service_filter=str(merged.get("service") or ""),
                loki_url=loki_url,
            )
            with GrafanaLogConnector(cfg) as conn:
                conn.verify_access()
            return {"valid": True, "message": "Grafana credentials verified."}
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except LogSourceAuthenticationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except LogSourceError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    if integration_key == "supabase_mcp":
        try:
            validated = validate_and_normalize_supabase_config(merged, require_endpoint=True)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        try:
            discovered = discover_mcp_tools(
                str(validated.get("endpoint") or ""),
                str(validated.get("auth_token") or ""),
                headers=build_auth_headers(validated, "supabase_mcp"),
            )
        except MCPDiscoveryError as exc:
            msg = str(exc)
            lowered = msg.lower()
            status_code = 400 if ("authentication" in lowered or "401" in lowered or "403" in lowered) else 502
            raise HTTPException(status_code=status_code, detail=msg) from exc
        return {
            "valid": True,
            "message": f"Connected to Supabase MCP ({validated['project_ref']}) and discovered {len(discovered)} tool(s).",
            "discovered_tool_count": len(discovered),
        }

    if integration_key == "github_mcp":
        endpoint = str(merged.get("server_url") or "https://api.githubcopilot.com/mcp/x/repos/readonly").strip()
        if not merged.get("repository_owner") or not merged.get("repository_name") or not merged.get("auth_token"):
            raise HTTPException(
                status_code=422,
                detail="Configure one authorized repository and provide a fine-grained GitHub token.",
            )
        try:
            endpoint = validate_github_mcp_endpoint(endpoint)
            tools = discover_mcp_tools(endpoint, str(merged.get("auth_token") or ""), headers=build_auth_headers(merged, "github_mcp"))
        except (MCPDiscoveryError, ValueError) as exc:
            raise HTTPException(status_code=502, detail="GitHub MCP connection or tool discovery failed. Check the endpoint and read permissions.") from exc
        return {"valid": True, "message": f"Authenticated GitHub MCP connection verified; discovered {len(tools)} remote tool(s)."}

    if integration_key == "langsmith":
        if not merged.get("api_key") or not merged.get("project"):
            raise HTTPException(
                status_code=422,
                detail="LangSmith API key and tracing project name are required.",
            )
        return {
            "valid": True,
            "message": f"LangSmith validated for project '{merged.get('project')}'.",
        }

    return {"valid": True, "message": "Configuration validated."}


@router.delete("/integrations/{integration_key}")
def disconnect_integration(
    integration_key: str,
    project: Project = Depends(get_current_project),
    db: Session = Depends(get_db),
):
    if project.is_test:
        raise HTTPException(
            status_code=403, detail="Test project integrations are read-only"
        )
    meta = CATALOG_BY_KEY.get(integration_key)
    if not meta:
        raise HTTPException(status_code=404, detail="Unknown integration")

    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == integration_key,
        )
        .first()
    )
    if row is not None:
        db.delete(row)
        db.commit()

    return {"disconnected": True, "key": integration_key}
