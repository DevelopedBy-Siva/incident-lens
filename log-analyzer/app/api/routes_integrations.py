"""API routes for managing per-project integrations (Grafana MCP, Supabase MCP, GitHub MCP, LangSmith)."""

from __future__ import annotations

from datetime import datetime, timezone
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
from app.shared.database import get_db

router = APIRouter()

MASKED_VALUE = "••••••"

DEFAULT_GRAFANA_TOOLS = [
    {"name": "search_logs", "description": "Query Loki application logs", "exposed": True},
    {"name": "query_metrics", "description": "Query Prometheus / Mimir metrics", "exposed": True},
    {"name": "get_traces", "description": "Inspect Tempo distributed traces", "exposed": True},
    {"name": "list_alerts", "description": "Read Grafana alert rules and states", "exposed": True},
]

DEFAULT_SUPABASE_TOOLS = [
    {"name": "get_connection_stats", "description": "Inspect pool utilization and active sessions", "exposed": True, "platform_locked": False},
    {"name": "get_lock_waits", "description": "Inspect blocked queries and lock waits", "exposed": True, "platform_locked": False},
    {"name": "get_slow_queries", "description": "Read pg_stat_statements top slow queries", "exposed": True, "platform_locked": False},
    {"name": "inspect_schema", "description": "Read-only schema and table metadata inspection", "exposed": True, "platform_locked": False},
    {"name": "execute_readonly_sql", "description": "Run read-only diagnostic SQL (disabled by default)", "exposed": False, "platform_locked": False, "disabled_by_default": True},
    {"name": "mutate_schema", "description": "Alter tables or drop indexes (blocked by platform policy)", "exposed": False, "platform_locked": True},
]

DEFAULT_GITHUB_TOOLS = [
    {"name": "list_commits", "description": "Inspect recent commits and deployment diffs", "exposed": True, "platform_locked": False},
    {"name": "get_file_contents", "description": "Read repository source files", "exposed": True, "platform_locked": False},
    {"name": "search_code", "description": "Search repository symbols and exception paths", "exposed": True, "platform_locked": False},
    {"name": "create_draft_pr", "description": "Open draft pull requests when remediation is enabled", "exposed": True, "platform_locked": False},
    {"name": "merge_pull_request", "description": "Merge pull requests (blocked by platform policy)", "exposed": False, "platform_locked": True},
]

INTEGRATION_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "key": "grafana_mcp",
        "name": "Grafana MCP",
        "description": "Observability alerts, logs, metrics, and traces",
        "required": True,
        "secret_fields": ("auth_token", "webhook_secret"),
        "default_tools": DEFAULT_GRAFANA_TOOLS,
    },
    {
        "key": "supabase_mcp",
        "name": "Supabase MCP",
        "description": "Database investigation in the controlled testbed",
        "required": False,
        "secret_fields": ("auth_token",),
        "default_tools": DEFAULT_SUPABASE_TOOLS,
    },
    {
        "key": "github_mcp",
        "name": "GitHub MCP",
        "description": "Code investigation and draft pull requests",
        "required": False,
        "secret_fields": ("auth_token",),
        "default_tools": DEFAULT_GITHUB_TOOLS,
    },
    {
        "key": "langsmith",
        "name": "LangSmith",
        "description": "Agent tracing and evaluations",
        "required": False,
        "secret_fields": ("api_key",),
        "default_tools": None,
    },
)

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


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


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
            cleaned = str(v).strip()
            if cleaned:
                merged[k] = cleaned
            else:
                merged.pop(k, None)
        else:
            merged[k] = v
    return merged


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

    if meta["default_tools"] is not None:
        config["tools"] = sanitize_mcp_tools_for_storage(
            key, stored.get("tools"), meta["default_tools"]
        )

    if key == "grafana_mcp":
        config.setdefault("provider", "grafana")
        config.setdefault("grafana_url", "")
        config.setdefault("loki_url", "")
        config.setdefault("mcp_endpoint", "")
        config.setdefault("service", "")
        config["webhook_url"] = f"/api/webhooks/grafana/{project.id}"
        connected = bool(
            row
            and row.enabled
            and (stored.get("grafana_url") or stored.get("mcp_endpoint"))
            and stored.get("auth_token")
        )
    elif key == "supabase_mcp":
        config.setdefault("project_ref", "")
        config.setdefault("endpoint", "")
        connected = bool(row and row.enabled and stored.get("endpoint"))
    elif key == "github_mcp":
        repos = config.get("repositories") or []
        config["repositories"] = repos
        config.setdefault("server_url", "")
        connected = bool(row and row.enabled and repos and stored.get("auth_token"))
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

    if integration_key == "github_mcp" and isinstance(merged.get("repositories"), str):
        merged["repositories"] = [
            r.strip() for r in merged["repositories"].split(",") if r.strip()
        ]

    if meta["default_tools"] is not None:
        merged["tools"] = sanitize_mcp_tools_for_storage(
            integration_key, merged.get("tools"), meta["default_tools"]
        )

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

    db.commit()
    db.refresh(row)
    return {"integration": _build_view(meta, project, row)}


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
            return {"valid": True, "message": "Grafana MCP credentials verified."}
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except LogSourceAuthenticationError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except LogSourceError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    if integration_key == "supabase_mcp":
        endpoint = str(merged.get("endpoint") or "").strip()
        if not endpoint.startswith(("http://", "https://")):
            raise HTTPException(
                status_code=422,
                detail="Supabase MCP server endpoint must start with http:// or https://",
            )
        tools = merged.get("tools") or DEFAULT_SUPABASE_TOOLS
        exposed = [t for t in tools if isinstance(t, dict) and t.get("exposed")]
        return {
            "valid": True,
            "message": f"Supabase MCP validated ({len(exposed)} tool(s) exposed).",
        }

    if integration_key == "github_mcp":
        repos = merged.get("repositories") or []
        if isinstance(repos, str):
            repos = [r.strip() for r in repos.split(",") if r.strip()]
        if not repos or not merged.get("auth_token"):
            raise HTTPException(
                status_code=422,
                detail="Select at least one repository (owner/repo) and provide a scoped GitHub token.",
            )
        return {
            "valid": True,
            "message": f"GitHub MCP validated for {len(repos)} repository(s).",
        }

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
