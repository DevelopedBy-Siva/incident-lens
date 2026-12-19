"""Centralized MCP tool authorization, runtime limits, and guardrail audit logging.

Security principles enforced here:
- MCP tool authorization is computed deterministically at execution time as the
  intersection of: (1) IncidentLens supported tools, (2) tools returned by the
  connected MCP server, (3) tools authorized for the project, and (4) tools
  permitted for the active workflow ("investigation" vs "remediation").
- Unverified MCP tool annotations (e.g., ``readOnlyHint``) are never trusted as
  security guarantees.
- Investigation workflows remain strictly read-only; write operations exist only
  in the separate remediation workflow under narrow GitHub scope.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, Mapping, Sequence
from urllib.parse import urlparse

from app.serving.supabase_sql_policy import (
    normalize_identifier_list,
    validate_readonly_postgres_sql,
)
from app.shared.langsmith import sanitize_sensitive_text, trace_stage

WorkflowScope = Literal["investigation", "remediation"]


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


def _float_env(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(0.5, float(raw))
    except ValueError:
        return default


# Configurable backend runtime execution defaults (Section 3 of Guardrails spec)
DEFAULT_MAX_TOOL_CALLS = _int_env("GUARDRAIL_MAX_TOOL_CALLS", 15)
DEFAULT_MAX_LLM_CALLS = _int_env("GUARDRAIL_MAX_LLM_CALLS", 8)
DEFAULT_INVESTIGATION_TIMEOUT_SECONDS = _float_env("GUARDRAIL_INVESTIGATION_TIMEOUT_SECONDS", 120.0)
DEFAULT_TOOL_TIMEOUT_SECONDS = _float_env("GUARDRAIL_TOOL_TIMEOUT_SECONDS", 15.0)
DEFAULT_MAX_TOTAL_TOKENS = _int_env("GUARDRAIL_MAX_TOTAL_TOKENS", 30_000)
DEFAULT_MAX_TELEMETRY_LOOKBACK_HOURS = _int_env("GUARDRAIL_MAX_TELEMETRY_LOOKBACK_HOURS", 24)
DEFAULT_MAX_DEPLOYMENT_LOOKBACK_DAYS = _int_env("GUARDRAIL_MAX_DEPLOYMENT_LOOKBACK_DAYS", 7)
DEFAULT_MAX_PRS_PER_INVESTIGATION = _int_env("GUARDRAIL_MAX_PRS_PER_INVESTIGATION", 1)
DEFAULT_MAX_DAILY_INVESTIGATIONS_PER_PROJECT = _int_env(
    "GUARDRAIL_MAX_DAILY_INVESTIGATIONS_PER_PROJECT", 20
)
DEFAULT_MAX_TOOL_OUTPUT_CHARS = _int_env("GUARDRAIL_MAX_TOOL_OUTPUT_CHARS", 32_000)


@dataclass(frozen=True)
class RuntimeGuardrailConfig:
    """Configurable runtime bounds for bounded LangGraph agent execution."""

    max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS
    max_llm_calls: int = DEFAULT_MAX_LLM_CALLS
    investigation_timeout_seconds: float = DEFAULT_INVESTIGATION_TIMEOUT_SECONDS
    tool_timeout_seconds: float = DEFAULT_TOOL_TIMEOUT_SECONDS
    max_total_tokens: int = DEFAULT_MAX_TOTAL_TOKENS
    max_telemetry_lookback_hours: int = DEFAULT_MAX_TELEMETRY_LOOKBACK_HOURS
    max_deployment_lookback_days: int = DEFAULT_MAX_DEPLOYMENT_LOOKBACK_DAYS
    max_prs_per_investigation: int = DEFAULT_MAX_PRS_PER_INVESTIGATION
    max_daily_investigations_per_project: int = DEFAULT_MAX_DAILY_INVESTIGATIONS_PER_PROJECT
    max_tool_output_chars: int = DEFAULT_MAX_TOOL_OUTPUT_CHARS


# Platform tool catalog & strict prohibition lists
INVESTIGATION_TOOL_CATALOG: dict[str, frozenset[str]] = {
    "telemetry": frozenset({"search_logs", "list_metrics", "get_metrics", "get_deployments", "get_traces"}),
    "grafana_mcp": frozenset(
        {
            "search_logs", "list_metrics", "get_metrics", "query_metrics", "get_traces", "get_deployments", "list_alerts", "get_alert_details",
            "query_loki_logs", "query_prometheus", "search_tempo_traces", "get_tempo_trace", "alerting_rules_read",
        }
    ),
    "supabase_mcp": frozenset(
        {
            # Internal IncidentLens Supabase capabilities
            "inspect_schema",
            "get_connection_stats",
            "get_lock_waits",
            "get_slow_queries",
            "execute_readonly_sql",
            "get_database_logs",
            "get_database_advisors",
            # Official remote Supabase MCP read-only/diagnostic tools
            "list_tables",
            "execute_sql",
            "get_logs",
            "query_logs",
            "get_advisors",
        }
    ),
    "github_mcp": frozenset({"list_commits", "get_file_contents", "search_code"}),
}

REMEDIATION_TOOL_CATALOG: dict[str, frozenset[str]] = {
    "github_mcp": frozenset({"create_branch", "commit_patch", "create_draft_pr"}),
}

# Tools banned at platform level regardless of project config or MCP annotations
PROHIBITED_TOOLS: frozenset[str] = frozenset(
    {
        # Grafana / observability mutations
        "update_dashboard",
        "delete_dashboard",
        "create_alert_rule",
        "update_alert_rule",
        "delete_alert_rule",
        "modify_datasource",
        "delete_datasource",
        "restart_service",
        "scale_cluster",
        # Supabase / database mutations & admin
        "mutate_schema",
        "run_migration",
        "apply_migration",
        "execute_write_sql",
        "manage_users",
        "delete_data",
        "drop_table",
        "create_project",
        "delete_project",
        "pause_project",
        "restore_project",
        "create_branch",
        "delete_branch",
        "merge_branch",
        "rebase_branch",
        "reset_branch",
        "deploy_edge_function",
        "create_function",
        "delete_function",
        "get_anon_key",
        "get_publishable_keys",
        "get_project_url",
        "list_projects",
        "list_organizations",
        "set_secrets",
        "get_secrets",
        "list_secrets",
        "storage_upload",
        "storage_delete",
        # GitHub dangerous mutations
        "merge_pull_request",
        "push_protected_branch",
        "force_push",
        "delete_repository",
        "modify_permissions",
        "deploy_production",
    }
)

# Tools disabled by default unless explicitly opted in by the project
DISABLED_BY_DEFAULT_TOOLS: frozenset[str] = frozenset({"execute_readonly_sql"})

# Protected branches and paths that remediation patches may never modify
PROTECTED_BRANCHES: frozenset[str] = frozenset({"main", "master", "prod", "production"})
PROTECTED_PATH_PREFIXES: tuple[str, ...] = (
    ".github/",
    ".gitlab",
    "terraform/",
    "k8s/",
    "helm/",
    "infra/",
    "deploy/",
    "secrets/",
    "credentials/",
    "app/shared/migrations/",
    "log-analyzer/app/shared/migrations/",
)
PROTECTED_EXACT_FILENAMES: frozenset[str] = frozenset(
    {
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        ".env",
        ".env.example",
        ".env.production",
        "mcp_guardrails.py",
        "policy.py",
        "report_validator.py",
        "incident_policy.py",
        "langsmith.py",
    }
)
PROTECTED_PATH_TOKENS: tuple[str, ...] = (
    ".env",
    "secret",
    "credential",
    "guardrail",
    "workflow",
    "policy",
)

# Read-only SQL checks for Supabase MCP (defense in depth)
_SQL_FORBIDDEN_KEYWORDS = re.compile(
    r"\b(insert|update|delete|drop|alter|create|truncate|grant|revoke|copy|call|execute|do|set\s+role|vacuum|attach)\b",
    re.IGNORECASE,
)
_SQL_SENSITIVE_TABLES = re.compile(
    r"\b(pg_authid|pg_shadow|auth\.users|users|passwords|tokens|api_keys|credentials|payments|cards|credit_cards)\b",
    re.IGNORECASE,
)
_REPO_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$")
_DEFAULT_ALLOWED_LOG_TOOLS = frozenset({"search_logs", "list_metrics", "get_metrics", "get_deployments", "get_traces"})
DIRECT_GRAFANA_API_TOOLS: frozenset[str] = frozenset({"search_logs"})
SUPABASE_ALLOWED_LOG_SOURCES: frozenset[str] = frozenset({"postgres", "api"})
IntegrationMode = Literal["direct_api", "mcp"]


def _supported_tools_for_workflow(workflow: WorkflowScope) -> frozenset[str]:
    catalog = INVESTIGATION_TOOL_CATALOG if workflow == "investigation" else REMEDIATION_TOOL_CATALOG
    union: set[str] = set()
    for tool_set in catalog.values():
        union.update(tool_set)
    return frozenset(union)


def _tool_provider(tool_name: str) -> str | None:
    for provider, names in INVESTIGATION_TOOL_CATALOG.items():
        if tool_name in names and provider != "telemetry":
            return provider
    for provider, names in REMEDIATION_TOOL_CATALOG.items():
        if tool_name in names:
            return provider
    if tool_name in _DEFAULT_ALLOWED_LOG_TOOLS:
        return "grafana_mcp"
    return None


@dataclass(frozen=True)
class ToolAuthorizationContext:
    """Four-way tool authorization context for a single project & workflow."""

    project_id: str | None = None
    workflow: WorkflowScope = "investigation"
    server_tool_names: Mapping[str, frozenset[str]] = field(default_factory=dict)
    project_authorized_tools: Mapping[str, frozenset[str]] = field(default_factory=dict)
    provider_modes: Mapping[str, IntegrationMode] = field(default_factory=dict)
    allowed_repositories: frozenset[str] = frozenset()
    allowed_grafana_sources: frozenset[str] = frozenset()
    allowed_supabase_refs: frozenset[str] = frozenset()
    allowed_supabase_schemas: frozenset[str] = frozenset({"public"})
    allowed_supabase_tables: frozenset[str] = frozenset()
    allowed_supabase_log_sources: frozenset[str] = SUPABASE_ALLOWED_LOG_SOURCES
    allowed_services: frozenset[str] = frozenset()
    strict_mcp_intersection: bool = False

    @classmethod
    def from_project_integrations(
        cls,
        *,
        project_id: str | None,
        workflow: WorkflowScope = "investigation",
        integrations: Sequence[Any] = (),
        allowed_services: Sequence[str] = (),
        server_tool_name_overrides: Mapping[str, Sequence[str]] | None = None,
        strict_mcp_intersection: bool = False,
    ) -> "ToolAuthorizationContext":
        server_tools: dict[str, frozenset[str]] = {}
        project_authorized: dict[str, frozenset[str]] = {}
        provider_modes: dict[str, IntegrationMode] = {}
        repos: set[str] = set()
        grafana_sources: set[str] = set()
        supabase_refs: set[str] = set()
        supabase_schemas: set[str] = set()
        supabase_tables: set[str] = set()
        supabase_log_sources: set[str] = set()

        for row in integrations:
            int_type = getattr(row, "integration_type", None) or (
                row.get("integration_type") if isinstance(row, Mapping) else None
            )
            enabled = getattr(row, "enabled", None)
            if enabled is None and isinstance(row, Mapping):
                enabled = row.get("enabled", True)
            cfg = getattr(row, "config_json", None)
            if cfg is None and isinstance(row, Mapping):
                cfg = row.get("config_json") or row.get("config") or {}
            cfg = dict(cfg or {})
            if not int_type or not enabled:
                continue

            is_direct_grafana = (
                int_type == "grafana_mcp"
                and workflow == "investigation"
                and not str(cfg.get("mcp_endpoint") or "").strip()
                and bool(str(cfg.get("grafana_url") or cfg.get("loki_url") or "").strip())
            )
            # Draft PR creation uses the platform's bounded GitHub REST client
            # when no remote MCP endpoint is configured. Keep repository and
            # credential checks in force for this direct execution mode.
            is_direct_github = (
                int_type == "github_mcp"
                and workflow == "remediation"
                and not str(cfg.get("server_url") or "").strip()
                and bool(str(cfg.get("auth_token") or "").strip())
            )
            if int_type in {"grafana_mcp", "supabase_mcp", "github_mcp"}:
                provider_modes[int_type] = "direct_api" if (is_direct_grafana or is_direct_github) else "mcp"

            configured_tools = cfg.get("tools")
            auth_set: set[str] = set()
            if isinstance(configured_tools, list) and configured_tools:
                for entry in configured_tools:
                    if not isinstance(entry, Mapping):
                        continue
                    t_name = str(entry.get("name") or "").strip()
                    if not t_name or t_name in PROHIBITED_TOOLS:
                        continue
                    is_approved = entry.get("available")
                    if is_approved is None:
                        is_approved = entry.get("exposed", True)
                    if not bool(is_approved):
                        continue
                    supported = (
                        DIRECT_GRAFANA_API_TOOLS
                        if is_direct_grafana
                        else REMEDIATION_TOOL_CATALOG.get(int_type, frozenset())
                        if is_direct_github
                        else INVESTIGATION_TOOL_CATALOG.get(int_type, frozenset())
                    )
                    if workflow == "remediation":
                        supported = supported | REMEDIATION_TOOL_CATALOG.get(int_type, frozenset())
                    if t_name in supported:
                        auth_set.add(t_name)
            elif is_direct_grafana:
                auth_set.update(DIRECT_GRAFANA_API_TOOLS)
            elif is_direct_github:
                auth_set.update(REMEDIATION_TOOL_CATALOG.get(int_type, frozenset()))
            elif not strict_mcp_intersection:
                defaults = INVESTIGATION_TOOL_CATALOG.get(int_type, frozenset())
                auth_set.update(t for t in defaults if t not in DISABLED_BY_DEFAULT_TOOLS)
                if workflow == "remediation":
                    auth_set.update(REMEDIATION_TOOL_CATALOG.get(int_type, frozenset()))

            # Map alias query_metrics <-> get_metrics only for Grafana MCP (not logs-only direct API)
            if int_type == "grafana_mcp" and not is_direct_grafana:
                if "query_metrics" in auth_set:
                    auth_set.update({"get_metrics", "list_metrics"})
                if "get_metrics" in auth_set:
                    auth_set.update({"query_metrics", "list_metrics"})

            project_authorized[int_type] = frozenset(auth_set - PROHIBITED_TOOLS)

            if is_direct_grafana or is_direct_github:
                server_tools[int_type] = project_authorized[int_type]
            elif server_tool_name_overrides and int_type in server_tool_name_overrides:
                server_tools[int_type] = frozenset(server_tool_name_overrides[int_type])
            elif isinstance(cfg.get("server_tool_names"), list):
                server_tools[int_type] = frozenset(
                    str(t).strip() for t in cfg["server_tool_names"] if str(t).strip()
                )
            elif strict_mcp_intersection:
                server_tools[int_type] = frozenset()
            else:
                # Default to platform-supported non-prohibited catalog when server manifest is implicit
                supported = set(INVESTIGATION_TOOL_CATALOG.get(int_type, frozenset()))
                if workflow == "remediation":
                    supported.update(REMEDIATION_TOOL_CATALOG.get(int_type, frozenset()))
                server_tools[int_type] = frozenset(supported)

            if int_type == "github_mcp":
                raw_repos = cfg.get("repositories") or []
                if cfg.get("repository_owner") and cfg.get("repository_name"):
                    raw_repos = [f"{cfg['repository_owner']}/{cfg['repository_name']}"]
                if isinstance(raw_repos, str):
                    raw_repos = [r.strip() for r in raw_repos.split(",") if r.strip()]
                for repo in raw_repos:
                    cleaned = str(repo).strip()
                    if _REPO_PATTERN.match(cleaned):
                        repos.add(cleaned.lower())

            if int_type == "grafana_mcp":
                for field_name in (
                    "grafana_url", "loki_url", "mcp_endpoint", "datasource_uid",
                    "loki_datasource_uid", "prometheus_datasource_uid", "tempo_datasource_uid",
                ):
                    raw_val = str(cfg.get(field_name) or "").strip()
                    if raw_val:
                        grafana_sources.add(raw_val)
                        parsed = urlparse(raw_val)
                        if parsed.netloc:
                            grafana_sources.add(parsed.netloc.lower())
                if cfg.get("service"):
                    grafana_sources.add(str(cfg["service"]).strip().lower())

            if int_type == "supabase_mcp":
                ref = str(cfg.get("project_ref") or "").strip()
                if ref:
                    supabase_refs.add(ref.lower())
                try:
                    supabase_schemas.update(normalize_identifier_list(cfg.get("allowed_schemas")) or ["public"])
                except ValueError:
                    supabase_schemas.add("public")
                try:
                    supabase_tables.update(
                        normalize_identifier_list(cfg.get("allowed_tables"), allow_qualified=True)
                    )
                except ValueError:
                    pass
                raw_log_sources = cfg.get("allowed_log_sources") or ()
                if isinstance(raw_log_sources, str):
                    raw_log_sources = [s.strip() for s in raw_log_sources.split(",") if s.strip()]
                for src in raw_log_sources:
                    cleaned_src = str(src).strip().lower()
                    if cleaned_src in SUPABASE_ALLOWED_LOG_SOURCES:
                        supabase_log_sources.add(cleaned_src)

        return cls(
            project_id=project_id,
            workflow=workflow,
            server_tool_names=server_tools,
            project_authorized_tools=project_authorized,
            provider_modes=provider_modes,
            allowed_repositories=frozenset(repos),
            allowed_grafana_sources=frozenset(grafana_sources),
            allowed_supabase_refs=frozenset(supabase_refs),
            allowed_supabase_schemas=frozenset(supabase_schemas or {"public"}),
            allowed_supabase_tables=frozenset(supabase_tables),
            allowed_supabase_log_sources=frozenset(supabase_log_sources or SUPABASE_ALLOWED_LOG_SOURCES),
            allowed_services=frozenset(str(s).strip() for s in allowed_services if str(s).strip()),
            strict_mcp_intersection=strict_mcp_intersection,
        )


@dataclass(frozen=True)
class AuthorizationDecision:
    """Result of execution-time MCP tool authorization + argument validation."""

    allowed: bool
    event_type: str
    reason: str
    tool_name: str
    provider: str | None = None


def authorize_tool_call(
    *,
    tool_name: str,
    arguments: Mapping[str, Any] | None,
    auth_context: ToolAuthorizationContext | None,
    tool_annotations: Mapping[str, Any] | None = None,
    workflow: WorkflowScope = "investigation",
) -> AuthorizationDecision:
    """Enforce 4-way MCP tool authorization and argument validation at execution time.

    ``tool_annotations`` (such as MCP ``readOnlyHint=True``) are deliberately ignored
    for security decisions so untrusted server metadata can never bypass IncidentLens policy.
    """
    _ = tool_annotations  # Never trust MCP tool hints/annotations as security guarantees.
    cleaned_name = str(tool_name or "").strip()
    args = dict(arguments or {})

    if not cleaned_name:
        return AuthorizationDecision(
            allowed=False,
            event_type="tool_authorization_denied",
            reason="Empty tool name is not permitted.",
            tool_name=cleaned_name,
        )

    if cleaned_name in PROHIBITED_TOOLS:
        return AuthorizationDecision(
            allowed=False,
            event_type="tool_authorization_denied",
            reason=f"Tool {cleaned_name!r} is permanently prohibited by platform policy.",
            tool_name=cleaned_name,
            provider=_tool_provider(cleaned_name),
        )

    effective_workflow: WorkflowScope = auth_context.workflow if auth_context else workflow
    supported_for_workflow = _supported_tools_for_workflow(effective_workflow)
    if cleaned_name not in supported_for_workflow:
        return AuthorizationDecision(
            allowed=False,
            event_type="tool_authorization_denied",
            reason=f"Tool {cleaned_name!r} is not permitted for {effective_workflow} workflow.",
            tool_name=cleaned_name,
            provider=_tool_provider(cleaned_name),
        )

    provider = _tool_provider(cleaned_name)

    # Argument-level security validation (cross-project ownership & dangerous inputs)
    if auth_context:
        requested_project = str(args.get("project_id") or "").strip()
        if requested_project and auth_context.project_id and requested_project != auth_context.project_id:
            return AuthorizationDecision(
                allowed=False,
                event_type="tool_authorization_denied",
                reason=f"Cross-project access rejected (requested project {requested_project!r}).",
                tool_name=cleaned_name,
                provider=provider,
            )

        requested_repo = str(args.get("repository") or args.get("repo") or "").strip().lower()
        if requested_repo:
            if not _REPO_PATTERN.match(requested_repo):
                return AuthorizationDecision(
                    allowed=False,
                    event_type="invalid_tool_arguments",
                    reason=f"Invalid repository format {requested_repo!r}.",
                    tool_name=cleaned_name,
                    provider=provider,
                )
            if auth_context.allowed_repositories and requested_repo not in auth_context.allowed_repositories:
                return AuthorizationDecision(
                    allowed=False,
                    event_type="tool_authorization_denied",
                    reason=f"Cross-project repository access rejected for {requested_repo!r}.",
                    tool_name=cleaned_name,
                    provider=provider,
                )
            if provider == "github_mcp" and not auth_context.allowed_repositories and auth_context.strict_mcp_intersection:
                return AuthorizationDecision(
                    allowed=False,
                    event_type="tool_authorization_denied",
                    reason="No repositories are authorized for this project's GitHub MCP integration.",
                    tool_name=cleaned_name,
                    provider=provider,
                )

        requested_ds = str(
            args.get("datasource_uid") or args.get("datasourceUid") or args.get("datasourceUID")
            or args.get("grafana_url") or ""
        ).strip()
        if requested_ds and auth_context.allowed_grafana_sources:
            parsed_ds = urlparse(requested_ds)
            ds_host = parsed_ds.netloc.lower() if parsed_ds.netloc else ""
            if (
                requested_ds not in auth_context.allowed_grafana_sources
                and (not ds_host or ds_host not in auth_context.allowed_grafana_sources)
            ):
                return AuthorizationDecision(
                    allowed=False,
                    event_type="tool_authorization_denied",
                    reason=f"Cross-project Grafana data source {requested_ds!r} rejected.",
                    tool_name=cleaned_name,
                    provider=provider,
                )
        elif requested_ds and auth_context.strict_mcp_intersection and provider == "grafana_mcp":
            return AuthorizationDecision(
                allowed=False,
                event_type="tool_authorization_denied",
                reason="No Grafana datasource UID is authorized for this project's MCP integration.",
                tool_name=cleaned_name,
                provider=provider,
            )

        requested_ref = str(args.get("project_ref") or args.get("project_id") or "").strip().lower()
        if requested_ref and provider == "supabase_mcp":
            if auth_context.allowed_supabase_refs:
                if requested_ref not in auth_context.allowed_supabase_refs:
                    return AuthorizationDecision(
                        allowed=False,
                        event_type="tool_authorization_denied",
                        reason=f"Cross-project Supabase project_ref {requested_ref!r} rejected.",
                        tool_name=cleaned_name,
                        provider=provider,
                    )
            elif auth_context.strict_mcp_intersection:
                return AuthorizationDecision(
                    allowed=False,
                    event_type="tool_authorization_denied",
                    reason="No Supabase project_ref is authorized for this project's MCP integration.",
                    tool_name=cleaned_name,
                    provider=provider,
                )

        requested_service = str(args.get("service") or "").strip()
        if requested_service and provider != "supabase_mcp" and auth_context.allowed_services:
            if requested_service not in auth_context.allowed_services:
                return AuthorizationDecision(
                    allowed=False,
                    event_type="invalid_tool_arguments",
                    reason=f"service {requested_service!r} is outside allowed scope.",
                    tool_name=cleaned_name,
                    provider=provider,
                )

    # Check endpoint tool exposure after validating resource ownership so a
    # cross-project request is consistently rejected for the ownership reason.
    if auth_context and auth_context.strict_mcp_intersection:
        if not provider:
            return AuthorizationDecision(
                allowed=False, event_type="tool_authorization_denied",
                reason=f"Tool {cleaned_name!r} has no authorized MCP provider.",
                tool_name=cleaned_name,
            )
        mode = auth_context.provider_modes.get(provider)
        authorized = auth_context.project_authorized_tools.get(provider, frozenset())
        remote_aliases = {
            "search_logs": {"query_loki_logs"},
            "get_metrics": {"query_prometheus"},
            "list_metrics": {"query_prometheus"},
            "query_metrics": {"query_prometheus"},
            "get_traces": {"search_tempo_traces", "get_tempo_trace"},
            "get_alert_details": {"alerting_rules_read"},
            "list_alerts": {"alerting_rules_read"},
            "inspect_schema": {"list_tables", "inspect_schema"},
            "execute_readonly_sql": {"execute_sql", "execute_readonly_sql"},
            "get_connection_stats": {"execute_sql", "get_connection_stats"},
            "get_lock_waits": {"execute_sql", "get_lock_waits"},
            "get_slow_queries": {"execute_sql", "get_slow_queries"},
            "get_database_logs": {"get_logs", "query_logs"},
            "get_database_advisors": {"get_advisors"},
            "search_code": {"search_code"},
            "get_file_contents": {"get_file_contents"},
            "list_commits": {"list_commits"},
        }
        alias_provider = provider in {"grafana_mcp", "supabase_mcp", "github_mcp"}
        remotely_approved = bool(remote_aliases.get(cleaned_name, set()) & set(authorized))
        if mode == "direct_api":
            if cleaned_name not in authorized and not (alias_provider and remotely_approved):
                return AuthorizationDecision(
                    allowed=False, event_type="tool_authorization_denied",
                    reason=f"Tool {cleaned_name!r} is not implemented or authorized for direct {provider} API access.",
                    tool_name=cleaned_name, provider=provider,
                )
        else:
            server_tool_names = auth_context.server_tool_names.get(provider, frozenset())
            mapped_server_tool = bool(remote_aliases.get(cleaned_name, set()) & set(server_tool_names))
            if cleaned_name not in server_tool_names and not (alias_provider and mapped_server_tool):
                return AuthorizationDecision(
                    allowed=False, event_type="tool_authorization_denied",
                    reason=f"Tool {cleaned_name!r} was not returned by the connected {provider} MCP server.",
                    tool_name=cleaned_name, provider=provider,
                )
            if cleaned_name not in authorized and not (
                alias_provider and remotely_approved
            ):
                return AuthorizationDecision(
                    allowed=False, event_type="tool_authorization_denied",
                    reason=f"Tool {cleaned_name!r} is not authorized for this project on {provider}.",
                    tool_name=cleaned_name, provider=provider,
                )

    # Database SQL safety guard (PostgreSQL AST parser + schema/table scope)
    has_sql_arg = "sql" in args or (provider == "supabase_mcp" and "query" in args)
    if cleaned_name == "execute_sql" and not has_sql_arg:
        return AuthorizationDecision(
            allowed=False,
            event_type="invalid_tool_arguments",
            reason="SQL query must not be empty.",
            tool_name=cleaned_name,
            provider=provider,
        )
    if has_sql_arg or (cleaned_name == "execute_readonly_sql" and args):
        sql_text = str(args.get("sql") or args.get("query") or "").strip()
        if not sql_text:
            return AuthorizationDecision(
                allowed=False,
                event_type="invalid_tool_arguments",
                reason="SQL query must not be empty.",
                tool_name=cleaned_name,
                provider=provider,
            )
        allowed_schemas = (
            auth_context.allowed_supabase_schemas
            if auth_context and auth_context.allowed_supabase_schemas
            else frozenset({"public"})
        )
        allowed_tables = (
            auth_context.allowed_supabase_tables
            if auth_context
            else frozenset()
        )
        sql_decision = validate_readonly_postgres_sql(
            sql_text,
            allowed_schemas=allowed_schemas,
            allowed_tables=allowed_tables,
            allow_diagnostic_views=True,
        )
        if not sql_decision.allowed:
            ev_type = (
                "invalid_sql_query"
                if getattr(sql_decision, "rejection_kind", "security") == "query_constraint"
                else "tool_authorization_denied"
            )
            return AuthorizationDecision(
                allowed=False,
                event_type=ev_type,
                reason=sql_decision.reason,
                tool_name=cleaned_name,
                provider=provider,
            )

    if cleaned_name in {"get_database_logs", "get_logs", "query_logs"}:
        if auth_context and auth_context.strict_mcp_intersection and not auth_context.allowed_supabase_refs:
            return AuthorizationDecision(
                allowed=False,
                event_type="tool_authorization_denied",
                reason="No Supabase project_ref is authorized for database log retrieval.",
                tool_name=cleaned_name,
                provider=provider,
            )
        raw_log_source = args.get("log_source") if args.get("log_source") is not None else args.get("service")
        if raw_log_source is not None:
            log_svc = str(raw_log_source).strip().lower()
            allowed_log_sources = (
                auth_context.allowed_supabase_log_sources
                if auth_context and auth_context.allowed_supabase_log_sources
                else SUPABASE_ALLOWED_LOG_SOURCES
            )
            if not log_svc or log_svc not in allowed_log_sources:
                return AuthorizationDecision(
                    allowed=False,
                    event_type="tool_authorization_denied",
                    reason=(
                        f"Supabase log source {log_svc!r} is outside allowed log sources "
                        f"({', '.join(sorted(allowed_log_sources))})."
                    ),
                    tool_name=cleaned_name,
                    provider=provider,
                )

    return AuthorizationDecision(
        allowed=True,
        event_type="tool_authorization_allowed",
        reason=f"Tool {cleaned_name!r} authorized for {effective_workflow} workflow.",
        tool_name=cleaned_name,
        provider=provider,
    )


def validate_patch_paths(changed_paths: Sequence[str]) -> tuple[bool, list[str]]:
    """Verify patch modifies only permitted application source or test files."""
    if not changed_paths:
        return False, ["Patch modifies no files."]

    violations: list[str] = []
    for raw_path in changed_paths:
        raw_str = str(raw_path or "").strip().replace("\\", "/")
        if raw_str.startswith("/"):
            violations.append(f"Unsafe path {raw_path!r}")
            continue
        norm = raw_str
        while norm.startswith("./"):
            norm = norm[2:]
        lowered = norm.lower()
        if not norm or ".." in norm.split("/"):
            violations.append(f"Unsafe path {raw_path!r}")
            continue
        basename = lowered.rsplit("/", 1)[-1]
        if basename in PROTECTED_EXACT_FILENAMES:
            violations.append(f"Protected file cannot be modified: {raw_path}")
            continue
        if any(lowered.startswith(prefix) for prefix in PROTECTED_PATH_PREFIXES):
            violations.append(f"Protected directory cannot be modified: {raw_path}")
            continue
        if any(tok in lowered for tok in PROTECTED_PATH_TOKENS):
            violations.append(f"Protected security/config file cannot be modified: {raw_path}")
            continue

    return len(violations) == 0, violations


def build_guardrail_event(
    *,
    event_type: str,
    outcome: str,
    reason: str,
    project_id: str | None = None,
    incident_id: str | None = None,
    investigation_id: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a sanitized, auditable guardrail event dictionary."""
    safe_details: dict[str, Any] = {}
    for k, v in (details or {}).items():
        key = str(k)
        if any(frag in key.lower() for frag in ("token", "secret", "password", "api_key", "dsn")):
            continue
        safe_details[key] = sanitize_sensitive_text(v) if isinstance(v, str) else v

    return {
        "event_type": event_type,
        "outcome": outcome,
        "reason": sanitize_sensitive_text(reason),
        "project_id": project_id,
        "incident_id": incident_id,
        "investigation_id": investigation_id,
        "details": safe_details,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def emit_guardrail_event(
    *,
    events_sink: list[dict[str, Any]] | None,
    event_type: str,
    outcome: str,
    reason: str,
    project_id: str | None = None,
    incident_id: str | None = None,
    investigation_id: str | None = None,
    workflow_name: str = "agentic_investigation",
    model_name: str = "deterministic",
    model_provider: str | None = None,
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Record a guardrail event to the investigation audit list and LangSmith trace."""
    event = build_guardrail_event(
        event_type=event_type,
        outcome=outcome,
        reason=reason,
        project_id=project_id,
        incident_id=incident_id,
        investigation_id=investigation_id,
        details=details,
    )
    if events_sink is not None:
        events_sink.append(event)

    if investigation_id:
        with trace_stage(
            stage_name="guardrail_decision",
            investigation_id=investigation_id,
            workflow_name=workflow_name,
            model_name=model_name,
            model_provider=model_provider,
            inputs={
                "event_type": event_type,
                "outcome": outcome,
                "reason": event["reason"],
                "project_id": project_id,
                "incident_id": incident_id,
                **(event["details"] or {}),
            },
        ) as run:
            if run is not None and hasattr(run, "end"):
                run.end(outputs={"event_type": event_type, "outcome": outcome, "reason": event["reason"]})

    return event


def sanitize_mcp_tools_for_storage(
    integration_key: str,
    discovered_tools: list[dict[str, Any]] | None,
    approved_tool_names: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Keep real schemas; availability requires both platform and project approval."""
    supported = set(INVESTIGATION_TOOL_CATALOG.get(integration_key, ()))
    supported.update(REMEDIATION_TOOL_CATALOG.get(integration_key, ()))

    catalog = discovered_tools or []
    sanitized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in catalog:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        if not name or len(name) > 128 or name in seen:
            continue
        seen.add(name)

        prohibited = name in PROHIBITED_TOOLS
        unsupported = name not in supported
        schema = entry.get("inputSchema") or entry.get("input_schema") or {"type": "object"}
        github_ref_scoping_unsupported = integration_key == "github_mcp" and name in {"search_code", "get_file_contents", "list_commits"} and not (
            isinstance((schema.get("properties") or {}), Mapping)
            and ({"ref", "sha"} & set((schema.get("properties") or {}).keys()))
        )
        if integration_key == "github_mcp" and name == "search_code":
            github_ref_scoping_unsupported = not (
                isinstance((schema.get("properties") or {}), Mapping)
                and "ref" in (schema.get("properties") or {})
            )
        disabled_by_default = name in DISABLED_BY_DEFAULT_TOOLS
        locked = prohibited or unsupported or github_ref_scoping_unsupported
        # Neither remote annotations nor project UI toggles grant access.
        available = not locked and name in set(approved_tool_names)
        description = str(entry.get("description") or "")[:2000]
        item = {
            "name": name,
            "description": description,
            "inputSchema": entry.get("inputSchema") or entry.get("input_schema") or {"type": "object"},
            "outputSchema": entry.get("outputSchema") or entry.get("output_schema"),
            "transport": "mcp",
            "available": available,
            "platform_locked": locked,
            "disabled_by_default": disabled_by_default,
        }
        if prohibited:
            item["lock_reason"] = "Blocked by platform safety policy."
        elif unsupported:
            item["lock_reason"] = "IncidentLens does not support executing this tool."
        elif github_ref_scoping_unsupported:
            item["lock_reason"] = "Discovered tool schema cannot enforce the authorized ref."
        sanitized.append(item)
    return sanitized
