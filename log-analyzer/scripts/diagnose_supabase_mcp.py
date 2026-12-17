"""No-LLM live verification of registered Supabase MCP investigation tools."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

_ROOT = Path.cwd() if Path(__file__).name == "<stdin>" else Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.control.models import Project, ProjectIntegration
from app.serving import tools as investigation_tools
from app.serving.agentic_investigator import _authorized_tools_for_model
from app.serving.mcp_guardrails import ToolAuthorizationContext, authorize_tool_call
from app.serving.mcp_runtime import MCPSessionPool, build_auth_headers, execute_authorized_integration_tool
from app.serving.supabase_sql_policy import (
    platform_database_project_ref,
    validate_and_normalize_supabase_config,
)
from app.serving.tools import build_investigation_tools
from app.shared.database import SessionLocal
from app.shared.langsmith import sanitize_sensitive_text
from app.shared.schemas import IncidentInput


def _records(result: dict) -> list[dict]:
    output = result.get("output")
    return output.get("records") or [] if isinstance(output, dict) else []


def _summarize_result(label: str, result: dict, captured: dict | None, secrets: tuple[str, ...]) -> dict:
    output = result.get("output") if isinstance(result.get("output"), dict) else {}
    activity = output.get("activity") if isinstance(output, dict) else None
    records = _records(result)
    sample = None
    if records:
        rec = records[0]
        meta = rec.get("metadata") or {}
        sample = {
            "evidence_id": rec.get("evidence_id"),
            "source_type": rec.get("source_type"),
            "source": rec.get("source"),
            "timestamp": rec.get("timestamp"),
            "summary": sanitize_sensitive_text(str(rec.get("summary") or ""), extra_secrets=secrets)[:200],
            "observation_kind": meta.get("observation_kind"),
            "timestamp_semantics": meta.get("timestamp_semantics"),
            "transaction_created_at": meta.get("transaction_created_at"),
            "current_observed_status": meta.get("current_observed_status"),
            "status_semantics": meta.get("status_semantics"),
            "advisor_type": meta.get("advisor_type"),
            "advisor_level": meta.get("advisor_level"),
            "log_source": meta.get("log_source"),
            "provider": meta.get("provider"),
            "remote_tool": meta.get("remote_tool"),
            "provenance": meta.get("provenance"),
            "schema_name": meta.get("schema_name"),
            "table_name": meta.get("table_name"),
            "project_ref": meta.get("project_ref"),
            "result_row_count": meta.get("result_row_count"),
            "returned_row_count": meta.get("returned_row_count"),
            "truncated": meta.get("truncated"),
        }
    return {
        "request": label,
        "remote_tool_name": (activity or {}).get("remote_tool_name") or (captured or {}).get("remote_tool_name"),
        "transport": (activity or {}).get("transport") or (captured or {}).get("transport"),
        "execution_status": result.get("status"),
        "duration_ms": (activity or {}).get("duration_ms") or (captured or {}).get("duration_ms"),
        "returned_record_count": len(records),
        "normalized_evidence_record_count": len(result.get("evidence_ids") or []),
        "representative_evidence": sample,
        "error": sanitize_sensitive_text(str(result.get("error") or ""), extra_secrets=secrets)[:240]
        if result.get("error")
        else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--order-id", default="")
    args = parser.parse_args()

    db = SessionLocal()
    runtime = None
    try:
        project = db.query(Project).filter(Project.id == args.project_id).first()
        integration = (
            db.query(ProjectIntegration)
            .filter(
                ProjectIntegration.project_id == args.project_id,
                ProjectIntegration.integration_type == "supabase_mcp",
                ProjectIntegration.enabled.is_(True),
            )
            .first()
        )
        if not project or not integration:
            raise RuntimeError("Project or enabled Supabase MCP integration was not found in the saved configuration.")

        raw_cfg = dict(integration.config_json or {})
        validated_cfg = validate_and_normalize_supabase_config(raw_cfg, require_endpoint=True)
        integrations = db.query(ProjectIntegration).filter(ProjectIntegration.project_id == project.id).all()
        secrets = tuple(
            str(v)
            for v in (raw_cfg.get("auth_token"), *(dict(raw_cfg.get("auth_headers") or {}).values()))
            if v and len(str(v)) >= 6
        )

        # Minimal dummy ScenarioEnvironment-compatible carrier for build_investigation_tools
        scenario_stub = SimpleNamespace(
            scenario_id="supabase-mcp-diagnostic",
            allowed_services=("checkout", "payment", "inventory"),
            is_source_unavailable=lambda _src: True,
            get_initial_incident=lambda: IncidentInput(
                incident_id="diag-supabase",
                project_id=project.id,
                source="checkout",
                environment="demo",
                signature="supabase diagnostic",
            ),
        )
        auth = ToolAuthorizationContext.from_project_integrations(
            project_id=project.id,
            integrations=integrations,
            allowed_services=("checkout", "payment", "inventory"),
            strict_mcp_intersection=True,
        )
        investigation_id = f"supabase-mcp-diagnostic-{project.id}"
        runtime = MCPSessionPool()
        captured_calls: list[dict] = []
        original_execute = investigation_tools.execute_authorized_integration_tool

        def capture_execute(*call_args, **call_kwargs):
            response = original_execute(*call_args, **call_kwargs)
            activity = response.get("activity") or {}
            captured_calls.append(
                {
                    "remote_tool_name": activity.get("remote_tool_name"),
                    "transport": activity.get("transport"),
                    "duration_ms": activity.get("duration_ms"),
                    "result_status": activity.get("result_status"),
                }
            )
            return response

        investigation_tools.execute_authorized_integration_tool = capture_execute
        try:
            headers = build_auth_headers(validated_cfg, "supabase_mcp")
            discovery = runtime.discover(
                project_id=project.id,
                integration_id=integration.id,
                investigation_id=investigation_id,
                endpoint=str(validated_cfg["endpoint"]),
                headers=headers,
            )
            meta = runtime.session_metadata(
                project_id=project.id,
                integration_id=integration.id,
                investigation_id=investigation_id,
            )

            tools = {
                tool.name: tool
                for tool in build_investigation_tools(
                    scenario_stub,
                    investigation_id=investigation_id,
                    auth_context=auth,
                    mcp_runtime=runtime,
                    mcp_integrations=integrations,
                    extra_secrets=secrets,
                )
            }
            authorized_llm_tools = _authorized_tools_for_model(list(tools.values()), auth)
            print(
                json.dumps(
                    {
                        "phase": "mcp_discovery",
                        "project_ref": validated_cfg.get("project_ref"),
                        "protocol": meta.get("protocol_version"),
                        "transport": "MCP Streamable HTTP",
                        "discovered_tools": sorted(t["name"] for t in discovery),
                        "authorized_llm_tools": [t.name for t in authorized_llm_tools],
                    },
                    indent=2,
                )
            )

            reports: list[dict] = []

            def invoke(label: str, tool_name: str, payload: dict) -> dict:
                if tool_name not in tools:
                    res = {"status": "not_enabled", "error": f"{tool_name} not enabled/approved"}
                    reports.append(_summarize_result(label, res, None, secrets))
                    return res
                before = len(captured_calls)
                res = tools[tool_name].invoke(payload)
                cap = captured_calls[-1] if len(captured_calls) > before else None
                reports.append(_summarize_result(label, res, cap, secrets))
                return res

            invoke("Inspect database schema", "inspect_schema", {})
            invoke("Connection stats diagnostics", "get_connection_stats", {"purpose": "Check pool usage"})

            order_filter = (
                f"WHERE id = '{args.order_id.replace(chr(39), '')}' "
                if args.order_id
                else ""
            )
            invoke(
                "Read-only order records",
                "execute_readonly_sql",
                {
                    "sql": (
                        f"SELECT id, sku, quantity, total, status, created_at "
                        f"FROM public.orders {order_filter}ORDER BY created_at DESC LIMIT 3"
                    ),
                    "purpose": "Inspect recent order records",
                },
            )
            invoke(
                "Read-only payment records",
                "execute_readonly_sql",
                {
                    "sql": (
                        "SELECT id, order_id, amount, status, created_at "
                        "FROM public.payments ORDER BY created_at DESC LIMIT 3"
                    ),
                    "purpose": "Inspect recent payment transaction records",
                },
            )
            invoke(
                "Empty-result SQL handling",
                "execute_readonly_sql",
                {
                    "sql": (
                        "SELECT id, status, created_at FROM public.orders "
                        "WHERE id = '00000000-0000-0000-0000-000000000000' LIMIT 3"
                    ),
                    "purpose": "Verify empty result handling",
                },
            )
            if "get_database_logs" in tools:
                invoke("Database logs", "get_database_logs", {"log_source": "postgres", "lookback_minutes": 60})
            if "get_database_advisors" in tools:
                invoke("Performance advisors", "get_database_advisors", {"advisor_type": "performance"})
        finally:
            investigation_tools.execute_authorized_integration_tool = original_execute

        # Negative / Security Checks (must all reject BEFORE MCP tools/call)
        unauth_schema = authorize_tool_call(
            tool_name="execute_readonly_sql",
            arguments={"sql": "SELECT id FROM auth.users LIMIT 1"},
            auth_context=auth,
        )
        unauth_table = authorize_tool_call(
            tool_name="execute_readonly_sql",
            arguments={"sql": "SELECT id FROM public.project_integrations LIMIT 1"},
            auth_context=auth,
        )
        mutation_sql = authorize_tool_call(
            tool_name="execute_readonly_sql",
            arguments={"sql": "WITH d AS (DELETE FROM public.orders RETURNING *) SELECT * FROM d LIMIT 1"},
            auth_context=auth,
        )
        unsafe_fn = authorize_tool_call(
            tool_name="execute_readonly_sql",
            arguments={"sql": "SELECT pg_sleep(5)"},
            auth_context=auth,
        )
        multi_stmt = authorize_tool_call(
            tool_name="execute_readonly_sql",
            arguments={"sql": "SELECT 1 LIMIT 1; DROP TABLE public.orders"},
            auth_context=auth,
        )
        cross_project = authorize_tool_call(
            tool_name="inspect_schema",
            arguments={"project_ref": "unauthorized-other-project"},
            auth_context=auth,
        )
        grafana_postgres_rejected = authorize_tool_call(
            tool_name="search_logs",
            arguments={"service": "postgres"},
            auth_context=auth,
        )
        disallowed_migration = execute_authorized_integration_tool(
            runtime,
            integration=integration,
            project_id=project.id,
            investigation_id=investigation_id,
            tool_name="apply_migration",
            arguments={},
            auth_context=auth,
            timeout=5,
        )

        platform_ref = platform_database_project_ref()
        platform_excluded = True
        if platform_ref:
            try:
                validate_and_normalize_supabase_config(
                    {"project_ref": platform_ref, "endpoint": f"https://mcp.supabase.com/mcp?project_ref={platform_ref}&read_only=true"},
                )
                platform_excluded = False
            except ValueError:
                platform_excluded = True

        security_checks = {
            "unauthorized_schema_rejected": not unauth_schema.allowed,
            "unauthorized_table_rejected": not unauth_table.allowed,
            "mutation_cte_rejected": not mutation_sql.allowed,
            "unsafe_function_rejected": not unsafe_fn.allowed,
            "multi_statement_rejected": not multi_stmt.allowed,
            "cross_project_rejected": not cross_project.allowed,
            "grafana_postgres_service_rejected": not grafana_postgres_rejected.allowed,
            "disallowed_migration_rejected_before_mcp_call": disallowed_migration["activity"]["authorization"] == "denied",
            "platform_database_excluded": platform_excluded,
        }

        print(
            json.dumps(
                {
                    "phase": "diagnostic_results",
                    "calls": reports,
                    "security_checks": security_checks,
                },
                indent=2,
                default=str,
            )
        )

        if not all(security_checks.values()):
            return 2
        failures = [r for r in reports if r["execution_status"] not in {"ok", "empty", "not_enabled"}]
        if failures:
            return 1
        return 0
    finally:
        if runtime is not None:
            runtime.close()
        db.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Supabase MCP diagnostic failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
