"""Independent, no-LLM verification against the saved Grafana MCP integration.

Run inside the IncidentLens backend container so its configured database and
the private Docker DNS name grafana-mcp are reachable.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.control.models import Project, ProjectIntegration
from app.data.models import Incident
from app.serving.evidence_provider import GrafanaLiveProvider, resolve_project_grafana_config
from app.serving.mcp_guardrails import ToolAuthorizationContext, authorize_tool_call
from app.serving.mcp_runtime import MCPSessionPool, execute_authorized_integration_tool
from app.serving.tools import build_investigation_tools
from app.shared.database import SessionLocal
from app.shared.schemas import IncidentInput


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _result_records(result: dict) -> list[dict]:
    return ((result.get("output") or {}).get("records") or []) if isinstance(result.get("output"), dict) else []


def _report(name: str, result: dict) -> dict:
    output = result.get("output") or {}
    activity = output.get("activity") if isinstance(output, dict) else None
    return {
        "capability": name,
        "remote_tool_name": (activity or {}).get("remote_tool_name"),
        "transport": (activity or {}).get("transport"),
        "arguments": (activity or {}).get("arguments"),
        "status": result.get("status"),
        "result_count": len(_result_records(result)),
        "evidence_count": len(result.get("evidence_ids") or []),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--incident-id", required=True, help="Existing Checkout latency incident ID")
    parser.add_argument("--metric", default="shopeasy_payment_duration_seconds")
    parser.add_argument("--trace-id", default="", help="Optional known historical Tempo trace ID; otherwise extracted from the log evidence")
    parser.add_argument("--alert-rule-id", default="")
    args = parser.parse_args()

    db = SessionLocal()
    runtime = None
    try:
        project = db.query(Project).filter(Project.id == args.project_id).first()
        incident = db.query(Incident).filter(
            Incident.project_id == args.project_id,
            Incident.id == args.incident_id,
        ).first()
        integration = db.query(ProjectIntegration).filter(
            ProjectIntegration.project_id == args.project_id,
            ProjectIntegration.integration_type == "grafana_mcp",
            ProjectIntegration.enabled.is_(True),
        ).first()
        if not project or not incident or not integration:
            raise RuntimeError("Project, incident, or enabled Grafana MCP integration was not found in the saved configuration.")

        config = dict(integration.config_json or {})
        raw_services = config.get("service_scope") or config.get("authorized_services") or config.get("service") or [incident.source]
        if isinstance(raw_services, str):
            raw_services = [item.strip() for item in raw_services.split(",") if item.strip()]
        allowed_services = tuple(dict.fromkeys(str(item).strip() for item in raw_services if str(item).strip()))
        if incident.source not in allowed_services:
            raise RuntimeError("The incident source is outside the saved integration's authorized service scope.")

        incident_input = IncidentInput(
            incident_id=incident.id, project_id=incident.project_id, source=incident.source,
            environment=incident.environment or "unknown", signature=incident.signature,
            count=int(incident.count or 1), first_seen=incident.first_seen,
            last_seen=incident.last_seen, sample_lines=list(incident.sample_lines or []),
            metadata={"telemetry_mode": "live_grafana_mcp_diagnostic"},
        )
        anchor = _utc(incident.last_seen or incident.first_seen)
        start = _utc(incident.first_seen or incident.last_seen) - timedelta(minutes=5)
        end = anchor + timedelta(minutes=5)
        if end - start > timedelta(hours=24):
            start = end - timedelta(hours=24)
        time_range = {"start": start.isoformat(), "end": end.isoformat()}

        grafana_config = resolve_project_grafana_config(db, project, service_fallback=incident.source)
        if grafana_config is None:
            raise RuntimeError("Saved Grafana configuration could not be resolved.")
        provider = GrafanaLiveProvider(
            project=project, incident=incident_input, grafana_config=grafana_config,
            allowed_services=allowed_services,
        )
        integrations = db.query(ProjectIntegration).filter(ProjectIntegration.project_id == project.id).all()
        auth = ToolAuthorizationContext.from_project_integrations(
            project_id=project.id, integrations=integrations,
            allowed_services=allowed_services, strict_mcp_intersection=True,
        )
        runtime = MCPSessionPool()
        tools = build_investigation_tools(
            provider, investigation_id=f"grafana-mcp-diagnostic-{incident.id}",
            auth_context=auth, mcp_runtime=runtime, mcp_integrations=integrations,
        )
        by_name = {tool.name: tool for tool in tools}
        discovery = runtime.discover(
            project_id=project.id, integration_id=integration.id,
            investigation_id=f"grafana-mcp-diagnostic-{incident.id}",
            endpoint=str(config.get("mcp_endpoint") or ""),
            headers=__import__("app.serving.mcp_runtime", fromlist=["build_auth_headers"]).build_auth_headers(config, "grafana_mcp"),
        )
        discovered_names = {tool["name"] for tool in discovery}
        approved_names = set(config.get("authorized_mcp_tools") or [])
        print(json.dumps({"phase": "mcp_discovery", "protocol": runtime.session_metadata(project_id=project.id, integration_id=integration.id, investigation_id=f"grafana-mcp-diagnostic-{incident.id}").get("protocol_version"), "discovered_tools": sorted(discovered_names), "approved_tools": sorted(approved_names)}, indent=2))

        window = {"time_range": time_range}
        log_result = by_name["search_logs"].invoke({"service": incident.source, **window, "severity": ["warn"], "query": None}) if "search_logs" in by_name else {"success": False, "status": "unavailable", "output": None, "evidence_ids": []}
        metric_service = "payment" if "payment" in allowed_services else incident.source
        metric_result = by_name["get_metrics"].invoke({"service": metric_service, "metric": args.metric, **window}) if "get_metrics" in by_name else {"success": False, "status": "unavailable", "output": None, "evidence_ids": []}

        trace_id = args.trace_id
        if not trace_id:
            for record in _result_records(log_result):
                content = str(record.get("content") or "")
                match = re.search(r"(?:trace_id|traceID|traceId)[\"'=: ]+([0-9a-fA-F]{16,64})", content)
                if match:
                    trace_id = match.group(1)
                    break
        trace_service = "payment" if "payment" in allowed_services else incident.source
        trace_result = by_name["get_traces"].invoke({"service": trace_service, **window, "trace_id": trace_id or None}) if "get_traces" in by_name else {"success": False, "status": "unavailable", "output": None, "evidence_ids": []}
        alert_result = by_name["get_alert_details"].invoke({"service": incident.source, "rule_id": args.alert_rule_id or None}) if "get_alert_details" in by_name else {"success": False, "status": "unavailable", "output": None, "evidence_ids": []}

        reports = [
            _report("search_logs", log_result), _report("get_metrics", metric_result),
            _report("get_traces", trace_result), _report("get_alert_details", alert_result),
        ]
        trace_services: set[str] = set()
        for record in _result_records(trace_result):
            try:
                value = json.loads(record.get("content") or "{}")
            except (TypeError, ValueError):
                continue
            def collect_service_names(node):
                if isinstance(node, dict):
                    for key in ("serviceName", "service_name", "service.name"):
                        if node.get(key):
                            trace_services.add(str(node[key]))
                    for child in node.values():
                        collect_service_names(child)
                elif isinstance(node, list):
                    for child in node:
                        collect_service_names(child)
            collect_service_names(value)
        unauthorized_service = authorize_tool_call(
            tool_name="search_logs", arguments={"service": "not-authorized-service"}, auth_context=auth,
        )
        datasource_decision = authorize_tool_call(
            tool_name="search_logs", arguments={"service": incident.source, "datasource_uid": "unauthorized-datasource"}, auth_context=auth,
        )
        write_result = execute_authorized_integration_tool(
            runtime, integration=integration, project_id=project.id,
            investigation_id=f"grafana-mcp-diagnostic-{incident.id}",
            tool_name="update_dashboard", arguments={}, auth_context=auth, timeout=5,
        )
        print(json.dumps({
            "phase": "registered_tool_calls",
            "incident_id": incident.id,
            "authorized_services": list(allowed_services),
            "time_range": time_range,
            "trace_id_found": bool(trace_id),
            "trace_services": sorted(trace_services),
            "calls": reports,
            "authorization_checks": {
                "unauthorized_service_rejected": not unauthorized_service.allowed,
                "unauthorized_datasource_rejected": not datasource_decision.allowed,
                "disallowed_write_rejected": write_result["activity"]["authorization"] == "denied",
            },
        }, indent=2))
        failures = []
        if unauthorized_service.allowed or datasource_decision.allowed or write_result["activity"]["authorization"] != "denied":
            failures.append("authorization regression")
        if not any(item["result_count"] for item in reports):
            failures.append("no historical evidence returned")
        if failures:
            raise RuntimeError("Diagnostic failed: " + ", ".join(failures))
        return 0
    finally:
        if runtime is not None:
            runtime.close()
        db.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Grafana MCP diagnostic failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
