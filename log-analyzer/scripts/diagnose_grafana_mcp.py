"""No-LLM live verification of registered Grafana investigation tools."""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import timedelta, timezone
from pathlib import Path

_ROOT = Path.cwd() if Path(__file__).name == "<stdin>" else Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.control.models import Project, ProjectIntegration
from app.data.models import Incident
from app.serving import tools as investigation_tools
from app.serving.agentic_investigator import _authorized_tools_for_model, _unavailable_scope_notes
from app.serving.evidence_provider import GrafanaLiveProvider, resolve_project_grafana_config
from app.serving.grafana_mcp_provider import configured_grafana_mcp_sources
from app.serving.mcp_guardrails import ToolAuthorizationContext, authorize_tool_call
from app.serving.mcp_runtime import MCPSessionPool, execute_authorized_integration_tool
from app.serving.tools import build_investigation_tools
from app.shared.database import SessionLocal
from app.shared.langsmith import sanitize_sensitive_text
from app.shared.schemas import IncidentInput


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _records(result: dict) -> list[dict]:
    output = result.get("output")
    return output.get("records") or [] if isinstance(output, dict) else []


def _count_remote_rows(value) -> int | None:
    """Count common MCP Grafana row containers without exposing raw payloads."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (TypeError, ValueError):
            return None
    if isinstance(value, list):
        return len(value)
    if not isinstance(value, dict):
        return None
    for key in ("records", "traces", "spans", "alerts", "rules", "ruleGroups", "streams", "results"):
        rows = value.get(key)
        if isinstance(rows, list):
            return len(rows)
    values = value.get("values")
    if isinstance(values, list):
        return len(values)
    for key in ("data", "result", "structured_content"):
        if key in value:
            count = _count_remote_rows(value[key])
            if count is not None:
                return count
    return None


def _remote_log_details(value, secrets: tuple[str, ...]) -> dict | None:
    if isinstance(value, dict):
        line = value.get("line")
        if isinstance(line, str):
            try:
                parsed = json.loads(line)
            except (TypeError, ValueError):
                parsed = {"message": line}
            if isinstance(parsed, dict):
                return {
                    "timestamp": parsed.get("timestamp") or value.get("timestamp"),
                    "level": parsed.get("level") or parsed.get("severity"),
                    "service": parsed.get("service_name") or parsed.get("service"),
                    "message": sanitize_sensitive_text(str(parsed.get("message") or ""), extra_secrets=secrets)[:240],
                    "trace_id": parsed.get("trace_id") or parsed.get("traceId") or parsed.get("traceID"),
                }
        for child in value.values():
            found = _remote_log_details(child, secrets)
            if found:
                return found
    elif isinstance(value, list):
        for child in value:
            found = _remote_log_details(child, secrets)
            if found:
                return found
    return None


def _report(label: str, result: dict, captured: dict | None, secrets: tuple[str, ...]) -> dict:
    output = result.get("output") if isinstance(result.get("output"), dict) else {}
    activity = output.get("activity") if isinstance(output, dict) else None
    records = _records(result)
    representative = (captured or {}).get("remote_representative")
    normalized_sample = None
    if records:
        record = next(
            (item for item in records if "latency" in str(item.get("summary") or "").lower()),
            records[0],
        ) if "alert" in label.lower() else records[0]
        normalized_sample = {
            "source": record.get("source"),
                "source_type": record.get("source_type"),
            "timestamp": record.get("timestamp"),
            "summary": sanitize_sensitive_text(str(record.get("summary") or ""), extra_secrets=secrets)[:240],
            "content": sanitize_sensitive_text(str(record.get("content") or ""), extra_secrets=secrets)[:360],
                "diagnostic_attributes": {
                    key: sanitize_sensitive_text(str((record.get("metadata") or {}).get(key)), extra_secrets=secrets)[:240]
                    for key in (
                        "severity", "error_type", "error_code", "event_name", "downstream", "duration_ms",
                        "span_duration_ms", "configured_timeout_ms", "environment", "correlation_id", "trace_id", "span_id", "request_id",
                        "metric_name", "value", "unit", "alert_state", "alert_threshold",
                    )
                    if (record.get("metadata") or {}).get(key) not in (None, "")
                },
        }
        if representative is None:
            representative = normalized_sample
    status = result.get("status")
    return {
        "request": label,
        "remote_tool_name": (activity or {}).get("remote_tool_name") or (captured or {}).get("remote_tool_name"),
        "transport": (activity or {}).get("transport") or (captured or {}).get("transport"),
        "sanitized_input_arguments": (activity or {}).get("arguments") or (captured or {}).get("arguments"),
        "execution_status": status,
        "duration_ms": (activity or {}).get("duration_ms") or (captured or {}).get("duration_ms"),
        "remote_returned_record_count": (captured or {}).get("remote_returned_record_count"),
        "remote_result_partial": (captured or {}).get("remote_result_partial"),
        "remote_retained_span_count": (captured or {}).get("remote_retained_span_count"),
        "remote_result_is_error": (captured or {}).get("remote_result_is_error"),
        "remote_result_truncated": (captured or {}).get("remote_result_truncated"),
        "remote_result_text": (captured or {}).get("remote_result_text"),
        "returned_record_count": len(records),
        "normalized_evidence_record_count": len(result.get("evidence_ids") or []),
        "representative_evidence": representative,
        "normalized_evidence_sample": normalized_sample,
        "cause": {
            "error": result.get("error") or (activity or {}).get("error"),
            "message": result.get("message"),
        } if result.get("error") or result.get("message") or (activity or {}).get("error") else None,
        "telemetry_interpretation": (
            "No matching historical telemetry returned."
            if status == "empty" or (status == "ok" and not records)
            else None
        ),
    }


def _trace_id(records: list[dict]) -> str | None:
    patterns = (
        r"(?:trace_id|traceID|traceId)[\"'=: ]+([0-9a-fA-F]{16,64})",
        r"\btrace[\"' ]*[:=][\"' ]*([0-9a-fA-F]{16,64})",
    )
    for record in records:
        summary = str(record.get("summary") or "").strip()
        if re.fullmatch(r"[0-9a-fA-F]{16,64}", summary):
            return summary
        content = str(record.get("content") or "")
        for pattern in patterns:
            match = re.search(pattern, content)
            if match:
                return match.group(1)
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--incident-id", required=True, help="Incident UUID or INC-<UUID prefix>")
    parser.add_argument("--alert-rule-id", default="")
    args = parser.parse_args()

    db = SessionLocal()
    runtime = None
    try:
        project = db.query(Project).filter(Project.id == args.project_id).first()
        incident_query = db.query(Incident).filter(Incident.project_id == args.project_id)
        incident_id = args.incident_id.removeprefix("INC-")
        incident = incident_query.filter(Incident.id == incident_id).first()
        if incident is None:
            matches = incident_query.filter(Incident.id.startswith(incident_id)).limit(2).all()
            incident = matches[0] if len(matches) == 1 else None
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
            last_seen=incident.last_seen,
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
        integrations = db.query(ProjectIntegration).filter(ProjectIntegration.project_id == project.id).all()
        secrets = tuple(
            str(value) for value in (config.get("auth_token"), config.get("mcp_auth_token"), config.get("webhook_secret"))
            if value and len(str(value)) >= 6
        )
        provider = GrafanaLiveProvider(
            project=project, incident=incident_input, grafana_config=grafana_config,
            allowed_services=allowed_services,
            available_sources=configured_grafana_mcp_sources(integrations),
        )
        auth = ToolAuthorizationContext.from_project_integrations(
            project_id=project.id, integrations=integrations,
            allowed_services=allowed_services, strict_mcp_intersection=True,
        )
        investigation_id = f"grafana-mcp-diagnostic-{incident.id}"
        runtime = MCPSessionPool()
        captured_calls: list[dict] = []
        original_execute = investigation_tools.execute_authorized_integration_tool
        original_build_arguments = investigation_tools.build_remote_arguments

        def bounded_diagnostic_arguments(capability, tool_name, schema, request, integration_config):
            remote_args = original_build_arguments(capability, tool_name, schema, request, integration_config)
            if tool_name == "query_loki_logs" and "limit" in remote_args:
                remote_args["limit"] = min(int(remote_args["limit"]), 5)
            return remote_args

        def capture_execute(*call_args, **call_kwargs):
            response = original_execute(*call_args, **call_kwargs)
            raw = response.get("result") or {}
            structured = raw.get("structured_content")
            if structured is None:
                text_parts = raw.get("text_content") or []
                structured = text_parts[0] if text_parts else None
            activity = response.get("activity") or {}
            captured_calls.append({
                "remote_tool_name": activity.get("remote_tool_name"),
                "transport": activity.get("transport"),
                "arguments": activity.get("arguments"),
                "duration_ms": activity.get("duration_ms"),
                "remote_returned_record_count": raw.get("original_span_count") or _count_remote_rows(structured),
                "remote_result_partial": raw.get("partial", False),
                "remote_retained_span_count": raw.get("retained_span_count"),
                "original_span_count": raw.get("original_span_count"),
                "result_status": activity.get("result_status"),
                "remote_result_is_error": raw.get("is_error"),
                "remote_result_truncated": raw.get("truncated"),
                "remote_representative": _remote_log_details(structured, secrets),
                "remote_result_text": sanitize_sensitive_text(
                    " ".join(raw.get("text_content") or [])[:600], extra_secrets=secrets,
                ) or None if raw.get("is_error") else None,
            })
            return response

        investigation_tools.execute_authorized_integration_tool = capture_execute
        investigation_tools.build_remote_arguments = bounded_diagnostic_arguments
        try:
            tools = {
                tool.name: tool for tool in build_investigation_tools(
                    provider, investigation_id=investigation_id,
                    auth_context=auth, mcp_runtime=runtime, mcp_integrations=integrations,
                    extra_secrets=secrets,
                )
            }
            authorized_llm_tools = _authorized_tools_for_model(list(tools.values()), auth)
            scope_notes = _unavailable_scope_notes(provider, list(tools.values()), authorized_llm_tools)
            discovery = runtime.discover(
                project_id=project.id, integration_id=integration.id,
                investigation_id=investigation_id,
                endpoint=str(config.get("mcp_endpoint") or ""),
                headers=__import__("app.serving.mcp_runtime", fromlist=["build_auth_headers"]).build_auth_headers(config, "grafana_mcp"),
            )
            server_tool_names = {tool["name"] for tool in discovery}
            approved_names = set(config.get("authorized_mcp_tools") or [])
            print(json.dumps({
                "phase": "mcp_discovery",
                "protocol": runtime.session_metadata(project_id=project.id, integration_id=integration.id, investigation_id=investigation_id).get("protocol_version"),
                "transport": "MCP Streamable HTTP",
                "discovered_requested_tools": sorted(server_tool_names & approved_names & {
                    "query_loki_logs", "query_prometheus", "search_tempo_traces", "get_tempo_trace", "alerting_rules_read"
                }),
                "authorized_llm_tool_registry": [
                    {"name": tool.name, "description": tool.description}
                    for tool in authorized_llm_tools
                ],
                "telemetry_scope_notes": scope_notes,
            }, indent=2))

            reports = []
            time_args = {"time_range": time_range}

            def invoke(label: str, tool_name: str, payload: dict) -> dict:
                call_count_before = len(captured_calls)
                result = tools[tool_name].invoke(payload)
                captured = captured_calls[-1] if len(captured_calls) > call_count_before else None
                reports.append(_report(label, result, captured, secrets))
                return result

            logs = invoke("Checkout warning/error logs", "search_logs", {
                "service": "checkout", **time_args, "severity": ["warn", "error"],
            })
            log_trace_id = (captured_calls[-1].get("remote_representative") or {}).get("trace_id") if captured_calls else None
            trace_id = log_trace_id or _trace_id(_records(logs))
            if not trace_id:
                unfiltered_logs = invoke("Checkout unfiltered logs (trace-ID fallback)", "search_logs", {
                    "service": "checkout", **time_args,
                })
                log_trace_id = (captured_calls[-1].get("remote_representative") or {}).get("trace_id") if captured_calls else None
                trace_id = log_trace_id or _trace_id(_records(unfiltered_logs))
            checkout_metric = invoke("Checkout latency metrics", "get_metrics", {
                "service": "checkout", "metric": "p95", **time_args,
            })
            payment_metric = invoke("Payment latency metrics", "get_metrics", {
                "service": "payment", "metric": "p95", **time_args,
            })
            traces = invoke("Distributed trace search", "get_traces", {
                "service": "checkout", **time_args,
            })
            trace_id_source = "Checkout logs" if log_trace_id else None
            if not trace_id:
                trace_id = _trace_id(_records(traces))
                if trace_id:
                    trace_id_source = "Tempo search result (no trace ID in Checkout logs)"
            trace_details = None
            if trace_id:
                trace_details = invoke(f"Trace span details (trace ID from {trace_id_source})", "get_traces", {
                    "service": "checkout", **time_args, "trace_id": trace_id,
                })
            else:
                reports.append({
                    "request": "Trace span details (trace ID extracted from Checkout logs)",
                    "remote_tool_name": "get_tempo_trace", "transport": "MCP Streamable HTTP",
                    "sanitized_input_arguments": None, "execution_status": "not_run",
                    "duration_ms": 0, "remote_returned_record_count": None,
                    "returned_record_count": 0, "normalized_evidence_record_count": 0,
                    "representative_evidence": None,
                    "cause": "No real trace ID was present in the returned Checkout warning/error logs.",
                    "telemetry_interpretation": "Missing trace ID in historical log telemetry; trace detail request was skipped.",
                })
            alerts = invoke("Checkout latency alert rule", "get_alert_details", {
                "service": "checkout", "rule_id": args.alert_rule_id or None,
            })
        finally:
            investigation_tools.execute_authorized_integration_tool = original_execute
            investigation_tools.build_remote_arguments = original_build_arguments

        unauthorized_service = authorize_tool_call(
            tool_name="search_logs", arguments={"service": "not-authorized-service"}, auth_context=auth,
        )
        datasource_decision = authorize_tool_call(
            tool_name="query_loki_logs", arguments={"service": "checkout", "datasource_uid": "unauthorized-datasource"}, auth_context=auth,
        )
        write_result = execute_authorized_integration_tool(
            runtime, integration=integration, project_id=project.id,
            investigation_id=investigation_id, tool_name="update_dashboard",
            arguments={}, auth_context=auth, timeout=5,
        )
        print(json.dumps({
            "phase": "registered_tool_calls",
            "incident": {"id": incident.id, "source": incident.source, "environment": incident.environment},
            "time_range_utc": time_range,
            "trace_id_used": trace_id,
            "trace_id_source": trace_id_source,
            "calls": reports,
            "authorization_checks": {
                "unauthorized_service_rejected": not unauthorized_service.allowed,
                "unauthorized_service_cause": unauthorized_service.reason,
                "unauthorized_datasource_rejected": not datasource_decision.allowed,
                "unauthorized_datasource_cause": datasource_decision.reason,
                "disallowed_write_rejected_before_tools_call": write_result["activity"]["authorization"] == "denied",
                "disallowed_write_cause": write_result["activity"].get("error"),
                "disallowed_write_transport": write_result["activity"].get("transport"),
            },
        }, indent=2, default=str))

        failures = [
            item for item in reports
            if item["execution_status"] not in {"ok", "empty", "not_run"}
        ]
        if not (not unauthorized_service.allowed and not datasource_decision.allowed and write_result["activity"]["authorization"] == "denied"):
            return 2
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
        print(f"Grafana MCP diagnostic failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
