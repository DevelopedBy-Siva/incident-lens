"""Capability mapping and bounded EvidenceRecord normalization for Grafana MCP."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping

from app.shared.langsmith import sanitize_payload, sanitize_sensitive_text
from app.shared.schemas import EvidenceRecord

GRAFANA_MCP_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "search_logs": ("query_loki_logs",),
    "get_metrics": ("query_prometheus",),
    "get_traces": ("search_tempo_traces", "get_tempo_trace"),
    "get_alert_details": ("alerting_rules_read",),
}

DATASOURCE_CONFIG_KEYS = {
    "query_loki_logs": "loki_datasource_uid",
    "query_prometheus": "prometheus_datasource_uid",
    "search_tempo_traces": "tempo_datasource_uid",
    "get_tempo_trace": "tempo_datasource_uid",
}

# Prometheus scrape target labels in the local ShopEasy stack. The global
# Grafana MCP policy additionally enforces job="shopeasy".
PROMETHEUS_SERVICE_INSTANCES = {
    "checkout": "checkout:8001",
    "payment": "payment:8002",
    "inventory": "inventory:8003",
}


class GrafanaMCPMappingError(ValueError):
    """The discovered remote tool cannot safely satisfy the capability."""


def select_remote_tool(
    capability: str,
    discovered_names: set[str],
    request: Mapping[str, Any] | None = None,
) -> str | None:
    """Return a supported, actually discovered remote tool for a capability."""
    if capability == "get_traces" and request and request.get("trace_id"):
        if "get_tempo_trace" in discovered_names:
            return "get_tempo_trace"
        return None
    return next((name for name in GRAFANA_MCP_CAPABILITIES.get(capability, ()) if name in discovered_names), None)


def _find_property(properties: Mapping[str, Any], candidates: tuple[str, ...]) -> str | None:
    return next((name for name in candidates if name in properties), None)


def _schema_time_value(name: str, value: str, properties: Mapping[str, Any]) -> Any:
    schema = properties.get(name) if isinstance(properties.get(name), Mapping) else {}
    if schema.get("type") in {"integer", "number"}:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int(parsed.timestamp())
    return value


def build_remote_arguments(
    capability: str,
    tool_name: str,
    schema: Mapping[str, Any],
    request: Mapping[str, Any],
    integration_config: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a request from the discovered schema, using fixed service and time bounds."""
    props = schema.get("properties")
    if not isinstance(props, Mapping):
        raise GrafanaMCPMappingError("Discovered Grafana tool schema is unavailable.")
    service = str(request.get("service") or "").strip()
    args: dict[str, Any] = {}
    if capability == "get_alert_details":
        folder_uid = str(integration_config.get("alert_folder_uid") or "").strip()
        if not folder_uid:
            raise GrafanaMCPMappingError("Project-scoped Grafana alert folder UID is not configured.")
        action_key = _find_property(props, ("action", "operation"))
        if action_key:
            args[action_key] = "get" if request.get("rule_id") else "list"
        folder_key = _find_property(props, ("folderUid", "folder_uid"))
        if folder_key:
            args[folder_key] = folder_uid
        service_key = _find_property(props, ("service", "serviceName", "service_name"))
        label_key = _find_property(props, ("labels", "labelMatchers", "label_matchers"))
        if service_key:
            args[service_key] = service
        elif label_key:
            args[label_key] = {"service": service}
        else:
            raise GrafanaMCPMappingError("Discovered alert tool cannot enforce authorized service scope.")
        rule_key = _find_property(props, ("ruleUid", "rule_uid", "uid"))
        if request.get("rule_id") and rule_key:
            args[rule_key] = str(request["rule_id"])
        if not folder_key and not rule_key:
            raise GrafanaMCPMappingError("Discovered alert tool cannot enforce the configured folder scope.")
        missing = [name for name in schema.get("required") or [] if name not in args]
        if missing:
            raise GrafanaMCPMappingError("Discovered alert tool requires unsupported arguments: " + ", ".join(map(str, missing)))
        return args

    if not service:
        raise GrafanaMCPMappingError("A scoped service is required.")
    time_range = request.get("time_range") or {}
    start, end = str(time_range.get("start") or ""), str(time_range.get("end") or "")
    if not start or not end:
        raise GrafanaMCPMappingError("A bounded time range is required.")
    ds_key = DATASOURCE_CONFIG_KEYS.get(tool_name)
    if ds_key:
        uid = str(integration_config.get(ds_key) or "").strip()
        if not uid:
            raise GrafanaMCPMappingError(f"Authorized Grafana datasource UID is not configured ({ds_key}).")
        ds_arg = _find_property(props, ("datasourceUid", "datasource_uid", "datasourceUID"))
        if not ds_arg:
            raise GrafanaMCPMappingError("Discovered Grafana query tool cannot be constrained to the authorized datasource UID.")
        args[ds_arg] = uid

    start_arg = _find_property(props, ("startRfc3339", "start", "startTime", "from", "timeFrom"))
    end_arg = _find_property(props, ("endRfc3339", "end", "endTime", "to", "timeTo"))
    if start_arg:
        args[start_arg] = _schema_time_value(start_arg, start, props)
    if end_arg:
        args[end_arg] = _schema_time_value(end_arg, end, props)

    if capability == "search_logs":
        qkey = _find_property(props, ("logql", "query", "expr"))
        if not qkey:
            raise GrafanaMCPMappingError("Discovered Loki tool has no supported query argument.")
        # JSON quoting safely escapes user-provided literal filters. Service scope
        # is additionally enforced by Grafana MCP's Loki matcher policy.
        selector = "{service_name=" + json.dumps(service) + "}"
        literal = str(request.get("query") or "").strip()
        if literal:
            selector += " |= " + json.dumps(literal[:200])
        severity = request.get("severity")
        if severity:
            levels = severity if isinstance(severity, (list, tuple)) else [severity]
            alternatives = "|".join(re.escape(str(level)) for level in levels[:5])
            selector += " |~ " + json.dumps(f"(?i)({alternatives})")
        args[qkey] = selector
        limit_key = _find_property(props, ("limit", "maxLines", "max_lines"))
        if limit_key:
            args[limit_key] = 20
    elif capability == "get_metrics":
        qkey = _find_property(props, ("query", "expr", "promql"))
        if not qkey:
            raise GrafanaMCPMappingError("Discovered Prometheus tool has no supported query argument.")
        metric = str(request.get("metric") or "").strip()
        if not re.fullmatch(r"[A-Za-z_:][A-Za-z0-9_:]*", metric):
            raise GrafanaMCPMappingError("Metric name must be a single Prometheus metric identifier.")
        instance = PROMETHEUS_SERVICE_INSTANCES.get(service)
        if not instance:
            raise GrafanaMCPMappingError("No authorized Prometheus target mapping exists for this service.")
        args[qkey] = f'{metric}{{instance={json.dumps(instance)}}}'
        step_key = _find_property(props, ("step", "interval"))
        if step_key:
            args[step_key] = "30s"
    elif capability == "get_traces":
        trace_id = str(request.get("trace_id") or "").strip()
        if tool_name == "get_tempo_trace":
            id_key = _find_property(props, ("traceId", "trace_id", "id"))
            if not trace_id or not id_key:
                raise GrafanaMCPMappingError("Trace retrieval by ID is not supported by this discovered tool schema.")
            args[id_key] = trace_id
        else:
            qkey = _find_property(props, ("query", "traceql", "expr"))
            if not qkey:
                raise GrafanaMCPMappingError("Discovered Tempo search tool has no supported TraceQL argument.")
            args[qkey] = f'{{ resource.service.name = {json.dumps(service)} }}'
            limit_key = _find_property(props, ("limit", "maxResults", "max_results"))
            if limit_key:
                args[limit_key] = 10

    required = schema.get("required") or []
    missing = [name for name in required if name not in args and name not in {"limit", "maxLines", "max_lines"}]
    if missing:
        raise GrafanaMCPMappingError("Discovered Grafana tool requires unsupported arguments: " + ", ".join(map(str, missing)))
    return args


def normalize_grafana_response(
    capability: str,
    tool_name: str,
    response: Mapping[str, Any],
    *,
    datasource_uid: str | None = None,
    allowed_services: set[str] | None = None,
    requested_service: str | None = None,
    request_arguments: Mapping[str, Any] | None = None,
    max_records: int = 20,
) -> list[EvidenceRecord]:
    """Normalize concrete MCP rows into deterministic, provenance-bearing evidence."""
    if response.get("truncated") or response.get("is_error"):
        return []
    value = response.get("structured_content")
    if value is None:
        texts = response.get("text_content") or []
        for text in texts:
            try:
                value = json.loads(text)
                break
            except (TypeError, ValueError):
                continue
    candidates: list[Mapping[str, Any]] = []
    def walk(item: Any) -> None:
        if isinstance(item, Mapping):
            if any(k in item for k in ("timestamp", "time", "ts", "values", "metric", "traceID", "trace_id", "uid", "labels")):
                candidates.append(item)
            else:
                for child in item.values():
                    walk(child)
        elif isinstance(item, list):
            for child in item:
                walk(child)
    walk(value)
    records: list[EvidenceRecord] = []
    seen: set[str] = set()
    def find_value(node: Any, names: set[str]) -> Any:
        if isinstance(node, Mapping):
            for key, value in node.items():
                if str(key).lower() in names and value not in (None, ""):
                    return value
            for value in node.values():
                found = find_value(value, names)
                if found not in (None, ""):
                    return found
        elif isinstance(node, list):
            for value in node:
                found = find_value(value, names)
                if found not in (None, ""):
                    return found
        return None

    for item in candidates[:max_records]:
        if capability == "get_traces" and allowed_services:
            trace_services: set[str] = set()
            def collect_services(node: Any) -> None:
                if isinstance(node, Mapping):
                    if str(node.get("key") or "").lower() in {"service.name", "service_name", "servicename"}:
                        value = node.get("value")
                        if isinstance(value, Mapping):
                            value = value.get("stringValue") or value.get("string_value") or value.get("value")
                        if value:
                            trace_services.add(str(value))
                    for key in ("serviceName", "service_name", "service.name"):
                        value = node.get(key)
                        if value:
                            trace_services.add(str(value))
                    for child in node.values():
                        collect_services(child)
                elif isinstance(node, list):
                    for child in node:
                        collect_services(child)
            collect_services(item)
            # If the trace exposes service names, suppress the whole record when
            # even one span falls outside the project's authorized service set.
            if not trace_services or not trace_services.issubset(allowed_services):
                continue
        safe = sanitize_payload(dict(item))
        canonical = json.dumps(safe, sort_keys=True, separators=(",", ":"), default=str)
        digest = hashlib.sha256(f"grafana-mcp:{tool_name}:{canonical}".encode()).hexdigest()[:20]
        if digest in seen:
            continue
        seen.add(digest)
        stamp = find_value(item, {"timestamp", "time", "ts", "starttimeunixnano"})
        timestamp = None
        if isinstance(stamp, (int, float)):
            numeric = float(stamp)
            if numeric > 10**15:
                numeric /= 1_000_000_000
            elif numeric > 10**12:
                numeric /= 1_000
            try:
                timestamp = datetime.fromtimestamp(numeric, tz=timezone.utc)
            except (OSError, OverflowError, ValueError):
                timestamp = None
        elif isinstance(stamp, str):
            try:
                timestamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    timestamp = timestamp.replace(tzinfo=timezone.utc)
            except ValueError:
                timestamp = None
        summary_value = find_value(item, {"message", "name", "metric", "operationname", "traceid", "trace_id", "uid", "title"})
        if summary_value is None:
            summary_value = f"Grafana {capability} result"
        records.append(EvidenceRecord(
            evidence_id=f"ev-gfm-{digest}",
            source_type=capability,
            source=sanitize_sensitive_text(str(find_value(item, {"service_name", "servicename", "service.name", "service"}) or requested_service or "Grafana MCP"))[:120],
            timestamp=timestamp,
            summary=sanitize_sensitive_text(str(summary_value))[:240],
            content=sanitize_sensitive_text(json.dumps(safe, ensure_ascii=False, default=str))[:4000],
            metadata={
                "provider": "grafana-mcp", "remote_tool": tool_name,
                "datasource_uid": datasource_uid, "provenance": "mcp",
                "severity": find_value(item, {"severity", "level", "status"}),
                "correlation_id": find_value(item, {"correlation_id", "correlationid"}),
                "trace_id": find_value(item, {"traceid", "trace_id", "trace_id_hex"}),
                "metric_name": find_value(item, {"metric", "metricname", "__name__"}),
                "labels": find_value(item, {"labels", "stream"}),
                "unit": find_value(item, {"unit", "metricunit"}),
                "query": (request_arguments or {}).get("metric") or (request_arguments or {}).get("query"),
                "observation_kind": "current_rule_state" if capability == "get_alert_details" else "telemetry_observation",
                "alert_rule_uid": find_value(item, {"uid", "ruleuid", "rule_uid"}) if capability == "get_alert_details" else None,
                "alert_expression": find_value(item, {"expr", "expression", "query"}) if capability == "get_alert_details" else None,
                "alert_threshold": find_value(item, {"threshold", "thresholdvalue"}) if capability == "get_alert_details" else None,
                "alert_state": find_value(item, {"state", "health", "currentstate", "status"}) if capability == "get_alert_details" else None,
                "alert_labels": find_value(item, {"labels"}) if capability == "get_alert_details" else None,
            },
        ))
    return records
