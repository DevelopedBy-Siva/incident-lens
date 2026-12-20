"""Capability mapping and bounded EvidenceRecord normalization for Grafana MCP."""

from __future__ import annotations

import hashlib
import json
import math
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


def configured_grafana_mcp_sources(integrations: list[Any] | tuple[Any, ...]) -> set[str]:
    """Return telemetry sources exposed by the saved, discovered MCP tool allowlist."""
    sources: set[str] = set()
    source_tools = {
        "logs": {"query_loki_logs"},
        "metrics": {"query_prometheus"},
        "traces": {"search_tempo_traces", "get_tempo_trace"},
    }
    configured = False
    for integration in integrations:
        if getattr(integration, "integration_type", None) != "grafana_mcp" or not getattr(integration, "enabled", False):
            continue
        config = dict(getattr(integration, "config_json", None) or {})
        if not str(config.get("mcp_endpoint") or "").strip():
            continue
        configured = True
        allowed = {str(name) for name in config.get("authorized_mcp_tools") or []}
        discovered = {str(name) for name in config.get("server_tool_names") or []}
        tool_names = allowed & discovered
        for source, names in source_tools.items():
            if names & tool_names:
                sources.add(source)
    return sources if configured else {"logs"}

DATASOURCE_CONFIG_KEYS = {
    "query_loki_logs": "loki_datasource_uid",
    "query_prometheus": "prometheus_datasource_uid",
    "search_tempo_traces": "tempo_datasource_uid",
    "get_tempo_trace": "tempo_datasource_uid",
}

# Prometheus scrape target labels in the local ShopEasy stack. The global
# Grafana MCP policy additionally enforces job="shopeasy".
PROMETHEUS_SERVICE_INSTANCES = {
    "shopeasy": "shopeasy:8001",
    # Legacy fixture labels resolve to the same single monolith target.
    "checkout": "shopeasy:8001",
    "checkout-service": "shopeasy:8001",
}

PROMETHEUS_LATENCY_BUCKETS = {
    "shopeasy": "shopeasy_checkout_duration_seconds_bucket",
}

PROMETHEUS_SEMANTIC_METRICS: dict[str, dict[str, tuple[str, str]]] = {
    "shopeasy": {
        "error_rate": (
            '(sum(rate(shopeasy_checkout_requests_total{{instance={inst},result=~"dependency_error|error"}}[5m])) or vector(0)) '
            '/ clamp_min((sum(rate(shopeasy_checkout_requests_total{{instance={inst}}}[5m])) or vector(0)), 0.001)',
            "ratio",
        ),
        "failure_rate": (
            '(sum(rate(shopeasy_checkout_requests_total{{instance={inst},result=~"dependency_error|error"}}[5m])) or vector(0)) '
            '/ clamp_min((sum(rate(shopeasy_checkout_requests_total{{instance={inst}}}[5m])) or vector(0)), 0.001)',
            "ratio",
        ),
        "request_rate": (
            'sum(rate(shopeasy_checkout_requests_total{{instance={inst}}}[5m]))',
            "req/s",
        ),
        "payment_latency_p95": (
            'histogram_quantile(0.95, sum by (le) (rate(shopeasy_payment_duration_seconds_bucket{{instance={inst}}}[5m])))',
            "seconds",
        ),
        "pool_utilization": (
            '(shopeasy_database_pool_checked_out{{instance={inst}}} / clamp_min(shopeasy_database_pool_size{{instance={inst}}}, 1))',
            "ratio",
        ),
        "search_latency_p95": (
            'histogram_quantile(0.95, sum by (le) (rate(shopeasy_inventory_database_operation_duration_seconds_bucket{{instance={inst},operation="search_products"}}[5m])))',
            "seconds",
        ),
    },
}


def _format_metric_number(value: Any) -> str:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return str(value)
    if not math.isfinite(num):
        return str(value)
    if num == 0.0:
        return "0"
    abs_num = abs(num)
    if abs_num >= 100.0:
        formatted = f"{num:.2f}"
    elif abs_num >= 1.0:
        formatted = f"{num:.3f}"
    else:
        formatted = f"{num:.4f}"
    return formatted.rstrip("0").rstrip(".") or "0"


class GrafanaMCPMappingError(ValueError):
    """The discovered remote tool cannot safely satisfy the capability."""


def select_remote_tool(
    capability: str,
    discovered_names: set[str],
    request: Mapping[str, Any] | None = None,
) -> str | None:
    """Return a supported, actually discovered remote tool for a capability."""
    if capability == "list_metrics":
        capability = "get_metrics"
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
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    if parsed.microsecond:
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.isoformat(timespec="seconds").replace("+00:00", "Z")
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
        action_key = _find_property(props, ("action", "operation"))
        if action_key:
            args[action_key] = "get" if request.get("rule_id") else "list"
        folder_key = _find_property(props, ("folderUid", "folder_uid"))
        if folder_key and folder_uid:
            args[folder_key] = folder_uid
        service_key = _find_property(props, ("service", "serviceName", "service_name"))
        label_key = _find_property(props, ("labels", "labelMatchers", "label_matchers", "matchers", "label_selectors"))
        if service_key:
            args[service_key] = service
        elif label_key:
            if label_key in {"matchers", "label_selectors"}:
                args[label_key] = ["{" + "service=" + json.dumps(service) + "}"]
            else:
                args[label_key] = {"service": service}
        else:
            raise GrafanaMCPMappingError("Discovered alert tool cannot enforce authorized service scope.")
        if not folder_uid and not service_key and not label_key:
            raise GrafanaMCPMappingError("Project-scoped Grafana alert folder UID or service matcher is not configured.")
        rule_key = _find_property(props, ("ruleUid", "rule_uid", "uid"))
        if request.get("rule_id") and rule_key:
            args[rule_key] = str(request["rule_id"])
        if not folder_key and not rule_key and not label_key:
            raise GrafanaMCPMappingError("Discovered alert tool cannot enforce a project-scoped alert filter.")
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
        correlation_id = str(request.get("correlation_id") or "").strip()
        if correlation_id:
            selector += " |= " + json.dumps(correlation_id[:128])
        trace_id = str(request.get("trace_id") or "").strip()
        if trace_id:
            selector += " |= " + json.dumps(trace_id[:128])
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
        instance = PROMETHEUS_SERVICE_INSTANCES.get(service)
        if not instance:
            raise GrafanaMCPMappingError("No authorized Prometheus target mapping exists for this service.")
        semantic_service = "shopeasy" if service in {"checkout", "checkout-service"} else service
        if metric == "__available_metrics__":
            args[qkey] = f"{{instance={json.dumps(instance)}}}"
        else:
            semantic_entry = PROMETHEUS_SEMANTIC_METRICS.get(semantic_service, {}).get(metric.lower())
            percentile_match = re.fullmatch(r"(?:latency_)?p(50|90|95|99)", metric.lower())
            if percentile_match:
                bucket = PROMETHEUS_LATENCY_BUCKETS.get(semantic_service)
                if not bucket:
                    raise GrafanaMCPMappingError("Latency percentiles are not configured for this service.")
                percentile = int(percentile_match.group(1)) / 100
                args[qkey] = (
                    f'histogram_quantile({percentile:g}, '
                    f'sum by (le) (rate({bucket}{{instance={json.dumps(instance)}}}[5m])))'
                )
            elif semantic_entry is not None:
                args[qkey] = semantic_entry[0].format(inst=json.dumps(instance))
            elif re.fullmatch(r"[A-Za-z_:][A-Za-z0-9_:]*", metric):
                args[qkey] = f'{metric}{{instance={json.dumps(instance)}}}'
            else:
                raise GrafanaMCPMappingError("Metric must be an identifier or a supported latency percentile (p50, p90, p95, p99).")
        step_key = _find_property(props, ("step", "interval", "stepSeconds", "step_seconds"))
        if step_key:
            args[step_key] = 30 if props.get(step_key, {}).get("type") in {"integer", "number"} else "30s"
        query_type_key = _find_property(props, ("queryType", "query_type"))
        if query_type_key:
            args[query_type_key] = "instant" if metric == "__available_metrics__" else "range"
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
    def normalized_row(item: Mapping[str, Any]) -> Mapping[str, Any]:
        """Unwrap Grafana Loki's JSON-in-a-line envelope without dropping labels."""
        row = dict(item)
        line = row.get("line")
        if isinstance(line, str):
            try:
                parsed_line = json.loads(line)
            except (TypeError, ValueError):
                parsed_line = None
            if isinstance(parsed_line, Mapping):
                labels = row.get("labels") if isinstance(row.get("labels"), Mapping) else {}
                row = {**row, **parsed_line, **labels}
                row["line"] = line
        return row
    def walk(item: Any) -> None:
        if isinstance(item, Mapping):
            service_groups = item.get("services")
            if isinstance(service_groups, list) and any(
                isinstance(group, Mapping) and isinstance(group.get("spans"), list)
                for group in service_groups
            ):
                for group in service_groups:
                    if isinstance(group, Mapping):
                        service_name = group.get("serviceName") or group.get("service_name")
                        spans = []
                        for span in group.get("spans") or []:
                            if isinstance(span, Mapping) and service_name:
                                enriched = dict(span)
                                enriched.setdefault("serviceName", service_name)
                                spans.append(enriched)
                            else:
                                spans.append(span)
                        walk(spans)
                return
            if isinstance(item.get("spans"), list):
                walk(item["spans"])
                return
            if any(k in item for k in (
                "timestamp", "time", "ts", "values", "metric", "traceID", "traceId",
                "trace_id", "uid", "labels", "serviceName", "service_name",
                "startTimeUnixNano", "startTimeMs", "last_evaluation", "spanID", "spanId",
            )):
                candidates.append(normalized_row(item))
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

    if capability == "get_traces":
        def span_priority(span: Mapping[str, Any]) -> tuple[int, float]:
            text = json.dumps(span, ensure_ascii=False, default=str).lower()
            diagnostic = any(token in text for token in ("error", "exception", "timeout", "failed", "status_code"))
            duration = find_value(span, {"durationms", "duration_ms", "duration", "elapsed_ms"})
            try:
                duration_score = float(duration or 0)
            except (TypeError, ValueError):
                duration_score = 0.0
            return (int(diagnostic), duration_score)
        candidates.sort(key=span_priority, reverse=True)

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
        metric_points = item.get("values") if isinstance(item.get("values"), list) else []
        latest_finite_metric_point = None
        first_finite_metric_point = None
        finite_metric_values: list[float] = []
        if capability == "get_metrics":
            for point in metric_points:
                if not isinstance(point, (list, tuple)) or len(point) < 2:
                    continue
                try:
                    num_val = float(point[1])
                    if math.isfinite(num_val):
                        finite_metric_values.append(num_val)
                        if first_finite_metric_point is None:
                            first_finite_metric_point = point
                        latest_finite_metric_point = point
                except (TypeError, ValueError):
                    continue
        stamp = find_value(item, {"timestamp", "time", "ts", "starttimeunixnano", "starttimems", "last_evaluation"})
        if stamp is None and latest_finite_metric_point is not None:
            stamp = latest_finite_metric_point[0]
        elif stamp is None and metric_points and isinstance(metric_points[-1], (list, tuple)):
            stamp = metric_points[-1][0]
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
            if re.fullmatch(r"\d+(?:\.\d+)?", stamp):
                numeric = float(stamp)
                if numeric > 10**15:
                    numeric /= 1_000_000_000
                elif numeric > 10**12:
                    numeric /= 1_000
                try:
                    timestamp = datetime.fromtimestamp(numeric, tz=timezone.utc)
                except (OSError, OverflowError, ValueError):
                    timestamp = None
            else:
                try:
                    timestamp = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
                    if timestamp.tzinfo is None:
                        timestamp = timestamp.replace(tzinfo=timezone.utc)
                except ValueError:
                    timestamp = None
        summary_value = find_value(item, {"message", "name", "metric", "operationname", "traceid", "trace_id", "uid", "title"})
        if isinstance(summary_value, Mapping):
            summary_value = summary_value.get("__name__") or summary_value.get("name") or None
        metric_label = (request_arguments or {}).get("metric") if capability == "get_metrics" else None
        latest_metric_value = latest_finite_metric_point[1] if latest_finite_metric_point else None
        if capability == "get_metrics" and summary_value in (None, {}, []):
            summary_value = metric_label or "Prometheus metric"
        if summary_value is None:
            summary_value = f"Grafana {capability} result"
        if capability == "get_metrics" and latest_metric_value is not None:
            formatted_val = _format_metric_number(latest_metric_value)
            if (
                len(finite_metric_values) > 1
                and round(max(finite_metric_values), 6) != round(float(latest_metric_value), 6)
            ):
                formatted_peak = _format_metric_number(max(finite_metric_values))
                summary_value = f"{metric_label or summary_value}: peak {formatted_peak}, latest {formatted_val}"
            else:
                summary_value = f"{metric_label or summary_value}: {formatted_val}"
        elif capability == "get_metrics" and metric_points:
            summary_value = f"{metric_label or summary_value}: no finite datapoint"
        evidence_source_type = {
            "search_logs": "log", "get_metrics": "metric", "get_traces": "trace",
            "get_alert_details": "alert",
        }.get(capability, capability)
        raw_metric_obj = item.get("metric")
        scalar_metric_from_item = None
        if isinstance(raw_metric_obj, Mapping):
            scalar_metric_from_item = raw_metric_obj.get("__name__") or raw_metric_obj.get("name")
        elif isinstance(raw_metric_obj, str) and raw_metric_obj.strip():
            scalar_metric_from_item = raw_metric_obj.strip()
        resolved_metric_name = (
            find_value(item, {"metricname", "__name__"})
            or metric_label
            or scalar_metric_from_item
        )
        if isinstance(resolved_metric_name, Mapping):
            resolved_metric_name = resolved_metric_name.get("__name__") or resolved_metric_name.get("name")
        if not isinstance(resolved_metric_name, str) or not resolved_metric_name.strip():
            resolved_metric_name = None

        resolved_unit = find_value(item, {"unit", "metricunit"})
        if (
            not resolved_unit
            and capability == "get_metrics"
            and (
                (isinstance(metric_label, str) and re.fullmatch(r"(?:latency_)?p(?:50|90|95|99)", metric_label.strip(), re.IGNORECASE))
                or (isinstance(resolved_metric_name, str) and resolved_metric_name.endswith("_seconds"))
            )
        ):
            resolved_unit = "s"
        elif (
            not resolved_unit
            and capability == "get_metrics"
            and isinstance(metric_label, str)
            and requested_service in PROMETHEUS_SEMANTIC_METRICS
            and metric_label.strip().lower() in PROMETHEUS_SEMANTIC_METRICS[str(requested_service)]
        ):
            resolved_unit = PROMETHEUS_SEMANTIC_METRICS[str(requested_service)][metric_label.strip().lower()][1]

        formatted_latest_value = (
            _format_metric_number(latest_metric_value)
            if capability == "get_metrics" and latest_metric_value is not None
            else latest_metric_value
        )
        first_metric_value = first_finite_metric_point[1] if first_finite_metric_point else None
        series_change = (
            round(float(latest_metric_value) - float(first_metric_value), 4)
            if latest_metric_value is not None and first_metric_value is not None
            else None
        )
        series_direction = (
            "increased" if series_change is not None and series_change > 0
            else "decreased" if series_change is not None and series_change < 0
            else "unchanged" if series_change == 0
            else None
        )

        records.append(EvidenceRecord(
            evidence_id=f"ev-gfm-{digest}",
            source_type=evidence_source_type,
            source=sanitize_sensitive_text(str(find_value(item, {"service_name", "servicename", "service.name", "service"}) or requested_service or "Grafana MCP"))[:120],
            timestamp=timestamp,
            summary=sanitize_sensitive_text(str(summary_value))[:240],
            content=sanitize_sensitive_text(json.dumps(safe, ensure_ascii=False, default=str))[:4000],
            metadata={
                "provider": "grafana-mcp", "remote_tool": tool_name,
                "datasource_uid": datasource_uid, "provenance": "mcp",
                "severity": find_value(item, {"severity"}) or find_value(item, {"level", "status"}),
                "error_type": find_value(item, {"error_type", "errortype", "exception_type"}),
                "error_code": find_value(item, {"error_code", "errorcode"}),
                "message": find_value(item, {"message", "msg"}),
                "event_name": find_value(item, {"event_name", "eventname"}),
                "downstream": find_value(item, {"downstream", "dependency", "peer"}),
                "environment": find_value(item, {"environment", "env"}),
                "duration_ms": find_value(item, {"duration_ms", "elapsed_ms", "latency_ms"}),
                "span_duration_ms": find_value(item, {"durationms", "duration_ms", "duration", "elapsed_ms"}),
                "configured_timeout_ms": find_value(item, {"configured_timeout_ms", "timeout_ms"}),
                "span_id": find_value(item, {"spanid", "span_id"}),
                "request_id": find_value(item, {"requestid", "request_id"}),
                "correlation_id": find_value(item, {"correlation_id", "correlationid"}),
                "trace_id": find_value(item, {"traceid", "trace_id", "trace_id_hex"}),
                "metric_name": resolved_metric_name,
                "value": formatted_latest_value,
                "series_peak": round(max(finite_metric_values), 4) if finite_metric_values else None,
                "series_min": round(min(finite_metric_values), 4) if finite_metric_values else None,
                "series_sample_count": len(finite_metric_values) if finite_metric_values else None,
                "series_first_value": round(float(first_metric_value), 4) if first_metric_value is not None else None,
                "series_change": series_change,
                "series_direction": series_direction,
                "labels": find_value(item, {"labels", "stream"}),
                "unit": resolved_unit,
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
