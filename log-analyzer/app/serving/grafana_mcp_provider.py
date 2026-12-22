"""Capability mapping and bounded EvidenceRecord normalization for Grafana MCP."""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from typing import Any, Mapping

from app.data.alert_normalization import canonical_telemetry_service as _canonical_telemetry_service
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
    "payment": "shopeasy:8001",
    "inventory": "shopeasy:8001",
}


def canonical_telemetry_service(service: str) -> str:
    """Map recognized ShopEasy route/service aliases to its telemetry identity."""
    return _canonical_telemetry_service(service)

PROMETHEUS_LATENCY_BUCKETS = {
    "shopeasy": "shopeasy_checkout_duration_seconds_bucket",
    "checkout": "shopeasy_checkout_duration_seconds_bucket",
    "checkout-service": "shopeasy_checkout_duration_seconds_bucket",
    "payment": "shopeasy_payment_duration_seconds_bucket",
    "inventory": "shopeasy_inventory_database_operation_duration_seconds_bucket",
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


PROMETHEUS_AGGREGATIONS = ("raw", "rate", "increase", "avg", "p50", "p90", "p95", "p99", "ratio")
PROMETHEUS_WINDOWS = ("1m", "2m", "5m", "10m", "15m")
_PROMETHEUS_IDENT_RE = re.compile(r"^[A-Za-z_:][A-Za-z0-9_:]*$")
_PROMETHEUS_LABEL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MAX_REASONABLE_DURATION_MS = 86_400_000.0  # 24h; guards uint64 negative-duration underflows


def _valid_duration_ms(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num) or num < 0.0 or num > _MAX_REASONABLE_DURATION_MS:
        return None
    return num


def _iso_utc_from_epoch(value: Any) -> str | None:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    if num > 10**15:
        num /= 1_000_000_000
    elif num > 10**12:
        num /= 1_000
    try:
        return datetime.fromtimestamp(num, tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (OSError, OverflowError, ValueError):
        return None


def _compact_metric_timeline(points: list[tuple[Any, float]], *, max_points: int = 8) -> list[list[Any]]:
    """Keep first, first-nonzero, peak, last-nonzero, latest, and evenly spaced points."""
    if not points:
        return []
    keep_idx: set[int] = {0, len(points) - 1}
    nz_indices = [i for i, (_, v) in enumerate(points) if v != 0.0]
    if nz_indices:
        keep_idx.add(nz_indices[0])
        keep_idx.add(nz_indices[-1])
        peak_i = max(range(len(points)), key=lambda i: points[i][1])
        keep_idx.add(peak_i)
    else:
        peak_i = max(range(len(points)), key=lambda i: points[i][1])
        keep_idx.add(peak_i)
    if len(points) <= max_points:
        chosen = list(range(len(points)))
    else:
        # Fill remaining slots evenly across the series.
        step = (len(points) - 1) / max(1, max_points - 1)
        for slot in range(max_points):
            if len(keep_idx) >= max_points:
                break
            keep_idx.add(min(len(points) - 1, round(slot * step)))
        chosen = sorted(keep_idx)[:max_points]
    timeline: list[list[Any]] = []
    for idx in chosen:
        ts_iso = _iso_utc_from_epoch(points[idx][0])
        ts_short = ts_iso[11:19] + "Z" if ts_iso and len(ts_iso) >= 19 else str(points[idx][0])
        timeline.append([ts_short, round(points[idx][1], 4)])
    return timeline


def _strip_histogram_suffix(metric: str) -> str:
    for suffix in ("_bucket", "_sum", "_count", "_created"):
        if metric.endswith(suffix) and len(metric) > len(suffix):
            return metric[: -len(suffix)]
    return metric


def classify_prometheus_metric_names(names: list[str] | tuple[str, ...]) -> list[dict[str, Any]]:
    """Classify discovered Prometheus metric names by standard suffix conventions.

    Groups histogram/summary sub-series (`_bucket`, `_sum`, `_count`) and flags
    cumulative counters (`_total`) vs gauges without hardcoding app metric names.
    """
    unique = sorted({str(n or "").strip() for n in names if str(n or "").strip()})
    name_set = set(unique)
    buckets = {n[:-7] for n in unique if n.endswith("_bucket") and len(n) > 7}
    sums = {n[:-4] for n in unique if n.endswith("_sum") and len(n) > 4}
    counts = {n[:-6] for n in unique if n.endswith("_count") and len(n) > 6}
    summaries = (sums & counts) - buckets

    classified: list[dict[str, Any]] = []
    emitted_families: set[str] = set()
    for name in unique:
        if name.endswith("_created"):
            # Internal creation-timestamp series paired with counters/histograms.
            continue
        base = _strip_histogram_suffix(name)
        if base in buckets and name in {f"{base}_bucket", f"{base}_sum", f"{base}_count"}:
            if base not in emitted_families:
                emitted_families.add(base)
                classified.append({
                    "metric": base,
                    "kind": "histogram",
                    "members": [m for m in (f"{base}_bucket", f"{base}_sum", f"{base}_count") if m in name_set],
                    "recommended_aggregations": ["p50", "p90", "p95", "p99", "avg", "rate"],
                })
            continue
        if base in summaries and name in {f"{base}_sum", f"{base}_count"}:
            if base not in emitted_families:
                emitted_families.add(base)
                classified.append({
                    "metric": base,
                    "kind": "summary",
                    "members": [m for m in (f"{base}_sum", f"{base}_count") if m in name_set],
                    "recommended_aggregations": ["avg", "rate"],
                })
            continue
        if name.endswith("_total") or name.endswith("_count"):
            classified.append({
                "metric": name,
                "kind": "counter",
                "recommended_aggregations": ["rate", "increase"],
            })
        elif name.endswith("_info"):
            classified.append({
                "metric": name,
                "kind": "info",
                "recommended_aggregations": ["raw"],
            })
        else:
            classified.append({
                "metric": name,
                "kind": "gauge",
                "recommended_aggregations": ["raw"],
            })
    return classified


def _infer_raw_metric_kind_and_note(metric_name: str | None) -> tuple[str | None, str | None]:
    name = str(metric_name or "").strip()
    if not name:
        return None, None
    if name.endswith("_sum"):
        return (
            "cumulative_histogram_sum",
            "Cumulative sum since process start (monotonically increases during traffic and flatlines after traffic stops). Use aggregation='p95', 'avg', or 'rate' instead of interpreting raw values as latency.",
        )
    if name.endswith("_count"):
        return (
            "cumulative_count",
            "Cumulative observation count since process start. Use aggregation='rate' or 'increase' instead of reading raw values as throughput.",
        )
    if name.endswith("_bucket"):
        return (
            "cumulative_histogram_bucket",
            "Cumulative histogram bucket series. Use aggregation='p50'/'p90'/'p95'/'p99' instead of querying raw buckets.",
        )
    if name.endswith("_total"):
        return (
            "cumulative_counter",
            "Cumulative counter since process start. Use aggregation='rate' or 'increase' to measure change over time.",
        )
    if name.endswith("_created"):
        return (
            "metric_created_timestamp",
            "Unix timestamp when the counter/histogram series was initialized, not an operational measurement.",
        )
    return "gauge", None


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
    requested_service = str(request.get("service") or "").strip()
    service = canonical_telemetry_service(requested_service)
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
        telemetry_service = canonical_telemetry_service(service)
        selector = "{service_name=" + json.dumps(telemetry_service) + "}"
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
            # Severity is a structured log field. Message substring matching
            # misses info/warn/error distinctions and can match unrelated text.
            selector += f' | json | severity=~"(?i)(?:{alternatives})" or level=~"(?i)(?:{alternatives})"'
        args[qkey] = selector
        direction_raw = str(request.get("direction") or "").strip().lower()
        if direction_raw:
            if direction_raw not in {"backward", "forward"}:
                raise GrafanaMCPMappingError("direction must be 'backward' or 'forward'.")
            dir_key = _find_property(props, ("direction",))
            if dir_key:
                args[dir_key] = direction_raw
        limit_key = _find_property(props, ("limit", "maxLines", "max_lines"))
        if limit_key:
            args[limit_key] = 20
        format_key = _find_property(props, ("format",))
        if format_key and str(request.get("query_type") or "range").strip().lower() != "instant":
            format_spec = props.get(format_key)
            allowed_formats = format_spec.get("enum") if isinstance(format_spec, Mapping) else None
            if allowed_formats is None or "compact" in allowed_formats:
                args[format_key] = "compact"
    elif capability == "get_metrics":
        qkey = _find_property(props, ("query", "expr", "promql"))
        if not qkey:
            raise GrafanaMCPMappingError("Discovered Prometheus tool has no supported query argument.")
        metric = str(request.get("metric") or "").strip()
        aggregation = str(request.get("aggregation") or "").strip().lower() or None
        window = str(request.get("window") or "5m").strip().lower()
        denominator_metric = str(request.get("denominator_metric") or "").strip() or None
        raw_group_by = request.get("group_by")
        group_by: list[str] = []
        if raw_group_by is not None:
            if not isinstance(raw_group_by, (list, tuple)):
                raise GrafanaMCPMappingError("group_by must be a list of Prometheus label names.")
            for lbl in raw_group_by[:3]:
                cleaned_lbl = str(lbl or "").strip()
                if not _PROMETHEUS_LABEL_RE.fullmatch(cleaned_lbl):
                    raise GrafanaMCPMappingError("group_by must contain valid Prometheus label names.")
                if cleaned_lbl not in group_by:
                    group_by.append(cleaned_lbl)
        by_clause = f" by ({', '.join(group_by)})" if group_by else ""
        instance = PROMETHEUS_SERVICE_INSTANCES.get(service)
        if not instance:
            raise GrafanaMCPMappingError("No authorized Prometheus target mapping exists for this service.")
        inst_lit = json.dumps(instance)
        semantic_service = canonical_telemetry_service(service)
        if metric == "__available_metrics__":
            args[qkey] = f"{{instance={inst_lit}}}"
        elif aggregation and aggregation != "raw":
            if aggregation not in PROMETHEUS_AGGREGATIONS:
                raise GrafanaMCPMappingError(
                    f"aggregation must be one of {', '.join(PROMETHEUS_AGGREGATIONS)}."
                )
            if window not in PROMETHEUS_WINDOWS:
                raise GrafanaMCPMappingError(
                    f"window must be one of {', '.join(PROMETHEUS_WINDOWS)}."
                )
            if not _PROMETHEUS_IDENT_RE.fullmatch(metric):
                raise GrafanaMCPMappingError(
                    "Metric must be a valid Prometheus identifier from list_metrics when using aggregation."
                )
            if aggregation in {"p50", "p90", "p95", "p99"}:
                base = _strip_histogram_suffix(metric)
                percentile = int(aggregation[1:]) / 100
                le_labels = ", ".join(["le", *[lbl for lbl in group_by if lbl != "le"]])
                args[qkey] = (
                    f"histogram_quantile({percentile:g}, "
                    f"sum by ({le_labels}) (rate({base}_bucket{{instance={inst_lit}}}[{window}])))"
                )
            elif aggregation == "avg":
                base = _strip_histogram_suffix(metric)
                args[qkey] = (
                    f"sum{by_clause}(rate({base}_sum{{instance={inst_lit}}}[{window}])) "
                    f"/ clamp_min(sum{by_clause}(rate({base}_count{{instance={inst_lit}}}[{window}])), 0.001)"
                )
            elif aggregation == "rate":
                args[qkey] = f"sum{by_clause}(rate({metric}{{instance={inst_lit}}}[{window}]))"
            elif aggregation == "increase":
                args[qkey] = f"sum{by_clause}(increase({metric}{{instance={inst_lit}}}[{window}]))"
            elif aggregation == "ratio":
                if not denominator_metric or not _PROMETHEUS_IDENT_RE.fullmatch(denominator_metric):
                    raise GrafanaMCPMappingError(
                        "denominator_metric must be a valid Prometheus identifier when aggregation='ratio'."
                    )
                def _ratio_term(m_name: str) -> str:
                    if m_name.endswith(("_total", "_count", "_sum")):
                        return f"sum{by_clause}(rate({m_name}{{instance={inst_lit}}}[{window}]))"
                    return f"sum{by_clause}({m_name}{{instance={inst_lit}}})"
                args[qkey] = f"{_ratio_term(metric)} / clamp_min({_ratio_term(denominator_metric)}, 0.001)"
        else:
            semantic_entry = PROMETHEUS_SEMANTIC_METRICS.get(semantic_service, {}).get(metric.lower())
            percentile_match = re.fullmatch(r"(?:latency_)?p(50|90|95|99)", metric.lower())
            if percentile_match:
                bucket = PROMETHEUS_LATENCY_BUCKETS.get(requested_service) or PROMETHEUS_LATENCY_BUCKETS.get(semantic_service)
                if not bucket:
                    raise GrafanaMCPMappingError("Latency percentiles are not configured for this service.")
                percentile = int(percentile_match.group(1)) / 100
                args[qkey] = (
                    f'histogram_quantile({percentile:g}, '
                    f'sum by (le) (rate({bucket}{{instance={inst_lit}}}[{window if window in PROMETHEUS_WINDOWS else "5m"}])))'
                )
            elif semantic_entry is not None:
                args[qkey] = semantic_entry[0].format(inst=inst_lit)
            elif _PROMETHEUS_IDENT_RE.fullmatch(metric):
                args[qkey] = f'{metric}{{instance={inst_lit}}}'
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
            conditions = [f'resource.service.name = {json.dumps(canonical_telemetry_service(service))}']
            min_duration_ms = request.get("min_duration_ms")
            trace_filter = str(request.get("trace_filter") or "diagnostic").strip().lower()
            if min_duration_ms is not None:
                try:
                    ms_val = int(float(min_duration_ms))
                except (TypeError, ValueError):
                    raise GrafanaMCPMappingError("min_duration_ms must be a positive integer.")
                if ms_val < 1 or ms_val > 3_600_000:
                    raise GrafanaMCPMappingError("min_duration_ms must be between 1 and 3600000.")
                conditions.append(f"duration > {ms_val}ms")
            elif trace_filter == "diagnostic":
                conditions.append("(status = error || duration > 200ms)")
                conditions.append('name !~ "(?i).*(?:/health|/metrics|healthz|readyz).*"')
            elif trace_filter == "non_health":
                conditions.append('name !~ "(?i).*(?:/health|/metrics|healthz|readyz).*"')
            args[qkey] = "{ " + " && ".join(conditions) + " }"
            limit_key = _find_property(props, ("limit", "maxResults", "max_results"))
            if limit_key:
                args[limit_key] = 10

    required = schema.get("required") or []
    missing = [name for name in required if name not in args and name not in {"limit", "maxLines", "max_lines"}]
    if missing:
        raise GrafanaMCPMappingError("Discovered Grafana tool requires unsupported arguments: " + ", ".join(map(str, missing)))
    return args


def extract_prometheus_metric_names(
    response: Mapping[str, Any],
    *,
    max_names: int = 200,
) -> list[str]:
    """Extract distinct Prometheus metric names directly from an MCP query response."""
    if not isinstance(response, Mapping) or response.get("is_error") or response.get("truncated"):
        return []
    value = response.get("structured_content")
    if value is None:
        for text in response.get("text_content") or []:
            try:
                value = json.loads(text)
                break
            except (TypeError, ValueError):
                continue
    names: set[str] = set()

    def walk(node: Any) -> None:
        if isinstance(node, Mapping):
            metric = node.get("metric")
            if isinstance(metric, Mapping):
                name = str(metric.get("__name__") or metric.get("name") or "").strip()
                if name:
                    names.add(name)
            elif isinstance(metric, str) and metric.strip():
                names.add(metric.strip())
            if "__name__" in node and isinstance(node["__name__"], str) and node["__name__"].strip():
                names.add(node["__name__"].strip())
            for key, child in node.items():
                if key not in {"metric", "values", "value"}:
                    walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(value)
    return sorted(names)[:max_names]


def _recover_complete_json_records(text: str) -> Any | None:
    """Recover complete log objects from a truncated Loki JSON response string."""
    if not isinstance(text, str) or not text.strip():
        return None
    decoder = json.JSONDecoder()
    # Try compact format: {"data":[],"streams":[{"labels":...,"lines":[...]}...]}
    streams_idx = text.find('"streams"')
    if streams_idx != -1:
        arr_start = text.find("[", streams_idx)
        if arr_start != -1:
            recovered_streams: list[dict[str, Any]] = []
            pos = arr_start + 1
            length = len(text)
            while pos < length:
                while pos < length and text[pos] in " \t\r\n,":
                    pos += 1
                if pos >= length or text[pos] == "]":
                    break
                try:
                    obj, end_pos = decoder.raw_decode(text, pos)
                except ValueError:
                    # Partial trailing stream object: attempt to salvage complete lines inside it.
                    lines_idx = text.find('"lines"', pos)
                    if lines_idx != -1:
                        lines_arr = text.find("[", lines_idx)
                        if lines_arr != -1:
                            partial_lines: list[dict[str, Any]] = []
                            lpos = lines_arr + 1
                            while lpos < length:
                                while lpos < length and text[lpos] in " \t\r\n,":
                                    lpos += 1
                                if lpos >= length or text[lpos] == "]":
                                    break
                                try:
                                    lobj, lend = decoder.raw_decode(text, lpos)
                                except ValueError:
                                    break
                                if isinstance(lobj, Mapping):
                                    partial_lines.append(dict(lobj))
                                lpos = lend
                            if partial_lines:
                                header_blob = text[pos:lines_idx].rstrip(" \t\r\n,")
                                header: dict[str, Any] = {}
                                try:
                                    parsed_hdr = json.loads(header_blob + "}")
                                    if isinstance(parsed_hdr, Mapping):
                                        header = dict(parsed_hdr)
                                except ValueError:
                                    header = {}
                                header["lines"] = partial_lines
                                recovered_streams.append(header)
                    break
                if isinstance(obj, Mapping):
                    recovered_streams.append(dict(obj))
                pos = end_pos
            if recovered_streams:
                return {"data": [], "streams": recovered_streams}
    # Try full format: {"data":[{...},{...},...]}
    data_idx = text.find('"data"')
    if data_idx != -1:
        arr_start = text.find("[", data_idx)
        if arr_start != -1:
            recovered_rows: list[dict[str, Any]] = []
            pos = arr_start + 1
            length = len(text)
            while pos < length:
                while pos < length and text[pos] in " \t\r\n,":
                    pos += 1
                if pos >= length or text[pos] == "]":
                    break
                try:
                    obj, end_pos = decoder.raw_decode(text, pos)
                except ValueError:
                    break
                if isinstance(obj, Mapping):
                    recovered_rows.append(dict(obj))
                pos = end_pos
            if recovered_rows:
                return {"data": recovered_rows}
    return None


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
    allow_truncated: bool = False,
) -> list[EvidenceRecord]:
    """Normalize concrete MCP rows into deterministic, provenance-bearing evidence."""
    if response.get("is_error") or (response.get("truncated") and not allow_truncated):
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
        if value is None and allow_truncated:
            for text in texts:
                recovered = _recover_complete_json_records(text)
                if recovered is not None:
                    value = recovered
                    break
    candidates: list[Mapping[str, Any]] = []
    def normalized_row(item: Mapping[str, Any], *, prefer_parsed_line: bool = False) -> Mapping[str, Any]:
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
                if prefer_parsed_line:
                    # For compact streams, merge labels first so parsed JSON fields
                    # (duration_ms, db_duration_ms, error_code, error_type, etc.) win.
                    row = {**labels, **row, **parsed_line}
                else:
                    row = {**row, **parsed_line, **labels}
                if parsed_line:
                    # Parsed structured fields replace the duplicate escaped JSON line.
                    row.pop("line", None)
                else:
                    row["line"] = line
        return row
    def walk(
        item: Any,
        inherited_trace_id: str | None = None,
        inherited_service: str | None = None,
    ) -> None:
        if isinstance(item, Mapping):
            # Support Grafana MCP query_loki_logs format="compact" stream-grouped shape.
            compact_streams = item.get("streams")
            if (
                capability == "search_logs"
                and isinstance(compact_streams, list)
                and any(isinstance(st, Mapping) and isinstance(st.get("lines"), list) for st in compact_streams)
            ):
                for stream in compact_streams:
                    if not isinstance(stream, Mapping):
                        continue
                    lines = stream.get("lines")
                    if not isinstance(lines, list):
                        continue
                    header_labels = stream.get("labels") if isinstance(stream.get("labels"), Mapping) else {}
                    header_struct = (
                        stream.get("structuredMetadata")
                        if isinstance(stream.get("structuredMetadata"), Mapping)
                        else {}
                    )
                    header_parsed = stream.get("parsed") if isinstance(stream.get("parsed"), Mapping) else {}
                    for entry in lines:
                        if not isinstance(entry, Mapping):
                            continue
                        line_labels = entry.get("labels") if isinstance(entry.get("labels"), Mapping) else {}
                        line_struct = (
                            entry.get("structuredMetadata")
                            if isinstance(entry.get("structuredMetadata"), Mapping)
                            else {}
                        )
                        line_parsed = entry.get("parsed") if isinstance(entry.get("parsed"), Mapping) else {}
                        merged_labels = {**header_labels, **line_labels}
                        merged_struct = {**header_struct, **line_struct}
                        merged_parsed = {**header_parsed, **line_parsed}
                        merged: dict[str, Any] = {
                            **merged_labels,
                            **merged_struct,
                            **merged_parsed,
                        }
                        if entry.get("timestamp") is not None:
                            merged["timestamp"] = entry["timestamp"]
                        if isinstance(entry.get("line"), str):
                            merged["line"] = entry["line"]
                        if merged_labels:
                            merged["labels"] = merged_labels
                        if merged_struct:
                            merged["structuredMetadata"] = merged_struct
                        if merged_parsed:
                            merged["parsed"] = merged_parsed
                        candidates.append(dict(normalized_row(merged, prefer_parsed_line=True)))
                return
            outer_trace_id = (
                str(item.get("traceId") or item.get("traceID") or item.get("trace_id") or item.get("trace_id_hex") or "").strip()
                or inherited_trace_id
            )
            outer_service = (
                str(item.get("serviceName") or item.get("service_name") or item.get("rootServiceName") or "").strip()
                or inherited_service
            )
            service_groups = item.get("services")
            if isinstance(service_groups, list) and any(
                isinstance(group, Mapping) and isinstance(group.get("spans"), list)
                for group in service_groups
            ):
                for group in service_groups:
                    if isinstance(group, Mapping):
                        service_name = group.get("serviceName") or group.get("service_name") or outer_service
                        spans = []
                        for span in group.get("spans") or []:
                            if isinstance(span, Mapping):
                                enriched = dict(span)
                                if service_name:
                                    enriched.setdefault("serviceName", service_name)
                                if outer_trace_id:
                                    enriched.setdefault("traceId", outer_trace_id)
                                spans.append(enriched)
                            else:
                                spans.append(span)
                        walk(spans, outer_trace_id, service_name)
                return
            if isinstance(item.get("spans"), list):
                enriched_spans = []
                for span in item["spans"]:
                    if isinstance(span, Mapping):
                        enriched = dict(span)
                        if outer_trace_id:
                            enriched.setdefault("traceId", outer_trace_id)
                        if outer_service:
                            enriched.setdefault("serviceName", outer_service)
                        enriched_spans.append(enriched)
                    else:
                        enriched_spans.append(span)
                walk(enriched_spans, outer_trace_id, outer_service)
                return
            if isinstance(item.get("batches"), list):
                for batch in item["batches"]:
                    if not isinstance(batch, Mapping):
                        continue
                    batch_service = outer_service
                    resource = batch.get("resource")
                    if isinstance(resource, Mapping) and isinstance(resource.get("attributes"), list):
                        for attr in resource["attributes"]:
                            if isinstance(attr, Mapping) and str(attr.get("key") or "").lower() == "service.name":
                                val = attr.get("value")
                                if isinstance(val, Mapping):
                                    val = val.get("stringValue") or val.get("string_value") or val.get("value")
                                if val:
                                    batch_service = str(val).strip()
                    for scope_spans in batch.get("scopeSpans") or batch.get("scope_spans") or []:
                        if isinstance(scope_spans, Mapping) and isinstance(scope_spans.get("spans"), list):
                            walk(scope_spans, outer_trace_id, batch_service)
                return
            if any(k in item for k in (
                "timestamp", "time", "ts", "values", "metric", "traceID", "traceId",
                "trace_id", "uid", "labels", "serviceName", "service_name",
                "startTimeUnixNano", "startTimeMs", "last_evaluation", "spanID", "spanId",
            )):
                row = dict(normalized_row(item))
                if capability == "get_traces":
                    if inherited_trace_id and not any(row.get(k) for k in ("traceId", "traceID", "trace_id", "trace_id_hex")):
                        row["traceId"] = inherited_trace_id
                    if inherited_service and not any(row.get(k) for k in ("serviceName", "service_name", "rootServiceName")):
                        row["serviceName"] = inherited_service
                candidates.append(row)
            else:
                for child in item.values():
                    walk(child, outer_trace_id, outer_service)
        elif isinstance(item, list):
            for child in item:
                walk(child, inherited_trace_id, inherited_service)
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
            attrs = span.get("attributes") if isinstance(span.get("attributes"), Mapping) else {}
            status_val = str(span.get("status") or "").strip().lower()
            events = span.get("events") if isinstance(span.get("events"), list) else []
            http_status_raw = attrs.get("http.status_code") or attrs.get("http.response.status_code")
            try:
                http_error = http_status_raw is not None and int(http_status_raw) >= 400
            except (TypeError, ValueError):
                http_error = False
            has_exception_event = any(
                isinstance(ev, Mapping) and any(tok in str(ev.get("name") or "").lower() for tok in ("exception", "error", "timeout"))
                for ev in events
            )
            has_error_attr = any(
                str(k).lower() in {"error", "exception.type", "error.type"} and v not in (None, "", False, "false", "0")
                for k, v in attrs.items()
            )
            diagnostic = status_val in {"error", "status_code_error"} or http_error or has_exception_event or has_error_attr
            duration = _valid_duration_ms(find_value(span, {"durationms", "duration_ms", "duration", "elapsed_ms"}))
            if duration is None:
                dur_nanos = find_value(span, {"durationnanos", "duration_nanos"})
                if dur_nanos is not None:
                    try:
                        duration = _valid_duration_ms(float(dur_nanos) / 1_000_000.0)
                    except (TypeError, ValueError):
                        duration = None
            duration_score = duration or 0.0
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
        peak_finite_metric_point = None
        finite_metric_pairs: list[tuple[Any, float]] = []
        finite_metric_values: list[float] = []
        if capability == "get_metrics":
            for point in metric_points:
                if not isinstance(point, (list, tuple)) or len(point) < 2:
                    continue
                try:
                    num_val = float(point[1])
                    if math.isfinite(num_val):
                        finite_metric_values.append(num_val)
                        finite_metric_pairs.append((point[0], num_val))
                        if first_finite_metric_point is None:
                            first_finite_metric_point = point
                        if peak_finite_metric_point is None or num_val > float(peak_finite_metric_point[1]):
                            peak_finite_metric_point = point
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
        summary_value = None
        for key_group in (
            {"message"},
            {"roottracename", "root_trace_name"},
            {"operationname", "operation_name"},
            {"name"},
            {"metric"},
            {"title"},
            {"traceid", "trace_id"},
            {"uid"},
        ):
            summary_value = find_value(item, key_group)
            if summary_value not in (None, "", {}, []):
                break
        if isinstance(summary_value, Mapping):
            summary_value = summary_value.get("__name__") or summary_value.get("name") or None
        req_args = request_arguments or {}
        metric_label = req_args.get("metric") if capability == "get_metrics" else None
        req_aggregation = str(req_args.get("aggregation") or "").strip().lower() or None if capability == "get_metrics" else None
        req_window = str(req_args.get("window") or "5m").strip().lower() if capability == "get_metrics" and req_aggregation and req_aggregation != "raw" else None
        req_denom = str(req_args.get("denominator_metric") or "").strip() or None if capability == "get_metrics" else None
        raw_metric_obj = item.get("metric")
        distinguishing_labels: dict[str, str] = {}
        if isinstance(raw_metric_obj, Mapping):
            distinguishing_labels = {
                str(k): str(v)
                for k, v in raw_metric_obj.items()
                if str(k) not in {"__name__", "instance", "job"} and v not in (None, "")
            }
        label_suffix = (
            "{" + ",".join(f'{k}="{v}"' for k, v in sorted(distinguishing_labels.items())) + "}"
            if capability == "get_metrics" and distinguishing_labels
            else ""
        )
        display_metric_label = metric_label
        if capability == "get_metrics" and metric_label and req_aggregation and req_aggregation != "raw":
            if req_aggregation == "ratio" and req_denom:
                display_metric_label = f"{metric_label}{label_suffix}/{req_denom} ({req_aggregation}, {req_window})"
            else:
                display_metric_label = f"{metric_label}{label_suffix} ({req_aggregation}, {req_window})"
        elif capability == "get_metrics" and metric_label and label_suffix:
            display_metric_label = f"{metric_label}{label_suffix}"
        latest_metric_value = latest_finite_metric_point[1] if latest_finite_metric_point else None
        if capability == "get_metrics" and summary_value in (None, {}, []):
            summary_value = display_metric_label or "Prometheus metric"
        if summary_value is None:
            summary_value = f"Grafana {capability} result"
        if capability == "get_metrics" and latest_metric_value is not None:
            formatted_val = _format_metric_number(latest_metric_value)
            if (
                len(finite_metric_values) > 1
                and round(max(finite_metric_values), 6) != round(float(latest_metric_value), 6)
            ):
                formatted_peak = _format_metric_number(max(finite_metric_values))
                summary_value = f"{display_metric_label or summary_value}: peak {formatted_peak}, latest {formatted_val}"
            else:
                summary_value = f"{display_metric_label or summary_value}: {formatted_val}"
        elif capability == "get_metrics" and metric_points:
            summary_value = f"{display_metric_label or summary_value}: no finite datapoint"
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

        metric_kind = None
        interpretation_note = None
        if capability == "get_metrics":
            if req_aggregation and req_aggregation != "raw":
                if req_aggregation in {"p50", "p90", "p95", "p99"}:
                    metric_kind = f"histogram_quantile_{req_aggregation}"
                elif req_aggregation == "avg":
                    metric_kind = "histogram_avg_rate_ratio"
                else:
                    metric_kind = req_aggregation
            elif isinstance(metric_label, str) and re.fullmatch(r"(?:latency_)?p(?:50|90|95|99)", metric_label.strip(), re.IGNORECASE):
                metric_kind = "histogram_quantile"
            else:
                metric_kind, interpretation_note = _infer_raw_metric_kind_and_note(resolved_metric_name)

        resolved_unit = find_value(item, {"unit", "metricunit"})
        if not resolved_unit and capability == "get_metrics":
            base_for_unit = _strip_histogram_suffix(resolved_metric_name or "") if resolved_metric_name else ""
            if (
                (isinstance(metric_label, str) and re.fullmatch(r"(?:latency_)?p(?:50|90|95|99)", metric_label.strip(), re.IGNORECASE))
                or (req_aggregation in {"p50", "p90", "p95", "p99", "avg"} and base_for_unit.endswith("_seconds"))
                or (isinstance(resolved_metric_name, str) and resolved_metric_name.endswith("_seconds") and req_aggregation in {None, "raw"})
            ):
                resolved_unit = "s"
            elif req_aggregation == "rate":
                resolved_unit = "/s"
            elif req_aggregation == "ratio":
                resolved_unit = "ratio"
            elif (
                isinstance(metric_label, str)
                and canonical_telemetry_service(requested_service) in PROMETHEUS_SEMANTIC_METRICS
                and metric_label.strip().lower() in PROMETHEUS_SEMANTIC_METRICS[canonical_telemetry_service(requested_service)]
            ):
                resolved_unit = PROMETHEUS_SEMANTIC_METRICS[canonical_telemetry_service(requested_service)][metric_label.strip().lower()][1]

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

        series_first_at = _iso_utc_from_epoch(first_finite_metric_point[0]) if first_finite_metric_point else None
        series_peak_at = _iso_utc_from_epoch(peak_finite_metric_point[0]) if peak_finite_metric_point else None
        series_last_at = _iso_utc_from_epoch(latest_finite_metric_point[0]) if latest_finite_metric_point else None
        nz_pairs = [(ts_raw, val) for ts_raw, val in finite_metric_pairs if val != 0.0]
        series_nonzero_first_at = _iso_utc_from_epoch(nz_pairs[0][0]) if nz_pairs else None
        series_nonzero_last_at = _iso_utc_from_epoch(nz_pairs[-1][0]) if nz_pairs else None
        series_timeline = _compact_metric_timeline(finite_metric_pairs) if capability == "get_metrics" and finite_metric_pairs else None

        item_attrs = item.get("attributes") if isinstance(item.get("attributes"), Mapping) else {}
        resolved_env = (
            find_value(item, {"environment", "env"})
            or item_attrs.get("resource.deployment.environment")
            or item_attrs.get("deployment.environment")
        )
        resolved_service = (
            find_value(item, {"service_name", "servicename", "service.name", "service"})
            or item_attrs.get("resource.service.name")
            or item_attrs.get("service.name")
            or requested_service
            or "Grafana MCP"
        )
        resolved_trace_id = find_value(item, {"traceid", "trace_id", "trace_id_hex"})
        resolved_span_id = find_value(item, {"spanid", "span_id"})
        if not resolved_span_id and capability == "get_traces" and isinstance(item.get("id"), str) and item["id"].strip():
            resolved_span_id = item["id"].strip()
        resolved_parent_span_id = find_value(item, {"parentspanid", "parent_span_id", "parentid", "parent_id"})
        resolved_duration_ms = find_value(item, {"duration_ms", "elapsed_ms", "latency_ms"})
        resolved_span_duration_ms = find_value(item, {"durationms", "duration_ms", "duration", "elapsed_ms"})
        if resolved_span_duration_ms is None:
            dur_nanos = find_value(item, {"durationnanos", "duration_nanos"})
            if dur_nanos is not None:
                try:
                    resolved_span_duration_ms = round(float(dur_nanos) / 1_000_000.0, 4)
                except (TypeError, ValueError):
                    resolved_span_duration_ms = None
        if capability == "get_traces":
            resolved_span_duration_ms = _valid_duration_ms(resolved_span_duration_ms)
            resolved_duration_ms = _valid_duration_ms(resolved_duration_ms)
            if resolved_duration_ms is None:
                resolved_duration_ms = resolved_span_duration_ms
        resolved_operation = (
            (item.get("name") if capability == "get_traces" and isinstance(item.get("name"), str) else None)
            or find_value(item, {"operationname", "operation_name", "roottracename", "root_trace_name"})
        )
        resolved_result = (
            find_value(item, {"result", "status_code"})
            or item_attrs.get("http.status_code")
            or item_attrs.get("http.response.status_code")
        )

        records.append(EvidenceRecord(
            evidence_id=f"ev-gfm-{digest}",
            source_type=evidence_source_type,
            source=sanitize_sensitive_text(str(resolved_service))[:120],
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
                "environment": resolved_env,
                "duration_ms": resolved_duration_ms,
                "span_duration_ms": resolved_span_duration_ms,
                "configured_timeout_ms": find_value(item, {"configured_timeout_ms", "timeout_ms"}),
                "span_id": resolved_span_id,
                "parent_span_id": resolved_parent_span_id,
                "operation_name": resolved_operation,
                "request_id": find_value(item, {"requestid", "request_id"}),
                "correlation_id": find_value(item, {"correlation_id", "correlationid"}),
                "trace_id": resolved_trace_id,
                "order_id": find_value(item, {"order_id", "orderid"}),
                "payment_id": find_value(item, {"payment_id", "paymentid"}),
                "result": resolved_result,
                "root_trace_name": find_value(item, {"roottracename", "root_trace_name"}),
                "metric_name": resolved_metric_name,
                "metric_kind": metric_kind,
                "aggregation": req_aggregation,
                "window": req_window,
                "interpretation_note": interpretation_note,
                "value": formatted_latest_value,
                "series_peak": round(max(finite_metric_values), 4) if finite_metric_values else None,
                "series_min": round(min(finite_metric_values), 4) if finite_metric_values else None,
                "series_sample_count": len(finite_metric_values) if finite_metric_values else None,
                "series_first_value": round(float(first_metric_value), 4) if first_metric_value is not None else None,
                "series_first_at": series_first_at,
                "series_peak_at": series_peak_at,
                "series_last_at": series_last_at,
                "series_nonzero_first_at": series_nonzero_first_at,
                "series_nonzero_last_at": series_nonzero_last_at,
                "series_timeline": series_timeline,
                "series_change": series_change,
                "series_direction": series_direction,
                "labels": (distinguishing_labels if capability == "get_metrics" and distinguishing_labels else find_value(item, {"labels", "stream"})),
                "unit": resolved_unit,
                "query": display_metric_label or req_args.get("query"),
                "observation_kind": "current_rule_state" if capability == "get_alert_details" else "telemetry_observation",
                "alert_rule_uid": find_value(item, {"uid", "ruleuid", "rule_uid"}) if capability == "get_alert_details" else None,
                "alert_expression": find_value(item, {"expr", "expression", "query"}) if capability == "get_alert_details" else None,
                "alert_threshold": find_value(item, {"threshold", "thresholdvalue"}) if capability == "get_alert_details" else None,
                "alert_state": find_value(item, {"state", "health", "currentstate", "status"}) if capability == "get_alert_details" else None,
                "alert_labels": find_value(item, {"labels"}) if capability == "get_alert_details" else None,
            },
        ))
    return records
