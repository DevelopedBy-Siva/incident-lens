"""Shared normalization for alert webhook records and their timeline metadata."""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Mapping


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def parse_utc_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def as_utc(value: datetime | None, fallback: datetime | None = None) -> datetime:
    parsed = parse_utc_timestamp(value) if value is not None else None
    return parsed or parse_utc_timestamp(fallback) or utc_now()


def _text(value: Any) -> str | None:
    if value is None:
        return None
    value = str(value).strip()
    return value or None


_SHOP_EASY_OPERATIONS = {"checkout", "checkout-service", "payment", "inventory"}


def canonical_telemetry_service(service: Any) -> str:
    """Resolve route labels to the service name actually emitted by telemetry."""
    cleaned = str(service or "").strip()
    if cleaned.lower() in {"shopeasy", *_SHOP_EASY_OPERATIONS}:
        return "shopeasy"
    return cleaned or "application"


def _merged_maps(*values: Any) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for value in values:
        if isinstance(value, Mapping):
            merged.update(value)
    return merged


def _condition_metadata(text: str | None) -> tuple[str | None, str | None, Any]:
    """Infer a comparator/unit/threshold from common human-written rule summaries."""
    if not text:
        return None, None, None
    match = re.search(
        r"\b(exceeds?|above|greater than|over|below|less than|under)\s+([0-9]+(?:\.[0-9]+)?)\s*(ms|s|sec(?:onds?)?|%|bytes?)\b",
        text,
        flags=re.IGNORECASE,
    )
    if not match:
        return None, None, None
    relation, threshold, unit = match.groups()
    comparator = "<" if relation.lower() in {"below", "less than", "under"} else ">"
    normalized_unit = {"ms": "milliseconds", "s": "seconds", "%": "%", "byte": "bytes", "bytes": "bytes"}.get(unit.lower(), "seconds")
    return comparator, normalized_unit, float(threshold)


def normalize_alert_metadata(
    notification: Mapping[str, Any],
    alert: Mapping[str, Any],
    *,
    provider: str,
    integration_service: str | None,
    received_at: datetime,
) -> dict[str, Any]:
    """Extract display and grouping fields without changing the supplied raw payload."""
    labels = _merged_maps(
        notification.get("groupLabels"),
        notification.get("commonLabels"),
        notification.get("labels"),
        alert.get("labels"),
    )
    annotations = _merged_maps(
        notification.get("commonAnnotations"),
        notification.get("annotations"),
        alert.get("annotations"),
    )
    values = alert.get("values") if isinstance(alert.get("values"), Mapping) else {}
    alert_name = (
        _text(labels.get("alertname"))
        or _text(alert.get("name"))
        or _text(notification.get("monitor_name"))
        or _text(notification.get("title"))
        or _text(notification.get("receiver"))
        or "Alert notification"
    )
    service = (
        _text(labels.get("service"))
        or _text(labels.get("svc"))
        or _text(notification.get("service"))
        or _text(integration_service)
        or "application"
    )
    alert_service_label = service
    service_key = service.strip().lower()
    application_operation = service_key if service_key in _SHOP_EASY_OPERATIONS else None
    telemetry_service = canonical_telemetry_service(service)
    raw_state = (
        _text(alert.get("status"))
        or _text(notification.get("alert_transition"))
        or _text(notification.get("alert_state"))
        or _text(notification.get("status"))
        or _text(notification.get("state"))
        or "firing"
    )
    state_key = raw_state.lower()
    if state_key in {"resolved", "recovered", "ok"}:
        state = "Recovered"
    elif state_key in {"warn", "warning", "pending"}:
        state = "Warn"
    elif state_key in {"no data", "nodata", "no_data"}:
        state = "No Data"
    elif state_key in {"firing", "triggered", "alert", "alerting", "error", "critical"}:
        state = "Alert"
    else:
        state = raw_state

    summary = _text(annotations.get("summary")) or _text(notification.get("message"))
    description = _text(annotations.get("description")) or _text(notification.get("body"))
    condition = (
        _text(annotations.get("condition"))
        or _text(annotations.get("alert_condition"))
        or summary
    )
    inferred_comparator, inferred_unit, inferred_threshold = _condition_metadata(condition)
    metric_ref = _text(annotations.get("metric_ref")) or _text(annotations.get("value_ref"))
    if metric_ref is None and "A" in values:
        # Grafana's A is the source query; B is typically a reduce and C a boolean threshold.
        metric_ref = "A"
    observed_value = values.get(metric_ref) if metric_ref else None
    if observed_value is None and "value" in alert:
        observed_value = alert.get("value")

    starts_at = (
        parse_utc_timestamp(alert.get("startsAt"))
        or parse_utc_timestamp(notification.get("triggered_at"))
    )
    ends_at = parse_utc_timestamp(alert.get("endsAt"))
    # Grafana can send its zero-time sentinel while an alert is still firing.
    if ends_at and ends_at.year <= 1:
        ends_at = None
    folder = (
        _text(labels.get("grafana_folder"))
        or _text(labels.get("folder"))
        or _text(annotations.get("grafana_folder"))
    )
    return {
        "provider": provider,
        "alert_name": alert_name,
        "service": telemetry_service,
        "alert_service_label": alert_service_label,
        "application_operation": application_operation,
        "telemetry_service": telemetry_service,
        "delivery_id": (
            _text(notification.get("delivery_id"))
            or _text(notification.get("notification_id"))
            or _text(alert.get("delivery_id"))
            or _text(alert.get("notification_id"))
        ),
        "severity": _text(labels.get("severity")) or _text(labels.get("priority")) or _text(notification.get("priority")),
        "state": state,
        "raw_state": raw_state,
        "folder": folder,
        "summary": summary,
        "description": description,
        "condition": condition,
        "metric_name": _text(annotations.get("metric_name")),
        "metric_unit": _text(annotations.get("metric_unit")) or _text(annotations.get("unit")) or inferred_unit,
        "metric_ref": metric_ref,
        "observed_value": observed_value,
        "comparator": _text(annotations.get("comparator")) or inferred_comparator,
        "threshold": annotations.get("threshold", inferred_threshold),
        "generator_url": _text(alert.get("generatorURL")) or _text(alert.get("generatorUrl")),
        "dashboard_url": _text(alert.get("dashboardURL")) or _text(alert.get("dashboardUrl")),
        "panel_url": _text(alert.get("panelURL")) or _text(alert.get("panelUrl")),
        "starts_at": starts_at.isoformat() if starts_at else None,
        "ends_at": ends_at.isoformat() if ends_at else None,
        "fingerprint": _text(alert.get("fingerprint")),
        "received_at": as_utc(received_at).isoformat(),
        "labels": dict(labels),
        "annotations": dict(annotations),
    }


def safe_grafana_link(
    value: Any,
    *,
    internal_url: str | None,
    public_url: str | None,
) -> str | None:
    """Allow HTTP(S) links only from known Grafana origins; optionally publicize them."""
    from urllib.parse import urlsplit, urlunsplit

    raw = _text(value)
    if not raw:
        return None
    try:
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username or parsed.password:
            return None
        candidate_origin = (parsed.scheme.lower(), parsed.netloc.lower())
        allowed_origins: set[tuple[str, str]] = set()
        for known in (internal_url, public_url, "http://localhost:3000", "http://127.0.0.1:3000"):
            if not known:
                continue
            known_parts = urlsplit(known)
            if known_parts.scheme and known_parts.netloc:
                allowed_origins.add((known_parts.scheme.lower(), known_parts.netloc.lower()))
        if candidate_origin not in allowed_origins:
            return None
        if not public_url:
            return raw
        public_parts = urlsplit(public_url)
        if public_parts.scheme.lower() not in {"http", "https"} or not public_parts.netloc:
            return raw
        path = parsed.path
        base_path = public_parts.path.rstrip("/")
        if base_path and not path.startswith(base_path + "/") and path != base_path:
            path = f"{base_path}{path}"
        return urlunsplit((public_parts.scheme, public_parts.netloc, path, parsed.query, parsed.fragment))
    except (TypeError, ValueError):
        return None
