"""Grafana Loki & Grafana Alerting connectors for IncidentLens."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Sequence

import httpx

from app.data.ingestion.log_source import (
    LogEnvelope,
    LogSourceAuthenticationError,
    LogSourceConnector,
    LogSourceError,
)


@dataclass(frozen=True)
class GrafanaConfig:
    """Validated Grafana / Grafana Loki connection settings."""

    grafana_url: str
    auth_token: str
    service_filter: str = ""
    loki_url: str | None = None

    def __post_init__(self) -> None:
        url = self.grafana_url.strip().rstrip("/")
        token = self.auth_token.strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("Grafana URL must start with http:// or https://")
        if not token:
            raise ValueError("Grafana service account token is required")
        object.__setattr__(self, "grafana_url", url)
        object.__setattr__(self, "auth_token", token)
        object.__setattr__(self, "service_filter", self.service_filter.strip())
        resolved_loki = (self.loki_url or url).strip().rstrip("/")
        object.__setattr__(self, "loki_url", resolved_loki)

    @property
    def loki_query_range_url(self) -> str:
        return f"{self.loki_url}/loki/api/v1/query_range"

    @property
    def alert_rules_url(self) -> str:
        return f"{self.grafana_url}/api/v1/provisioning/alert-rules"


class GrafanaLogConnector(LogSourceConnector):
    """Query Grafana Loki logs and normalize entries into LogEnvelope records."""

    def __init__(
        self,
        config: GrafanaConfig,
        *,
        client: httpx.Client | None = None,
        limit: int = 500,
    ) -> None:
        if limit <= 0:
            raise ValueError("Grafana query limit must be positive")
        self.config = config
        self.limit = limit
        self._owns_client = client is None
        self.client = client or httpx.Client(timeout=15)
        self.last_query: str | None = None

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.config.auth_token}",
        }

    def build_logql(
        self,
        *,
        service: str | None = None,
        query: str | None = None,
        severity: str | Sequence[str] | None = None,
        correlation_id: str | None = None,
        trace_id: str | None = None,
    ) -> str:
        """Build a safe LogQL query preserving raw log lines and structured fields."""
        return build_loki_logql(
            service=(service or self.config.service_filter or "").strip(),
            query=query,
            severity=severity,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )

    def fetch(
        self,
        start: datetime,
        end: datetime,
        *,
        service: str | None = None,
        query: str | None = None,
        severity: str | Sequence[str] | None = None,
        correlation_id: str | None = None,
        trace_id: str | None = None,
    ) -> list[LogEnvelope]:
        if start >= end:
            return []
        logql = self.build_logql(
            service=service,
            query=query,
            severity=severity,
            correlation_id=correlation_id,
            trace_id=trace_id,
        )
        self.last_query = logql
        params = {
            "query": logql,
            "start": _ns(start),
            "end": _ns(end),
            "limit": self.limit,
            "direction": "backward",
        }
        try:
            response = self.client.get(
                self.config.loki_query_range_url,
                headers=self._headers,
                params=params,
            )
        except httpx.HTTPError as exc:
            raise LogSourceError(f"Grafana Loki log query failed: {exc}") from exc

        if response.status_code in {401, 403}:
            raise LogSourceAuthenticationError("Grafana rejected the service account token")
        if response.status_code != 200:
            raise LogSourceError(
                f"Grafana Loki query failed with HTTP {response.status_code}: {response.text[:200]}"
            )
        payload = response.json()
        results = (payload.get("data") or {}).get("result") or []
        envelopes: list[LogEnvelope] = []
        for stream_item in results:
            stream_labels = stream_item.get("stream") or {}
            svc = (
                stream_labels.get("service_name")
                or stream_labels.get("service")
                or self.config.service_filter
                or "application"
            )
            for pair in stream_item.get("values") or []:
                if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                    continue
                ts_ns, line = pair[0], str(pair[1])
                ts = _from_ns(ts_ns, end)
                env = _extract_log_environment(stream_labels, line)
                envelopes.append(
                    LogEnvelope(
                        provider_id=(
                            f"gf-{ts_ns}-"
                            + hashlib.sha1(f"{svc}:{ts_ns}:{line}".encode("utf-8")).hexdigest()[:12]
                        ),
                        timestamp=ts,
                        message=line,
                        source=str(svc),
                        environment=env,
                        attributes=dict(stream_labels),
                    )
                )
        return sorted(envelopes, key=lambda e: (e.timestamp, e.provider_id))

    def verify_access(self) -> None:
        try:
            response = self.client.get(
                f"{self.config.grafana_url}/api/health",
                headers=self._headers,
            )
        except httpx.HTTPError as exc:
            raise LogSourceError(f"Grafana verification failed: {exc}") from exc
        if response.status_code in {401, 403}:
            raise LogSourceAuthenticationError("Grafana rejected the service account token")
        if response.status_code != 200:
            raise LogSourceError(
                f"Grafana verification failed with HTTP {response.status_code}: {response.text[:200]}"
            )

    def close(self) -> None:
        if self._owns_client:
            self.client.close()


class GrafanaAlertConnector:
    """List alert rules and states from Grafana Alerting API."""

    def __init__(
        self,
        *,
        grafana_url: str,
        auth_token: str,
        client: httpx.Client | None = None,
    ) -> None:
        url = grafana_url.strip().rstrip("/")
        if not url.startswith(("http://", "https://")) or not auth_token.strip():
            raise ValueError("Grafana URL and service account token are required")
        self.grafana_url = url
        self.auth_token = auth_token.strip()
        self._owns_client = client is None
        self.client = client or httpx.Client(timeout=15)

    def __enter__(self) -> "GrafanaAlertConnector":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._owns_client:
            self.client.close()

    @property
    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "Authorization": f"Bearer {self.auth_token}",
        }

    def list_monitors(self, *, folder_uid: str | None = None) -> list[dict[str, Any]]:
        url = f"{self.grafana_url}/api/v1/provisioning/alert-rules"
        params = {"folderUID": folder_uid} if folder_uid else None
        try:
            response = self.client.get(url, headers=self._headers, params=params)
        except httpx.HTTPError as exc:
            raise LogSourceError(f"Grafana alert rules request failed: {exc}") from exc

        if response.status_code in {401, 403}:
            raise LogSourceAuthenticationError("Grafana rejected the service account token")
        if response.status_code != 200:
            raise LogSourceError(
                f"Grafana alert rules request failed with HTTP {response.status_code}: {response.text[:200]}"
            )
        payload = response.json()
        if not isinstance(payload, list):
            raise LogSourceError("Grafana alert rules endpoint returned unexpected structure")
        return [self._normalize_rule(item) for item in payload if isinstance(item, dict)]

    def _normalize_rule(self, item: dict[str, Any]) -> dict[str, Any]:
        labels = item.get("labels") or {}
        annotations = item.get("annotations") or {}
        raw_priority = labels.get("priority") or labels.get("severity")
        priority = normalize_priority(raw_priority)
        service = str(labels.get("service") or labels.get("svc") or "application")
        tags = [f"{k}:{v}" for k, v in labels.items()]
        return {
            "external_monitor_id": str(item.get("uid") or item.get("id") or ""),
            "name": str(item.get("title") or f"Grafana Alert {item.get('uid')}"),
            "monitor_type": str(item.get("condition") or "grafana alert"),
            "query": str(annotations.get("summary") or annotations.get("description") or item.get("condition") or ""),
            "priority": priority,
            "overall_state": str(item.get("state") or "OK"),
            "service": service,
            "tags": tags,
            "group_states": {f"service:{service}": str(item.get("state") or "OK")},
            "message": str(annotations.get("description") or annotations.get("summary") or ""),
        }


def normalize_priority(raw_priority: Any) -> str:
    if isinstance(raw_priority, int) and 1 <= raw_priority <= 5:
        return f"P{min(raw_priority, 4)}"
    if isinstance(raw_priority, str):
        cleaned = raw_priority.strip().upper()
        if cleaned in {"P1", "P2", "P3", "P4"}:
            return cleaned
        if cleaned in {"CRITICAL", "SEV1"}:
            return "P1"
        if cleaned in {"HIGH", "ERROR", "SEV2"}:
            return "P2"
        if cleaned in {"WARN", "WARNING", "MEDIUM", "SEV3"}:
            return "P3"
        if cleaned in {"LOW", "INFO", "SEV4"}:
            return "P4"
        if cleaned.isdigit() and 1 <= int(cleaned) <= 5:
            return f"P{min(int(cleaned), 4)}"
    return "P2"


def _escape_logql_string(value: str) -> str:
    cleaned = value.replace("\r", " ").replace("\n", " ")
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')


VALID_LOG_LEVELS = frozenset({"debug", "info", "warn", "error", "critical"})
_SEVERITY_REGEX_TOKENS: dict[str, str] = {
    "debug": "debug",
    "info": "info",
    "warn": "warn|warning",
    "error": "error",
    "critical": "critical|fatal",
}


def build_loki_logql(
    *,
    service: str | None = None,
    query: str | None = None,
    severity: str | Sequence[str] | None = None,
    correlation_id: str | None = None,
    trace_id: str | None = None,
) -> str:
    """Build a bounded LogQL query without line-rewriting stages or environment filters."""
    target_service = str(service or "").strip()
    stream_selector = (
        f'{{service_name="{_escape_logql_string(target_service)}"}}'
        if target_service
        else '{level=~"error|warn|critical"}'
    )
    cleaned_query = (query or "").strip()
    filters: list[str] = []
    if cleaned_query:
        # |= is Loki's literal substring filter; model text is never treated as regex.
        filters.append(f'|= "{_escape_logql_string(cleaned_query)}"')
    normalized_severity = normalize_log_severity_filter(severity)
    for label, value in (("correlation_id", correlation_id), ("trace_id", trace_id)):
        cleaned_value = str(value or "").strip()
        if cleaned_value:
            if len(cleaned_value) > 128:
                raise ValueError(f"{label} exceeds maximum length")
            filters.append(f'|= "{_escape_logql_string(cleaned_value)}"')
    if normalized_severity:
        # Parse structured JSON into labels and filter on parsed severity/level labels.
        # Avoid line_format so the original JSON payload and correlation fields survive.
        level_pattern = "|".join(_SEVERITY_REGEX_TOKENS[lvl] for lvl in normalized_severity)
        filters.append(
            f'| json | severity=~"(?i)(?:{level_pattern})" or level=~"(?i)(?:{level_pattern})"'
        )
    return " ".join([stream_selector, *filters])


def _extract_log_environment(stream_labels: dict[str, Any], line: str) -> str:
    """Read environment from Loki labels or JSON payload without inferring prod."""
    for key in ("environment", "env"):
        val = str(stream_labels.get(key) or "").strip()
        if val:
            return val
    stripped = line.lstrip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(line)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict):
            for key in ("environment", "env"):
                val = str(parsed.get(key) or "").strip()
                if val:
                    return val
    return "unknown"


def normalize_log_severity_filter(value: str | Sequence[str] | None) -> tuple[str, ...]:
    """Validate and normalize optional log levels, including WARN/WARNING aliases."""
    if value is None:
        return ()
    if isinstance(value, str):
        candidates = [value]
    elif isinstance(value, (list, tuple)):
        candidates = list(value)
    else:
        raise ValueError("severity must be one log-level string or a list of log-level strings")
    normalized: list[str] = []
    for candidate in candidates:
        if not isinstance(candidate, str):
            raise ValueError("severity values must be log-level strings")
        level = candidate.strip().lower()
        if level == "warning":
            level = "warn"
        if level not in VALID_LOG_LEVELS:
            raise ValueError(
                f"severity must contain only recognized log levels: {sorted(VALID_LOG_LEVELS)}"
            )
        if level not in normalized:
            normalized.append(level)
    return tuple(normalized)


def _ns(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return str(int(dt.astimezone(timezone.utc).timestamp() * 1_000_000_000))


def _from_ns(raw_ns: Any, fallback: datetime) -> datetime:
    try:
        secs = int(str(raw_ns)) / 1_000_000_000
        return datetime.fromtimestamp(secs, tz=timezone.utc)
    except (ValueError, TypeError):
        return fallback if fallback.tzinfo else fallback.replace(tzinfo=timezone.utc)
