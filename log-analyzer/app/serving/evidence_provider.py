"""Telemetry providers for frozen fixtures and authenticated live Grafana."""

from __future__ import annotations

import hashlib
import inspect
import json
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable


from app.data.ingestion.grafana_connector import (
    GrafanaConfig,
    GrafanaLogConnector,
    normalize_log_severity_filter,
)
from app.data.scenarios import ScenarioEnvironment, load_scenario
from app.shared.langsmith import sanitize_sensitive_text
from app.shared.schemas import EvidenceRecord, IncidentInput


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return _utc(dt).isoformat().replace("+00:00", "Z")


def _json_log_fields(message: str) -> dict[str, Any]:
    try:
        value = json.loads(message)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _normalize_record_level(value: Any) -> str:
    level = str(value or "").strip().lower()
    if level == "warning":
        return "warn"
    if level == "fatal":
        return "critical"
    return level


@runtime_checkable
class TelemetryProvider(Protocol):
    """Contract shared across frozen fixtures and live Grafana."""

    scenario_id: str
    title: str
    description: str
    allowed_services: tuple[str, ...]

    def get_initial_incident(self) -> IncidentInput: ...
    def is_source_unavailable(self, source: str) -> bool: ...
    def is_metric_unavailable(self, service: str, metric: str) -> bool: ...
    def query_logs(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        query: str | None,
        severity: str | list[str] | None = None,
        correlation_id: str | None = None,
        trace_id: str | None = None,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]: ...
    def query_metrics(
        self,
        *,
        service: str,
        metric: str,
        start: datetime,
        end: datetime,
        limit: int,
    ) -> tuple[list[EvidenceRecord], int]: ...
    def query_deployments(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]: ...
    def query_traces(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]: ...


FixtureScenarioProvider = ScenarioEnvironment


class ProviderUnavailableError(RuntimeError):
    """Raised internally when a remote telemetry source reports unavailable status."""


class GrafanaLiveProvider:
    """Authenticated live-telemetry provider over Grafana Loki / MCP."""

    def __init__(
        self,
        *,
        project: Any,
        incident: IncidentInput,
        grafana_config: GrafanaConfig,
        allowed_services: tuple[str, ...] | None = None,
        connector_factory: Any = None,
        available_sources: set[str] | None = None,
    ) -> None:
        self._project = project
        self._incident = incident
        self._config = grafana_config
        self._connector_factory = connector_factory
        self.available_sources = set({"logs"} if available_sources is None else available_sources)
        self.last_query: str | None = None
        self.scenario_id = f"live-{incident.incident_id}"
        self.title = f"Live Grafana Investigation: {incident.source}"
        self.description = "Authenticated live investigation backed by authorized Grafana telemetry tools."
        default_services = [incident.source]
        if grafana_config.service_filter and grafana_config.service_filter not in default_services:
            default_services.append(grafana_config.service_filter)
        self.allowed_services = allowed_services or tuple(default_services)

    def get_initial_incident(self) -> IncidentInput:
        sanitized_lines = [
            sanitize_sensitive_text(line) for line in self._incident.sample_lines
        ]
        return self._incident.model_copy(
            deep=True,
            update={"sample_lines": sanitized_lines},
        )

    def is_source_unavailable(self, source: str) -> bool:
        return source.strip().lower() not in self.available_sources

    def is_metric_unavailable(self, _service: str, _metric: str) -> bool:
        # Live metrics are queried through the authorized Grafana MCP wrapper.
        # Reflect the configured/discovered capability instead of treating the
        # live provider as logs-only (which hid query_prometheus from the agent).
        return "metrics" not in self.available_sources

    def query_logs(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        query: str | None,
        severity: str | list[str] | None = None,
        correlation_id: str | None = None,
        trace_id: str | None = None,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        if service not in self.allowed_services:
            raise ValueError(f"service {service!r} is outside the live provider's allowed scope")
        cleaned_query = (query or "").strip()
        requested_levels = set(normalize_log_severity_filter(severity))
        factory = self._connector_factory or GrafanaLogConnector
        with factory(self._config) as connector:
            fetch_params = inspect.signature(connector.fetch).parameters
            has_varkw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in fetch_params.values()
            )
            if has_varkw or "query" in fetch_params or "service" in fetch_params:
                fetch_args = {"service": service, "query": query}
                for key, value in (
                    ("severity", severity),
                    ("correlation_id", correlation_id),
                    ("trace_id", trace_id),
                ):
                    if value and (has_varkw or key in fetch_params):
                        fetch_args[key] = value
                envelopes = connector.fetch(_utc(start), _utc(end), **fetch_args)
            else:
                envelopes = connector.fetch(_utc(start), _utc(end))
            self.last_query = getattr(connector, "last_query", None)

        target_svc = service.strip().lower()
        window_start = _utc(start)
        window_end = _utc(end)
        ranked_matches: list[tuple[tuple[int, float, datetime], EvidenceRecord]] = []
        anchor = self._incident.last_seen or self._incident.first_seen
        if anchor is None:
            anchor = start + (end - start) / 2
        anchor = _utc(anchor)
        seen_raw_identity: dict[str, int] = {}
        for idx, env in enumerate(envelopes):
            timestamp = _utc(env.timestamp)
            if not (window_start <= timestamp <= window_end):
                continue
            env_service = (env.source or "").strip().lower()
            if env_service and env_service != target_svc:
                continue
            sanitized_msg = sanitize_sensitive_text(env.message)
            if cleaned_query and cleaned_query not in sanitized_msg:
                continue
            fields = _json_log_fields(env.message)
            level = _normalize_record_level(
                fields.get("severity")
                or fields.get("level")
                or (env.attributes or {}).get("severity")
                or (env.attributes or {}).get("level")
            )
            if requested_levels and level not in requested_levels:
                continue
            searchable = f"{sanitized_msg} {json.dumps(env.attributes or {}, sort_keys=True)}"
            if correlation_id and correlation_id not in searchable:
                continue
            if trace_id and trace_id not in searchable:
                continue
            if env.provider_id:
                raw_id = env.provider_id
            else:
                corr_val = fields.get("correlation_id") or (env.attributes or {}).get("correlation_id") or ""
                trace_val = fields.get("trace_id") or (env.attributes or {}).get("trace_id") or ""
                req_val = fields.get("request_id") or (env.attributes or {}).get("request_id") or ""
                order_val = fields.get("order_id") or (env.attributes or {}).get("order_id") or ""
                base_sig = f"{timestamp.isoformat()}:{env.source}:{corr_val}:{trace_val}:{req_val}:{order_val}:{sanitized_msg}"
                occ = seen_raw_identity.get(base_sig, 0)
                seen_raw_identity[base_sig] = occ + 1
                suffix = f":{occ}" if occ > 0 else ""
                raw_id = hashlib.sha1(f"{base_sig}{suffix}".encode("utf-8")).hexdigest()[:12]
            ev_id = f"ev-gf-{raw_id}"[:48]
            metadata = {
                key: value
                for key, value in (env.attributes or {}).items()
                if key.lower()
                in {
                    "correlation_id",
                    "correlationid",
                    "trace_id",
                    "traceid",
                    "request_id",
                    "requestid",
                    "span_id",
                    "dependency",
                    "upstream_service",
                    "downstream_service",
                }
                and value not in (None, "")
            }
            for key in (
                "correlation_id",
                "correlationId",
                "trace_id",
                "traceId",
                "request_id",
                "requestId",
                "dependency",
                "downstream",
                "peer",
            ):
                value = fields.get(key)
                if value not in (None, ""):
                    metadata[key] = value
            record_env = str(
                env.environment
                if env.environment and env.environment.strip().lower() != "unknown"
                else fields.get("environment")
                or fields.get("env")
                or (env.attributes or {}).get("environment")
                or (env.attributes or {}).get("env")
                or env.environment
                or "unknown"
            ).strip()
            record = EvidenceRecord(
                evidence_id=ev_id,
                source_type="log",
                source=env.source or service,
                timestamp=_utc(env.timestamp),
                summary=sanitized_msg[:140],
                content=sanitized_msg[:max_content_chars],
                metadata={
                    "environment": record_env,
                    "provider": "grafana_loki",
                    **metadata,
                },
            )
            level_priority = {"critical": 0, "error": 1, "warn": 2, "info": 3, "debug": 4}.get(level, 5)
            distance = abs((timestamp - anchor).total_seconds())
            ranked_matches.append(((level_priority, distance, timestamp), record))
        ranked_matches.sort(key=lambda item: item[0])
        matches = [record for _, record in ranked_matches]
        return matches[:limit], len(matches)

    def query_metrics(self, **_kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        raise ProviderUnavailableError("Grafana metrics are not enabled in logs-only mode")

    def query_deployments(self, **_kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        raise ProviderUnavailableError("Grafana deployments are not enabled in logs-only mode")

    def query_traces(self, **_kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        raise ProviderUnavailableError("Grafana traces are not enabled in logs-only mode")


def resolve_project_grafana_config(db: Any, project: Any, *, service_fallback: str = "") -> GrafanaConfig | None:
    """Resolve GrafanaConfig from a project's configured integrations (defaulting to grafana)."""
    from app.control.models import ProjectIntegration

    row = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "grafana_mcp",
        )
        .first()
    )
    if not row or not row.enabled:
        return None
    cfg = row.config_json or {}
    grafana_url = str(cfg.get("grafana_url") or cfg.get("mcp_endpoint") or "").strip()
    auth_token = str(cfg.get("auth_token") or "").strip()
    if not grafana_url or not auth_token:
        return None
    return GrafanaConfig(
        grafana_url=grafana_url,
        auth_token=auth_token,
        service_filter=str(cfg.get("service") or service_fallback or ""),
        loki_url=str(cfg.get("loki_url") or "").strip() or None,
    )


def load_telemetry_provider(scenario_id: str) -> TelemetryProvider:
    """Load the frozen evidence fixture used by offline investigation replay."""
    return load_scenario(scenario_id)
