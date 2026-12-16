"""Telemetry providers for frozen fixtures and authenticated live Grafana."""

from __future__ import annotations

import hashlib
import inspect
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable


from app.data.ingestion.grafana_connector import (
    GrafanaConfig,
    GrafanaLogConnector,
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
        query: str,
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
    ) -> None:
        self._project = project
        self._incident = incident
        self._config = grafana_config
        self._connector_factory = connector_factory
        self.scenario_id = f"live-{incident.incident_id}"
        self.title = f"Live Grafana Investigation: {incident.source}"
        self.description = "Authenticated live investigation backed by Grafana Loki."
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
        return source.strip().lower() in {"metrics", "deployments", "traces"}

    def is_metric_unavailable(self, _service: str, _metric: str) -> bool:
        return True

    def query_logs(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        query: str,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        factory = self._connector_factory or GrafanaLogConnector
        with factory(self._config) as connector:
            fetch_params = inspect.signature(connector.fetch).parameters
            if "query" in fetch_params or "service" in fetch_params:
                envelopes = connector.fetch(
                    _utc(start),
                    _utc(end),
                    service=service,
                    query=query,
                )
            else:
                envelopes = connector.fetch(_utc(start), _utc(end))

        needle = query.strip().lower()
        target_svc = service.strip().lower()
        matches: list[EvidenceRecord] = []
        for idx, env in enumerate(envelopes):
            env_service = (env.source or "").strip().lower()
            if (
                env_service
                and env_service != target_svc
                and self._config.service_filter
                and target_svc != self._config.service_filter.lower()
            ):
                continue
            sanitized_msg = sanitize_sensitive_text(env.message)
            if needle not in sanitized_msg.lower():
                continue
            raw_id = env.provider_id or hashlib.sha1(
                f"{env.timestamp.isoformat()}:{idx}:{sanitized_msg}".encode("utf-8")
            ).hexdigest()[:12]
            ev_id = f"ev-gf-{raw_id}"[:48]
            matches.append(
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_type="log",
                    source=env.source or service,
                    timestamp=_utc(env.timestamp),
                    summary=sanitized_msg[:140],
                    content=sanitized_msg[:max_content_chars],
                    metadata={
                        "environment": env.environment,
                        "provider": "grafana_loki",
                    },
                )
            )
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
