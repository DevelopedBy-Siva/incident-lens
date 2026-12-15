"""Minimal unified telemetry providers for fixture replay, log-server replay, and live Datadog."""

from __future__ import annotations

import hashlib
import os
from datetime import datetime, timezone
from typing import Any, Protocol, runtime_checkable

import httpx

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
    """Contract shared across frozen fixtures, log-server replay, and live Datadog."""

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


def _http_client(timeout: float = 10.0) -> httpx.Client:
    return httpx.Client(timeout=timeout)


class LogServerTelemetryProvider:
    """Adapter that executes investigation tool queries against a live log-server run."""

    def __init__(
        self,
        *,
        base_url: str,
        run_id: str,
        run_summary: dict[str, Any],
        unavailable_sources: frozenset[str] = frozenset(),
        unavailable_metrics: dict[str, frozenset[str]] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.run_id = run_id
        self.scenario_id: str = str(run_summary["scenario_id"])
        self.title: str = str(run_summary.get("title") or self.scenario_id)
        self.description: str = str(run_summary.get("description") or "")
        self.allowed_services: tuple[str, ...] = tuple(
            run_summary.get("allowed_services") or ()
        )
        self._incident = IncidentInput.model_validate(run_summary["incident"])
        self._unavailable_sources = set(unavailable_sources)
        self._unavailable_metrics = dict(unavailable_metrics or {})
        self._owns_client = client is None
        self._client = client or _http_client(10.0)

    @classmethod
    def connect_or_start(
        cls,
        *,
        base_url: str,
        scenario_id: str,
        run_id: str | None = None,
        replay_immediately: bool = True,
        client: httpx.Client | None = None,
    ) -> "LogServerTelemetryProvider":
        owns = client is None
        http = client or _http_client(10.0)
        try:
            root = base_url.rstrip("/")
            if run_id:
                resp = http.get(f"{root}/runs/{run_id}")
            else:
                resp = http.post(
                    f"{root}/runs",
                    json={
                        "scenario_id": scenario_id,
                        "replay_immediately": replay_immediately,
                    },
                )
            resp.raise_for_status()
            summary = resp.json()
            if summary.get("scenario_id") != scenario_id:
                raise ValueError(
                    f"Log-server run {summary.get('run_id')} belongs to "
                    f"{summary.get('scenario_id')!r}, expected {scenario_id!r}"
                )
            return cls(
                base_url=root,
                run_id=str(summary["run_id"]),
                run_summary=summary,
                client=http if not owns else None,
            )
        finally:
            if owns:
                http.close()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def get_initial_incident(self) -> IncidentInput:
        return self._incident.model_copy(deep=True)

    def is_source_unavailable(self, source: str) -> bool:
        return source.strip().lower() in self._unavailable_sources

    def is_metric_unavailable(self, service: str, metric: str) -> bool:
        if self.is_source_unavailable("metrics"):
            return True
        return metric in self._unavailable_metrics.get(service, frozenset())

    def _call_tool(self, tool_name: str, payload: dict[str, Any]) -> tuple[list[EvidenceRecord], int]:
        resp = self._client.post(
            f"{self.base_url}/runs/{self.run_id}/tools/{tool_name}",
            json=payload,
        )
        resp.raise_for_status()
        body = resp.json()
        status_val = body.get("status")
        if status_val == "execution_failure":
            err = str(body.get("error") or "Log server tool failure")
            if "timeout" in err.lower() or "timed out" in err.lower():
                raise TimeoutError(err)
            raise RuntimeError(err)
        if status_val == "unavailable":
            raise ProviderUnavailableError(str(body.get("error") or f"{tool_name} unavailable"))
        if status_val == "invalid_query":
            raise ValueError(str(body.get("error") or "invalid query"))
        records = [
            EvidenceRecord.model_validate(rec)
            for rec in (body.get("records") or [])
        ]
        total = int(body.get("total_matches") or len(records))
        return records, total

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
        records, total = self._call_tool(
            "search_logs",
            {
                "service": service,
                "time_range": {"start": _iso_utc(start), "end": _iso_utc(end)},
                "query": query,
            },
        )
        trimmed = [
            rec.model_copy(update={"content": rec.content[:max_content_chars]})
            for rec in records[:limit]
        ]
        return trimmed, total

    def query_metrics(
        self,
        *,
        service: str,
        metric: str,
        start: datetime,
        end: datetime,
        limit: int,
    ) -> tuple[list[EvidenceRecord], int]:
        records, total = self._call_tool(
            "get_metrics",
            {
                "service": service,
                "metric": metric,
                "time_range": {"start": _iso_utc(start), "end": _iso_utc(end)},
            },
        )
        return records[:limit], total

    def query_deployments(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        records, total = self._call_tool(
            "get_deployments",
            {
                "service": service,
                "time_range": {"start": _iso_utc(start), "end": _iso_utc(end)},
            },
        )
        trimmed = [
            rec.model_copy(update={"content": rec.content[:max_content_chars]})
            for rec in records[:limit]
        ]
        return trimmed, total

    def query_traces(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        records, total = self._call_tool(
            "get_traces",
            {
                "service": service,
                "time_range": {"start": _iso_utc(start), "end": _iso_utc(end)},
            },
        )
        trimmed = [
            rec.model_copy(update={"content": rec.content[:max_content_chars]})
            for rec in records[:limit]
        ]
        return trimmed, total


class GrafanaLiveProvider:
    """Authenticated live-telemetry provider over Grafana Loki / MCP."""

    def __init__(
        self,
        *,
        project: Any,
        incident: IncidentInput,
        grafana_config: GrafanaConfig,
        allowed_services: tuple[str, ...] | None = None,
        connector_factory: Any = GrafanaLogConnector,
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
        with self._connector_factory(self._config) as connector:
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


def resolve_log_server_url() -> str:
    return os.getenv("LOG_SERVER_URL", "").strip().rstrip("/")


def load_telemetry_provider(
    scenario_id: str,
    *,
    telemetry_source: str = "fixture_replay",
    log_server_run_id: str | None = None,
    log_server_url: str | None = None,
) -> TelemetryProvider:
    """Resolve the active telemetry provider for fixture replay or log-server replay."""
    if telemetry_source == "log_server":
        target_url = (log_server_url or resolve_log_server_url()).strip().rstrip("/")
        if not target_url:
            raise ValueError(
                "LOG_SERVER_URL is not configured; cannot execute log_server investigation."
            )
        return LogServerTelemetryProvider.connect_or_start(
            base_url=target_url,
            scenario_id=scenario_id,
            run_id=log_server_run_id,
            replay_immediately=True,
        )
    return load_scenario(scenario_id)
