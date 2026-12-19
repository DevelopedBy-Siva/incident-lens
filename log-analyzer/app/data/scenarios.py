"""Read-only JSON scenario loader for reproducible incident environments."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from app.data.ingestion.grafana_connector import normalize_log_severity_filter
from pydantic import BaseModel, Field, model_validator

from app.shared.schemas import EvidenceRecord, IncidentInput

SCENARIOS_DIR = (Path(__file__).resolve().parents[2] / "fixtures" / "scenarios").resolve()
_SCENARIO_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


class ScenarioError(RuntimeError):
    """Base error for scenario loading."""


class InvalidScenarioIdError(ValueError):
    """Raised when a scenario identifier violates safe naming rules."""


class ScenarioNotFoundError(FileNotFoundError, ScenarioError):
    """Raised when the requested scenario fixture does not exist."""


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class ScenarioLogRecord(BaseModel):
    evidence_id: str = Field(min_length=1)
    timestamp: datetime
    service: str = Field(min_length=1)
    level: str = Field(min_length=1)
    message: str = Field(min_length=1)
    attributes: dict[str, Any] = Field(default_factory=dict)


class ScenarioMetricRecord(BaseModel):
    evidence_id: str = Field(min_length=1)
    timestamp: datetime
    service: str = Field(min_length=1)
    metric: str = Field(min_length=1)
    value: float
    unit: str = ""
    dimensions: dict[str, Any] = Field(default_factory=dict)


class ScenarioDeploymentRecord(BaseModel):
    evidence_id: str = Field(min_length=1)
    timestamp: datetime
    service: str = Field(min_length=1)
    version: str = Field(min_length=1)
    status: str = Field(min_length=1)
    summary: str = ""
    author: str = ""
    commit: str = ""


class ScenarioTraceRecord(BaseModel):
    evidence_id: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    timestamp: datetime
    service: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    status: str = Field(min_length=1)
    duration_ms: float = Field(ge=0.0)
    spans: list[dict[str, Any]] = Field(default_factory=list)


class ScenarioFixture(BaseModel):
    """Validated observable-only JSON fixture for a simulated incident."""

    scenario_id: str
    title: str
    description: str
    allowed_services: list[str] = Field(min_length=1)
    incident: IncidentInput
    unavailable_sources: list[str] = Field(default_factory=list)
    unavailable_metrics: dict[str, list[str]] = Field(default_factory=dict)
    failing_tools: dict[str, str] = Field(default_factory=dict)
    logs: list[ScenarioLogRecord] = Field(default_factory=list)
    metrics: list[ScenarioMetricRecord] = Field(default_factory=list)
    deployments: list[ScenarioDeploymentRecord] = Field(default_factory=list)
    traces: list[ScenarioTraceRecord] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_unique_evidence_ids(self) -> "ScenarioFixture":
        seen: set[str] = set()
        for collection in (self.logs, self.metrics, self.deployments, self.traces):
            for record in collection:
                if record.evidence_id in seen:
                    raise ValueError(
                        f"Duplicate evidence_id {record.evidence_id!r} in scenario {self.scenario_id!r}"
                    )
                seen.add(record.evidence_id)
        if self.incident.source not in self.allowed_services:
            raise ValueError(
                f"Incident source {self.incident.source!r} must be listed in allowed_services"
            )
        return self


class ScenarioEnvironment:
    """Backend-injected read-only facade over one loaded scenario fixture."""

    def __init__(self, fixture: ScenarioFixture):
        self._fixture = fixture
        self.scenario_id: str = fixture.scenario_id
        self.title: str = fixture.title
        self.description: str = fixture.description
        self.allowed_services: tuple[str, ...] = tuple(fixture.allowed_services)
        self.unavailable_sources: frozenset[str] = frozenset(
            s.strip().lower() for s in fixture.unavailable_sources
        )
        self.unavailable_metrics: dict[str, frozenset[str]] = {
            svc: frozenset(metrics)
            for svc, metrics in fixture.unavailable_metrics.items()
        }
        self.failing_tools: dict[str, str] = dict(fixture.failing_tools)

    def raise_if_tool_failing(self, tool_name: str) -> None:
        message = self.failing_tools.get(tool_name)
        if not message:
            return
        if "timeout" in message.lower() or "timed out" in message.lower():
            raise TimeoutError(message)
        raise RuntimeError(message)

    def get_initial_incident(self) -> IncidentInput:
        """Return an isolated copy of the initial symptom-only incident."""
        return self._fixture.incident.model_copy(deep=True)

    def is_source_unavailable(self, source: str) -> bool:
        return source.strip().lower() in self.unavailable_sources

    def is_metric_unavailable(self, service: str, metric: str) -> bool:
        if self.is_source_unavailable("metrics"):
            return True
        return metric in self.unavailable_metrics.get(service, frozenset())

    def list_metrics(self, *, service: str) -> list[dict[str, Any]]:
        """Return metric names and units actually present for an authorized service."""
        self.raise_if_tool_failing("list_metrics")
        if service not in self.allowed_services:
            raise ValueError(f"service {service!r} is outside the scenario's allowed scope")
        metrics: dict[str, str] = {}
        unavailable = self.unavailable_metrics.get(service, frozenset())
        for entry in self._fixture.metrics:
            if entry.service == service and entry.metric not in unavailable:
                metrics.setdefault(entry.metric, entry.unit)
        return [{"metric": name, "unit": unit} for name, unit in sorted(metrics.items())]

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
        self.raise_if_tool_failing("search_logs")
        start_utc = _utc(start)
        end_utc = _utc(end)
        needle = (query or "").strip().lower()
        requested_levels = set(normalize_log_severity_filter(severity))
        matches: list[EvidenceRecord] = []
        for entry in sorted(self._fixture.logs, key=lambda item: _utc(item.timestamp)):
            ts = _utc(entry.timestamp)
            if entry.service != service or not (start_utc <= ts <= end_utc):
                continue
            searchable = f"{entry.level} {entry.message} {json.dumps(entry.attributes, sort_keys=True)}".lower()
            if needle and needle not in searchable:
                continue
            level = entry.level.strip().lower()
            if level == "warning":
                level = "warn"
            if requested_levels and level not in requested_levels:
                continue
            searchable_ids = json.dumps(entry.attributes, sort_keys=True) + " " + entry.message
            if correlation_id and correlation_id not in searchable_ids:
                continue
            if trace_id and trace_id not in searchable_ids:
                continue
            matches.append(
                EvidenceRecord(
                    evidence_id=entry.evidence_id,
                    source_type="log",
                    source=entry.service,
                    timestamp=ts,
                    summary=f"[{entry.level}] {entry.message[:140]}",
                    content=entry.message[:max_content_chars],
                    metadata={"level": entry.level, **entry.attributes},
                )
            )
        return matches[:limit], len(matches)

    def query_metrics(
        self,
        *,
        service: str,
        metric: str,
        start: datetime,
        end: datetime,
        limit: int,
    ) -> tuple[list[EvidenceRecord], int]:
        self.raise_if_tool_failing("get_metrics")
        start_utc = _utc(start)
        end_utc = _utc(end)
        matches: list[EvidenceRecord] = []
        for entry in sorted(self._fixture.metrics, key=lambda item: _utc(item.timestamp)):
            ts = _utc(entry.timestamp)
            if (
                entry.service != service
                or entry.metric != metric
                or not (start_utc <= ts <= end_utc)
            ):
                continue
            unit_suffix = f" {entry.unit}".rstrip()
            summary = f"{entry.metric}={entry.value}{unit_suffix}".strip()
            matches.append(
                EvidenceRecord(
                    evidence_id=entry.evidence_id,
                    source_type="metric",
                    source=entry.service,
                    timestamp=ts,
                    summary=summary,
                    content=summary,
                    metadata={
                        "metric": entry.metric,
                        "value": entry.value,
                        "unit": entry.unit,
                        "dimensions": dict(entry.dimensions),
                    },
                )
            )
        return matches[:limit], len(matches)

    def query_deployments(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        self.raise_if_tool_failing("get_deployments")
        start_utc = _utc(start)
        end_utc = _utc(end)
        matches: list[EvidenceRecord] = []
        for entry in sorted(
            self._fixture.deployments, key=lambda item: _utc(item.timestamp)
        ):
            ts = _utc(entry.timestamp)
            if entry.service != service or not (start_utc <= ts <= end_utc):
                continue
            summary = f"{entry.service} {entry.version} ({entry.status})"
            content = (entry.summary or summary)[:max_content_chars]
            matches.append(
                EvidenceRecord(
                    evidence_id=entry.evidence_id,
                    source_type="deployment",
                    source=entry.service,
                    timestamp=ts,
                    summary=summary,
                    content=content,
                    metadata={
                        "version": entry.version,
                        "status": entry.status,
                        "author": entry.author,
                        "commit": entry.commit,
                    },
                )
            )
        return matches[:limit], len(matches)

    def query_traces(
        self,
        *,
        service: str,
        trace_id: str | None = None,
        start: datetime,
        end: datetime,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        self.raise_if_tool_failing("get_traces")
        start_utc = _utc(start)
        end_utc = _utc(end)
        matches: list[EvidenceRecord] = []
        for entry in sorted(self._fixture.traces, key=lambda item: _utc(item.timestamp)):
            ts = _utc(entry.timestamp)
            if (
                entry.service != service
                or (trace_id and entry.trace_id != trace_id)
                or not (start_utc <= ts <= end_utc)
            ):
                continue
            span_summary = ", ".join(
                f"{sp.get('name', 'span')}={sp.get('duration_ms', '?')}ms({sp.get('status', '?')})"
                for sp in entry.spans
            )
            summary = f"{entry.operation} status={entry.status} duration={entry.duration_ms}ms"
            content = f"{summary}; spans: {span_summary}"[:max_content_chars]
            matches.append(
                EvidenceRecord(
                    evidence_id=entry.evidence_id,
                    source_type="trace",
                    source=entry.service,
                    timestamp=ts,
                    summary=summary,
                    content=content,
                    metadata={
                        "trace_id": entry.trace_id,
                        "operation": entry.operation,
                        "status": entry.status,
                        "duration_ms": entry.duration_ms,
                        "spans": list(entry.spans),
                    },
                )
            )
        return matches[:limit], len(matches)


def list_scenario_ids(scenarios_dir: Optional[Path] = None) -> list[str]:
    """Return sorted available scenario IDs from the scenarios fixture directory."""
    root = (scenarios_dir or SCENARIOS_DIR).resolve()
    if not root.is_dir():
        return []
    return sorted(
        path.stem
        for path in root.glob("*.json")
        if _SCENARIO_ID_PATTERN.fullmatch(path.stem)
    )


def load_scenario(
    scenario_id: str, *, scenarios_dir: Optional[Path] = None
) -> ScenarioEnvironment:
    """Load and validate a scenario fixture without touching evaluation files."""
    cleaned_id = str(scenario_id or "").strip()
    if not _SCENARIO_ID_PATTERN.fullmatch(cleaned_id):
        raise InvalidScenarioIdError(
            f"Invalid scenario_id {scenario_id!r}; expected lowercase alphanumeric/hyphen/underscore"
        )

    root = (scenarios_dir or SCENARIOS_DIR).resolve()
    target = (root / f"{cleaned_id}.json").resolve()
    if target.parent != root:
        raise InvalidScenarioIdError("Scenario path escapes configured scenarios directory")
    if not target.is_file():
        raise ScenarioNotFoundError(f"Scenario fixture not found: {cleaned_id}")

    payload = json.loads(target.read_text(encoding="utf-8"))
    fixture = ScenarioFixture.model_validate(payload)
    if fixture.scenario_id != cleaned_id:
        raise ValueError(
            f"Scenario file {cleaned_id}.json has mismatched scenario_id {fixture.scenario_id!r}"
        )
    return ScenarioEnvironment(fixture)
