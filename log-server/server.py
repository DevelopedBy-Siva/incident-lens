"""Bounded scenario replay & telemetry server for IncidentLens demos and unified verification."""

from __future__ import annotations

import asyncio
import json
import os
import re
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Lock
from typing import Any, Literal

import httpx
from fastapi import FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent
DATA_LOG_PATH = BASE_DIR / "data" / "data.log"

MAX_ACTIVE_RUNS = 20
MAX_RUN_DURATION_SECONDS = 600
MAX_RECORDS_PER_CALL = 20
MAX_CONTENT_CHARS = 1000
DEFAULT_MAX_TIME_RANGE_HOURS = 24
DEPLOYMENT_MAX_TIME_RANGE_HOURS = 168
MAX_QUERY_LENGTH = 200
_SCENARIO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_METRIC_NAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,80}$")

_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s+")
_LEVEL = re.compile(r"^(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b", re.I)
_BRACKET_COMPONENT = re.compile(r"\[([^\]]+)\]")
_K8S_CONTAINER = re.compile(r"\bcontainer\s+([A-Za-z0-9][A-Za-z0-9_.-]*)", re.I)
_SERVICE_FIELD = re.compile(
    r"\b(?:service(?:\.name)?|component)=([A-Za-z0-9][A-Za-z0-9_.-]*)", re.I
)


def resolve_scenarios_dir() -> Path:
    override = os.getenv("LOG_SERVER_SCENARIOS_DIR", "").strip()
    if override:
        return Path(override).resolve()
    monorepo_dir = (BASE_DIR.parent / "log-analyzer" / "fixtures" / "scenarios").resolve()
    if monorepo_dir.is_dir():
        return monorepo_dir
    return (BASE_DIR / "fixtures" / "scenarios").resolve()


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_ts(raw: str) -> datetime:
    return _utc(datetime.fromisoformat(raw.replace("Z", "+00:00")))


def _iso_utc(dt: datetime) -> str:
    return _utc(dt).isoformat().replace("+00:00", "Z")


def _load_scenario_payload(scenario_id: str) -> dict[str, Any]:
    cleaned = scenario_id.strip()
    if not _SCENARIO_ID_RE.fullmatch(cleaned):
        raise HTTPException(status_code=422, detail=f"Invalid scenario_id: {scenario_id!r}")
    scenarios_dir = resolve_scenarios_dir()
    path = (scenarios_dir / f"{cleaned}.json").resolve()
    if scenarios_dir not in path.parents or not path.is_file():
        raise HTTPException(status_code=404, detail=f"Scenario not found: {cleaned}")
    return json.loads(path.read_text(encoding="utf-8"))


def _list_scenario_ids() -> list[str]:
    scenarios_dir = resolve_scenarios_dir()
    if not scenarios_dir.is_dir():
        return []
    return sorted(
        p.stem for p in scenarios_dir.glob("*.json") if _SCENARIO_ID_RE.fullmatch(p.stem)
    )


def _symptom_summary(payload: dict[str, Any]) -> dict[str, Any]:
    """Return symptom-only scenario metadata (never ground truth)."""
    return {
        "scenario_id": payload["scenario_id"],
        "title": payload["title"],
        "description": payload["description"],
        "allowed_services": list(payload.get("allowed_services", [])),
        "incident": dict(payload["incident"]),
    }


# ---------------------------------------------------------------------------
# Grafana Loki Push & Supabase Testbed Telemetry Helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GrafanaLokiConfig:
    loki_url: str
    service: str
    token: str | None = None

    def __post_init__(self):
        loki_url = self.loki_url.strip().rstrip("/")
        service = self.service.strip()
        if not loki_url.startswith(("http://", "https://")) or not service:
            raise ValueError("A valid Grafana Loki URL (http/https) and service are required")
        object.__setattr__(self, "loki_url", loki_url)
        object.__setattr__(self, "service", service)
        object.__setattr__(self, "token", self.token.strip() if self.token else None)


def _loki_push_url(config: GrafanaLokiConfig) -> str:
    if config.loki_url.endswith("/loki/api/v1/push"):
        return config.loki_url
    return f"{config.loki_url}/loki/api/v1/push"


def _status(line: str) -> str:
    line = line.upper()
    if "CRITICAL" in line or "ERROR" in line:
        return "error"
    return "warn" if "WARN" in line else "info"


async def push_to_grafana_loki(
    lines: list[str],
    config: GrafanaLokiConfig,
    *,
    client: httpx.AsyncClient | None = None,
) -> bool:
    """Push normalized log lines to Grafana Loki HTTP push API."""
    now_ns = str(int(datetime.now(timezone.utc).timestamp() * 1_000_000_000))
    streams = [
        {
            "stream": {
                "service_name": config.service,
                "incidentlens_service": _service(line, config.service),
                "level": _status(line),
                "env": "testbed",
            },
            "values": [[now_ns, line]],
        }
        for line in lines
    ]
    headers = {"Content-Type": "application/json"}
    if config.token:
        headers["Authorization"] = f"Bearer {config.token}"

    owns_client = client is None
    request_client = client or httpx.AsyncClient(timeout=10)
    try:
        for attempt in range(3):
            try:
                response = await request_client.post(
                    _loki_push_url(config),
                    headers=headers,
                    json={"streams": streams},
                )
                if response.status_code in {200, 204}:
                    return True
                if response.status_code < 500:
                    return False
            except httpx.HTTPError:
                pass
            if attempt < 2:
                await asyncio.sleep(0.5 * (attempt + 1))
        return False
    finally:
        if owns_client:
            await request_client.aclose()


def _records(lines: list[str]) -> list[str]:
    """Keep multiline exceptions as one log event during replay."""
    records: list[str] = []
    current: list[str] = []
    for raw in lines:
        line = raw.rstrip()
        if not line.strip():
            continue
        starts_event = bool(_TIMESTAMP.match(line) or _LEVEL.match(line))
        if starts_event and current:
            records.append("\n".join(current))
            current = []
        current.append(line)
    if current:
        records.append("\n".join(current))
    return records


def _service(line: str, fallback: str) -> str:
    for pattern in (_BRACKET_COMPONENT, _K8S_CONTAINER, _SERVICE_FIELD):
        match = pattern.search(line)
        if match:
            return match.group(1)
    return fallback


class LogStreamer:
    def __init__(self):
        self.task: asyncio.Task | None = None
        self.stop_event = asyncio.Event()
        self.stats = {"loaded": 0, "shipped": 0, "failed": 0}

    @property
    def running(self) -> bool:
        return self.task is not None and not self.task.done()

    async def start(
        self, config: GrafanaLokiConfig, duration: int, interval_seconds: float
    ) -> None:
        if self.running:
            raise RuntimeError("Log replay is already running")
        if not DATA_LOG_PATH.is_file():
            raise FileNotFoundError(f"Log data not found: {DATA_LOG_PATH}")
        lines = _records(DATA_LOG_PATH.read_text(encoding="utf-8").splitlines())
        self.stop_event.clear()
        self.stats = {"loaded": len(lines), "shipped": 0, "failed": 0}
        self.task = asyncio.create_task(
            self._run(lines, config, max(1, min(duration, MAX_RUN_DURATION_SECONDS)), max(0.01, interval_seconds))
        )

    async def stop(self) -> None:
        self.stop_event.set()
        if self.task:
            try:
                await self.task
            except asyncio.CancelledError:
                pass

    async def _run(self, lines, config, duration, interval):
        started = asyncio.get_running_loop().time()
        for line in lines:
            if (
                self.stop_event.is_set()
                or asyncio.get_running_loop().time() - started >= duration
            ):
                break
            if await push_to_grafana_loki([line], config):
                self.stats["shipped"] += 1
            else:
                self.stats["failed"] += 1
            try:
                await asyncio.wait_for(self.stop_event.wait(), timeout=interval)
            except TimeoutError:
                pass


streamer = LogStreamer()


# ---------------------------------------------------------------------------
# Bounded Canonical Scenario Replay Manager
# ---------------------------------------------------------------------------


@dataclass
class TimelineEntry:
    source_type: Literal["log", "metric", "deployment", "trace"]
    timestamp: datetime
    evidence_id: str
    raw: dict[str, Any]


@dataclass
class ScenarioRun:
    run_id: str
    scenario_id: str
    seed: int
    status: Literal["running", "completed", "stopped"]
    created_at: datetime
    title: str
    description: str
    allowed_services: tuple[str, ...]
    incident: dict[str, Any]
    unavailable_sources: frozenset[str]
    unavailable_metrics: dict[str, frozenset[str]]
    failing_tools: dict[str, str]
    timeline: list[TimelineEntry]
    released_count: int
    step_size: int = 4
    interval_seconds: float = 0.5
    max_duration_seconds: int = 120
    task: asyncio.Task | None = field(default=None, repr=False)
    stop_event: asyncio.Event | None = field(default=None, repr=False)

    def released_entries(self) -> list[TimelineEntry]:
        return self.timeline[: self.released_count]

    def summary(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "scenario_id": self.scenario_id,
            "seed": self.seed,
            "status": self.status,
            "created_at": _iso_utc(self.created_at),
            "title": self.title,
            "description": self.description,
            "allowed_services": list(self.allowed_services),
            "incident": self.incident,
            "total_records": len(self.timeline),
            "released_records": self.released_count,
            "progress_ratio": (
                round(self.released_count / len(self.timeline), 4)
                if self.timeline
                else 1.0
            ),
        }


def _build_timeline(payload: dict[str, Any]) -> list[TimelineEntry]:
    entries: list[TimelineEntry] = []
    for source_type, key in (
        ("log", "logs"),
        ("metric", "metrics"),
        ("deployment", "deployments"),
        ("trace", "traces"),
    ):
        for item in payload.get(key, []):
            entries.append(
                TimelineEntry(
                    source_type=source_type,  # type: ignore[arg-type]
                    timestamp=_parse_ts(item["timestamp"]),
                    evidence_id=item["evidence_id"],
                    raw=dict(item),
                )
            )
    entries.sort(key=lambda e: (_iso_utc(e.timestamp), e.source_type, e.evidence_id))
    return entries


class ScenarioRunManager:
    """Isolated, bounded in-memory scenario replay store."""

    def __init__(self, max_runs: int = MAX_ACTIVE_RUNS) -> None:
        self._lock = Lock()
        self._max_runs = max_runs
        self._runs: dict[str, ScenarioRun] = {}

    def _evict_if_needed_locked(self) -> None:
        if len(self._runs) < self._max_runs:
            return
        completed_ids = [
            rid
            for rid, r in sorted(self._runs.items(), key=lambda kv: kv[1].created_at)
            if r.status != "running"
        ]
        if completed_ids:
            self._runs.pop(completed_ids[0], None)
            return
        running_count = sum(1 for r in self._runs.values() if r.status == "running")
        if running_count >= self._max_runs:
            raise HTTPException(
                status_code=429,
                detail=f"Maximum concurrent log-server runs reached ({self._max_runs}). Stop or reset a run first.",
            )

    def create_run(
        self,
        *,
        scenario_id: str,
        seed: int = 42,
        replay_immediately: bool = True,
        step_size: int = 4,
        interval_seconds: float = 0.5,
        max_duration_seconds: int = 120,
    ) -> ScenarioRun:
        payload = _load_scenario_payload(scenario_id)
        timeline = _build_timeline(payload)
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        bounded_duration = max(1, min(max_duration_seconds, MAX_RUN_DURATION_SECONDS))
        bounded_step = max(1, min(step_size, max(1, len(timeline) or 1)))
        bounded_interval = max(0.05, min(interval_seconds, 10.0))

        incident_copy = json.loads(json.dumps(payload["incident"]))
        meta = dict(incident_copy.get("metadata") or {})
        meta["log_server_run_id"] = run_id
        meta["replay_seed"] = seed
        incident_copy["metadata"] = meta

        initial_release = len(timeline) if replay_immediately else min(len(timeline), bounded_step)
        initial_status: Literal["running", "completed", "stopped"] = (
            "completed" if initial_release >= len(timeline) else "running"
        )

        run = ScenarioRun(
            run_id=run_id,
            scenario_id=payload["scenario_id"],
            seed=seed,
            status=initial_status,
            created_at=datetime.now(timezone.utc),
            title=payload["title"],
            description=payload["description"],
            allowed_services=tuple(payload.get("allowed_services", [])),
            incident=incident_copy,
            unavailable_sources=frozenset(
                str(s).strip().lower() for s in payload.get("unavailable_sources", [])
            ),
            unavailable_metrics={
                svc: frozenset(metrics)
                for svc, metrics in (payload.get("unavailable_metrics") or {}).items()
            },
            failing_tools=dict(payload.get("failing_tools") or {}),
            timeline=timeline,
            released_count=initial_release,
            step_size=bounded_step,
            interval_seconds=bounded_interval,
            max_duration_seconds=bounded_duration,
        )

        with self._lock:
            self._evict_if_needed_locked()
            self._runs[run_id] = run

        if initial_status == "running":
            run.stop_event = asyncio.Event()
            try:
                loop = asyncio.get_running_loop()
                run.task = loop.create_task(self._advance_loop(run))
            except RuntimeError:
                pass
        return run

    async def _advance_loop(self, run: ScenarioRun) -> None:
        started = asyncio.get_running_loop().time()
        assert run.stop_event is not None
        while run.status == "running":
            if (
                run.stop_event.is_set()
                or asyncio.get_running_loop().time() - started >= run.max_duration_seconds
            ):
                if run.status == "running":
                    run.status = "stopped"
                break
            try:
                await asyncio.wait_for(run.stop_event.wait(), timeout=run.interval_seconds)
                break
            except TimeoutError:
                self.advance_run(run.run_id, steps=1)

    def get_run(self, run_id: str) -> ScenarioRun:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise HTTPException(status_code=404, detail=f"Scenario run {run_id!r} not found")
            return run

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            ordered = sorted(
                self._runs.values(), key=lambda r: r.created_at, reverse=True
            )
            return [r.summary() for r in ordered]

    def advance_run(self, run_id: str, steps: int = 1) -> ScenarioRun:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise HTTPException(status_code=404, detail=f"Scenario run {run_id!r} not found")
            delta = max(1, steps) * run.step_size
            run.released_count = min(len(run.timeline), run.released_count + delta)
            if run.released_count >= len(run.timeline):
                run.status = "completed"
                if run.stop_event:
                    run.stop_event.set()
            return run

    async def reset_run(self, run_id: str) -> ScenarioRun:
        with self._lock:
            run = self._runs.get(run_id)
            if run is None:
                raise HTTPException(status_code=404, detail=f"Scenario run {run_id!r} not found")
            if run.stop_event:
                run.stop_event.set()
            task = run.task
            run.task = None
            run.released_count = min(len(run.timeline), run.step_size)
            run.status = "completed" if not run.timeline else "stopped"
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        return run

    async def delete_run(self, run_id: str) -> dict[str, Any]:
        with self._lock:
            run = self._runs.pop(run_id, None)
            if run is None:
                raise HTTPException(status_code=404, detail=f"Scenario run {run_id!r} not found")
            if run.stop_event:
                run.stop_event.set()
            task = run.task
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        return {"deleted": True, "run_id": run_id}

    async def shutdown(self) -> None:
        with self._lock:
            tasks = []
            for run in self._runs.values():
                if run.stop_event:
                    run.stop_event.set()
                if run.task is not None and not run.task.done():
                    tasks.append(run.task)
        for task in tasks:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass


run_manager = ScenarioRunManager()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await streamer.stop()
    await run_manager.shutdown()


app = FastAPI(
    title="IncidentLens Log Server",
    version="3.0.0",
    lifespan=lifespan,
)


# ---------------------------------------------------------------------------
# API Schemas & Normalized Read-Only Tool Contract
# ---------------------------------------------------------------------------


class StartRunRequest(BaseModel):
    scenario_id: str = Field(min_length=2, max_length=64)
    seed: int = Field(default=42, ge=0, le=2_147_483_647)
    replay_immediately: bool = True
    step_size: int = Field(default=4, ge=1, le=50)
    interval_seconds: float = Field(default=0.5, ge=0.05, le=10.0)
    max_duration_seconds: int = Field(default=120, ge=1, le=MAX_RUN_DURATION_SECONDS)


class AdvanceRunRequest(BaseModel):
    steps: int = Field(default=1, ge=1, le=50)


class TimeRangeQuery(BaseModel):
    start: datetime
    end: datetime


class SearchLogsQuery(BaseModel):
    service: str
    time_range: TimeRangeQuery
    query: str


class GetMetricsQuery(BaseModel):
    service: str
    metric: str
    time_range: TimeRangeQuery


class GetDeploymentsQuery(BaseModel):
    service: str
    time_range: TimeRangeQuery


class GetTracesQuery(BaseModel):
    service: str
    time_range: TimeRangeQuery


def _validate_scope(
    run: ScenarioRun,
    *,
    service: str,
    time_range: TimeRangeQuery,
    max_hours: int,
) -> str | None:
    cleaned = service.strip()
    if not cleaned:
        return "service must not be empty"
    if cleaned not in run.allowed_services:
        return f"service {cleaned!r} is outside allowed scope ({', '.join(run.allowed_services)})"
    start = _utc(time_range.start)
    end = _utc(time_range.end)
    if start >= end:
        return "time_range.start must be strictly earlier than time_range.end"
    if end - start > timedelta(hours=max_hours):
        return f"time_range span exceeds maximum allowed {max_hours} hours"
    return None


def _evidence_record_for_entry(entry: TimelineEntry) -> dict[str, Any]:
    raw = entry.raw
    ts = _iso_utc(entry.timestamp)
    if entry.source_type == "log":
        level = raw.get("level", "INFO")
        msg = str(raw.get("message", ""))
        return {
            "evidence_id": entry.evidence_id,
            "source_type": "log",
            "source": raw["service"],
            "timestamp": ts,
            "summary": f"[{level}] {msg[:140]}",
            "content": msg[:MAX_CONTENT_CHARS],
            "metadata": {"level": level, **dict(raw.get("attributes") or {})},
        }
    if entry.source_type == "metric":
        unit = str(raw.get("unit", ""))
        unit_suffix = f" {unit}".rstrip()
        summary = f"{raw['metric']}={raw['value']}{unit_suffix}".strip()
        return {
            "evidence_id": entry.evidence_id,
            "source_type": "metric",
            "source": raw["service"],
            "timestamp": ts,
            "summary": summary,
            "content": summary,
            "metadata": {
                "metric": raw["metric"],
                "value": raw["value"],
                "unit": unit,
                "dimensions": dict(raw.get("dimensions") or {}),
            },
        }
    if entry.source_type == "deployment":
        summary = f"{raw['service']} {raw['version']} ({raw['status']})"
        content = (str(raw.get("summary") or "") or summary)[:MAX_CONTENT_CHARS]
        return {
            "evidence_id": entry.evidence_id,
            "source_type": "deployment",
            "source": raw["service"],
            "timestamp": ts,
            "summary": summary,
            "content": content,
            "metadata": {
                "version": raw["version"],
                "status": raw["status"],
                "author": raw.get("author", ""),
                "commit": raw.get("commit", ""),
            },
        }
    spans = list(raw.get("spans") or [])
    span_summary = ", ".join(
        f"{sp.get('name', 'span')}={sp.get('duration_ms', '?')}ms({sp.get('status', 'ok')})"
        for sp in spans
    )
    summary = f"{raw['operation']} status={raw['status']} duration={raw['duration_ms']}ms"
    content = (f"{summary}; spans: {span_summary}" if span_summary else summary)[:MAX_CONTENT_CHARS]
    return {
        "evidence_id": entry.evidence_id,
        "source_type": "trace",
        "source": raw["service"],
        "timestamp": ts,
        "summary": summary,
        "content": content,
        "metadata": {
            "trace_id": raw["trace_id"],
            "operation": raw["operation"],
            "status": raw["status"],
            "duration_ms": raw["duration_ms"],
            "spans": spans,
        },
    }


def _tool_response(
    *,
    status_value: str,
    records: list[dict[str, Any]] | None = None,
    total_matches: int = 0,
    message: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    recs = records or []
    return {
        "status": status_value,
        "records": recs,
        "count": len(recs),
        "total_matches": total_matches,
        "truncated": total_matches > len(recs),
        "message": message,
        "error": error,
    }


# ---------------------------------------------------------------------------
# Controlled Testbed Endpoints (Grafana + Supabase MCP Telemetry)
# ---------------------------------------------------------------------------


@app.get("/health")
def health():
    return {
        "status": "healthy",
        "service": "log-server",
        "version": "3.0.0",
        "observability_provider": "grafana",
        "grafana_configured": bool(os.getenv("GRAFANA_LOKI_URL", "").strip() or os.getenv("GRAFANA_URL", "").strip()),
        "supabase_configured": bool(os.getenv("SUPABASE_URL", "").strip() or os.getenv("SUPABASE_DB_URL", "").strip()),
        "scenarios_available": len(_list_scenario_ids()),
        "active_runs": len(run_manager.list_runs()),
        "max_active_runs": MAX_ACTIVE_RUNS,
    }


@app.get("/scenarios")
def list_scenarios():
    scenarios = []
    for scenario_id in _list_scenario_ids():
        payload = _load_scenario_payload(scenario_id)
        scenarios.append(_symptom_summary(payload))
    return {"scenarios": scenarios}


@app.post("/runs", status_code=status.HTTP_201_CREATED)
async def create_run(body: StartRunRequest):
    run = run_manager.create_run(
        scenario_id=body.scenario_id,
        seed=body.seed,
        replay_immediately=body.replay_immediately,
        step_size=body.step_size,
        interval_seconds=body.interval_seconds,
        max_duration_seconds=body.max_duration_seconds,
    )
    return run.summary()


@app.get("/runs")
def list_runs():
    return {"runs": run_manager.list_runs()}


@app.get("/runs/{run_id}")
def get_run(run_id: str):
    return run_manager.get_run(run_id).summary()


@app.post("/runs/{run_id}/advance")
def advance_run(run_id: str, body: AdvanceRunRequest | None = None):
    steps = body.steps if body is not None else 1
    return run_manager.advance_run(run_id, steps=steps).summary()


@app.post("/runs/{run_id}/reset")
async def reset_run(run_id: str):
    run = await run_manager.reset_run(run_id)
    return run.summary()


@app.delete("/runs/{run_id}")
async def delete_run(run_id: str):
    return await run_manager.delete_run(run_id)


@app.post("/runs/{run_id}/tools/search_logs")
def tool_search_logs(run_id: str, body: SearchLogsQuery):
    run = run_manager.get_run(run_id)
    scope_err = _validate_scope(
        run, service=body.service, time_range=body.time_range, max_hours=DEFAULT_MAX_TIME_RANGE_HOURS
    )
    if scope_err:
        return _tool_response(status_value="invalid_query", error=scope_err)
    needle = body.query.strip()
    if not needle:
        return _tool_response(status_value="invalid_query", error="query must not be empty")
    if len(needle) > MAX_QUERY_LENGTH:
        return _tool_response(
            status_value="invalid_query",
            error=f"query exceeds maximum length of {MAX_QUERY_LENGTH} characters",
        )
    if "logs" in run.unavailable_sources:
        return _tool_response(
            status_value="unavailable",
            message="Log telemetry is unavailable for this scenario.",
            error="logs source unavailable",
        )
    if "search_logs" in run.failing_tools:
        return _tool_response(
            status_value="execution_failure",
            message="Tool execution failed.",
            error=run.failing_tools["search_logs"],
        )

    start_utc = _utc(body.time_range.start)
    end_utc = _utc(body.time_range.end)
    svc = body.service.strip()
    needle_low = needle.lower()
    matches: list[dict[str, Any]] = []
    for entry in run.released_entries():
        if entry.source_type != "log" or entry.raw.get("service") != svc:
            continue
        if not (start_utc <= entry.timestamp <= end_utc):
            continue
        searchable = (
            f"{entry.raw.get('level', '')} {entry.raw.get('message', '')} "
            f"{json.dumps(entry.raw.get('attributes') or {}, sort_keys=True)}"
        ).lower()
        if needle_low not in searchable:
            continue
        matches.append(_evidence_record_for_entry(entry))

    if not matches:
        return _tool_response(
            status_value="empty",
            message="No logs matched the query in the requested window.",
        )
    return _tool_response(
        status_value="ok",
        records=matches[:MAX_RECORDS_PER_CALL],
        total_matches=len(matches),
    )


@app.post("/runs/{run_id}/tools/get_metrics")
def tool_get_metrics(run_id: str, body: GetMetricsQuery):
    run = run_manager.get_run(run_id)
    scope_err = _validate_scope(
        run, service=body.service, time_range=body.time_range, max_hours=DEFAULT_MAX_TIME_RANGE_HOURS
    )
    if scope_err:
        return _tool_response(status_value="invalid_query", error=scope_err)
    cleaned_metric = body.metric.strip()
    if not _METRIC_NAME_RE.fullmatch(cleaned_metric):
        return _tool_response(
            status_value="invalid_query", error="metric must be a valid metric identifier"
        )
    svc = body.service.strip()
    if "metrics" in run.unavailable_sources or cleaned_metric in run.unavailable_metrics.get(svc, frozenset()):
        return _tool_response(
            status_value="unavailable",
            message=f"Metric {cleaned_metric!r} is unavailable for {svc!r}.",
            error="metric telemetry unavailable",
        )
    if "get_metrics" in run.failing_tools:
        return _tool_response(
            status_value="execution_failure",
            message="Tool execution failed.",
            error=run.failing_tools["get_metrics"],
        )

    start_utc = _utc(body.time_range.start)
    end_utc = _utc(body.time_range.end)
    matches = [
        _evidence_record_for_entry(entry)
        for entry in run.released_entries()
        if entry.source_type == "metric"
        and entry.raw.get("service") == svc
        and entry.raw.get("metric") == cleaned_metric
        and start_utc <= entry.timestamp <= end_utc
    ]
    if not matches:
        return _tool_response(
            status_value="empty",
            message="No metric datapoints found in the requested window.",
        )
    return _tool_response(
        status_value="ok",
        records=matches[:MAX_RECORDS_PER_CALL],
        total_matches=len(matches),
    )


@app.post("/runs/{run_id}/tools/get_deployments")
def tool_get_deployments(run_id: str, body: GetDeploymentsQuery):
    run = run_manager.get_run(run_id)
    scope_err = _validate_scope(
        run,
        service=body.service,
        time_range=body.time_range,
        max_hours=DEPLOYMENT_MAX_TIME_RANGE_HOURS,
    )
    if scope_err:
        return _tool_response(status_value="invalid_query", error=scope_err)
    if "deployments" in run.unavailable_sources:
        return _tool_response(
            status_value="unavailable",
            message="Deployment history is unavailable for this scenario.",
            error="deployments source unavailable",
        )
    if "get_deployments" in run.failing_tools:
        return _tool_response(
            status_value="execution_failure",
            message="Tool execution failed.",
            error=run.failing_tools["get_deployments"],
        )

    start_utc = _utc(body.time_range.start)
    end_utc = _utc(body.time_range.end)
    svc = body.service.strip()
    matches = [
        _evidence_record_for_entry(entry)
        for entry in run.released_entries()
        if entry.source_type == "deployment"
        and entry.raw.get("service") == svc
        and start_utc <= entry.timestamp <= end_utc
    ]
    if not matches:
        return _tool_response(
            status_value="empty",
            message="No deployments found in the requested window.",
        )
    return _tool_response(
        status_value="ok",
        records=matches[:MAX_RECORDS_PER_CALL],
        total_matches=len(matches),
    )


@app.post("/runs/{run_id}/tools/get_traces")
def tool_get_traces(run_id: str, body: GetTracesQuery):
    run = run_manager.get_run(run_id)
    scope_err = _validate_scope(
        run, service=body.service, time_range=body.time_range, max_hours=DEFAULT_MAX_TIME_RANGE_HOURS
    )
    if scope_err:
        return _tool_response(status_value="invalid_query", error=scope_err)
    if "traces" in run.unavailable_sources:
        return _tool_response(
            status_value="unavailable",
            message="Distributed trace telemetry is unavailable for this scenario.",
            error="traces source unavailable",
        )
    if "get_traces" in run.failing_tools:
        return _tool_response(
            status_value="execution_failure",
            message="Tool execution failed.",
            error=run.failing_tools["get_traces"],
        )

    start_utc = _utc(body.time_range.start)
    end_utc = _utc(body.time_range.end)
    svc = body.service.strip()
    matches = [
        _evidence_record_for_entry(entry)
        for entry in run.released_entries()
        if entry.source_type == "trace"
        and entry.raw.get("service") == svc
        and start_utc <= entry.timestamp <= end_utc
    ]
    if not matches:
        return _tool_response(
            status_value="empty",
            message="No traces found in the requested window.",
        )
    return _tool_response(
        status_value="ok",
        records=matches[:MAX_RECORDS_PER_CALL],
        total_matches=len(matches),
    )


@app.post("/runs/{run_id}/tools/query_metrics")
def tool_query_metrics_alias(run_id: str, body: GetMetricsQuery):
    """Grafana MCP alias for get_metrics."""
    return tool_get_metrics(run_id, body)


class SupabaseDbQuery(BaseModel):
    service: str = "database"
    cluster: str = "orders-primary"


@app.post("/runs/{run_id}/tools/get_connection_stats")
def tool_supabase_connection_stats(run_id: str, body: SupabaseDbQuery = SupabaseDbQuery()):
    """Supabase MCP read-only connection pool diagnostic endpoint."""
    run = run_manager.get_run(run_id)
    metrics = [
        _evidence_record_for_entry(entry)
        for entry in run.released_entries()
        if entry.source_type == "metric"
        and "pool" in str(entry.raw.get("metric", "")).lower()
    ]
    if not metrics:
        return _tool_response(
            status_value="ok",
            records=[
                {
                    "evidence_id": f"sb-{run.run_id}-conn-1",
                    "source_type": "supabase_mcp",
                    "source": "Supabase MCP",
                    "timestamp": _iso_utc(datetime.now(timezone.utc)),
                    "summary": f"Cluster {body.cluster} connection stats",
                    "content": f"cluster={body.cluster} active_connections=18 max_connections=100 utilization=18%",
                    "metadata": {"integration": "Supabase MCP", "cluster": body.cluster},
                }
            ],
            total_matches=1,
        )
    return _tool_response(
        status_value="ok",
        records=metrics[:MAX_RECORDS_PER_CALL],
        total_matches=len(metrics),
    )


@app.post("/runs/{run_id}/tools/get_lock_waits")
def tool_supabase_lock_waits(run_id: str, body: SupabaseDbQuery = SupabaseDbQuery()):
    """Supabase MCP read-only lock wait diagnostic endpoint."""
    run = run_manager.get_run(run_id)
    matches = [
        _evidence_record_for_entry(entry)
        for entry in run.released_entries()
        if entry.source_type == "log"
        and "lock" in str(entry.raw.get("message", "")).lower()
    ]
    if not matches:
        return _tool_response(
            status_value="empty",
            message=f"No blocked lock waits observed on {body.cluster}.",
        )
    return _tool_response(
        status_value="ok",
        records=matches[:MAX_RECORDS_PER_CALL],
        total_matches=len(matches),
    )


@app.post("/runs/{run_id}/tools/get_slow_queries")
def tool_supabase_slow_queries(run_id: str, body: SupabaseDbQuery = SupabaseDbQuery()):
    """Supabase MCP read-only slow query diagnostic endpoint."""
    run = run_manager.get_run(run_id)
    matches = [
        _evidence_record_for_entry(entry)
        for entry in run.released_entries()
        if entry.source_type == "log"
        and any(tok in str(entry.raw.get("message", "")).lower() for tok in ("slow", "query", "timeout", "postgres"))
    ]
    if not matches:
        return _tool_response(
            status_value="empty",
            message=f"No slow queries recorded on {body.cluster}.",
        )
    return _tool_response(
        status_value="ok",
        records=matches[:MAX_RECORDS_PER_CALL],
        total_matches=len(matches),
    )


@app.post("/runs/{run_id}/ship-grafana")
async def ship_run_logs_to_grafana(
    run_id: str,
    x_grafana_loki_url: str | None = Header(default=None),
    x_grafana_token: str | None = Header(default=None),
    x_grafana_service: str | None = Header(default=None),
):
    """Push a run's released scenario logs into Grafana Loki HTTP push intake."""
    run = run_manager.get_run(run_id)
    loki_url = (x_grafana_loki_url or os.getenv("GRAFANA_LOKI_URL", "")).strip()
    token = x_grafana_token or os.getenv("GRAFANA_TOKEN") or None
    service = x_grafana_service or run.incident.get("source") or "incident-lens"
    try:
        config = GrafanaLokiConfig(loki_url=loki_url, service=service, token=token)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    lines = [
        f"{_iso_utc(e.timestamp)} {e.raw.get('level', 'INFO')} [{e.raw.get('service')}] {e.raw.get('message', '')}"
        for e in run.released_entries()
        if e.source_type == "log"
    ]
    if not lines:
        return {"run_id": run_id, "shipped": 0, "ok": True}
    ok = await push_to_grafana_loki(lines, config)
    return {"run_id": run_id, "shipped": len(lines) if ok else 0, "ok": ok}


# ---------------------------------------------------------------------------
# Controlled File Replay Endpoints (Grafana Loki streaming)
# ---------------------------------------------------------------------------


@app.post("/api/start")
async def start_generation(
    duration: int = 300,
    interval_seconds: float = 0.25,
    x_grafana_loki_url: str | None = Header(default=None),
    x_grafana_token: str | None = Header(default=None),
    x_grafana_service: str | None = Header(default=None),
):
    loki_url = (x_grafana_loki_url or os.getenv("GRAFANA_LOKI_URL", "")).strip()
    token = x_grafana_token or os.getenv("GRAFANA_TOKEN") or None
    try:
        config = GrafanaLokiConfig(
            loki_url=loki_url, service=x_grafana_service or "", token=token
        )
        await streamer.start(config, duration, interval_seconds)
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "status": "running",
        "duration_seconds": duration,
        "interval_seconds": interval_seconds,
        "stats": streamer.stats,
    }


@app.post("/api/stop")
async def stop_generation():
    await streamer.stop()
    return {"status": "stopped", "stats": streamer.stats}
