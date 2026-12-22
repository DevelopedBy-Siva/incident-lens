"""Bounded single-process scenario investigation worker, limits, and persistence.

Single-process assumption:
    Rate limiting, concurrency admission, and daily usage-budget accounting use an
    in-process ``threading.Lock`` and single-worker ``ThreadPoolExecutor(max_workers=1)``.
    This assumes deployment with ``uvicorn --workers 1``.

Budget semantics:
    ``MAX_DAILY_LLM_INVESTIGATIONS`` caps daily LLM investigation count and
    ``MAX_SERVER_LLM_TOKENS_PER_DAY`` caps observed plus in-flight reserved tokens.
    These operational bounds limit usage on a personal deployment rather than
    guaranteeing an exact monetary spending cap across providers.
"""

from __future__ import annotations

import logging
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from app.data.scenarios import list_scenario_ids, load_scenario
from app.serving.evidence_provider import (
    load_telemetry_provider,
)
from app.serving.agentic_investigator import (
    MAX_INVESTIGATION_SECONDS,
    MAX_MODEL_CALLS,
    MAX_TOOL_CALLS,
    MAX_TOTAL_TOKENS,
    run_agentic_investigation,
)
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.models import ScenarioInvestigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared.database import SessionLocal
from app.shared.llm import configured_llm_settings, has_llm_credentials
from app.shared.pricing import estimate_model_cost_usd
from app.shared.schemas import InvestigationReport

logger = logging.getLogger(__name__)

ALLOWED_WORKFLOWS = ("deterministic", "single_call_llm", "agentic")
ALLOWED_TELEMETRY_SOURCES = ("fixture_replay",)
ACTIVE_STATUSES = ("queued", "running")
RETRYABLE_STATUSES = ("interrupted", "failed", "timed_out")
_INFLIGHT_TOKEN_RESERVATION = {
    "single_call_llm": 1500,
    "agentic": 4000,
}


class InvestigationRejectedError(Exception):
    """Base error for server-enforced validation, limit, or configuration rejection."""

    def __init__(self, message: str, *, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class RateLimitExceededError(InvestigationRejectedError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=429)


class ConcurrencyLimitError(InvestigationRejectedError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=429)


class UsageBudgetExceededError(InvestigationRejectedError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=429)


class LLMUnavailableError(InvestigationRejectedError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=503)


def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return max(1, int(raw))
    except ValueError:
        return default


def _utc_now_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


IN_PROCESS_TELEMETRY_SOURCES = ("fixture_replay", "live_grafana_loki")


def mark_interrupted_investigations(db: Session) -> int:
    """Mark active in-process worker investigations left by shutdown as interrupted.

    SQS/Lambda-backed live investigations (``grafana_mcp``, ``alert_snapshot``)
    run outside the FastAPI process and must not be marked interrupted on API
    startup or restart.
    """
    stale = (
        db.query(ScenarioInvestigation)
        .filter(
            ScenarioInvestigation.status.in_(ACTIVE_STATUSES),
            ScenarioInvestigation.telemetry_source.in_(IN_PROCESS_TELEMETRY_SOURCES),
        )
        .all()
    )
    if not stale:
        return 0
    now = _utc_now_naive()
    now_iso = _iso_utc(now)
    for row in stale:
        prev_status = row.status
        steps = list(row.steps_json or [])
        steps.append(
            {
                "step_index": len(steps) + 1,
                "stage": "interrupted",
                "status": "interrupted",
                "title": "Investigation interrupted",
                "detail": (
                    f"Task was {prev_status} when worker stopped or restarted. "
                    "Use explicit retry to run again."
                ),
                "timestamp": now_iso,
            }
        )
        row.status = "interrupted"
        row.steps_json = steps
        row.error_message = (
            row.error_message
            or "Investigation was interrupted before completion and can be retried."
        )
        row.finished_at = now
        row.updated_at = now
    db.commit()
    return len(stale)


class ScenarioInvestigationManager:
    """Single-worker bounded background runner with atomic admission controls."""

    def __init__(
        self,
        *,
        max_workers: int = 1,
        max_concurrent: int | None = None,
        rate_limit_per_minute: int | None = None,
        global_rate_limit_per_minute: int | None = None,
        daily_llm_runs_limit: int | None = None,
        daily_llm_tokens_limit: int | None = None,
        chat_model_factory: Callable[[str], Any] | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._max_workers = max(1, max_workers)
        self._max_concurrent = max_concurrent or _int_env("MAX_CONCURRENT_INVESTIGATIONS", 2)
        self._rate_limit_per_minute = rate_limit_per_minute or _int_env(
            "INVESTIGATION_RATE_LIMIT_PER_MINUTE", 20
        )
        self._global_rate_limit_per_minute = global_rate_limit_per_minute or _int_env(
            "GLOBAL_INVESTIGATION_RATE_LIMIT_PER_MINUTE", 60
        )
        self._daily_llm_runs_limit = daily_llm_runs_limit or _int_env(
            "MAX_DAILY_LLM_INVESTIGATIONS", 100
        )
        self._daily_llm_tokens_limit = daily_llm_tokens_limit or _int_env(
            "MAX_SERVER_LLM_TOKENS_PER_DAY", 500_000
        )
        self._chat_model_factory = chat_model_factory
        self._executor = ThreadPoolExecutor(
            max_workers=self._max_workers,
            thread_name_prefix="incidentlens-scenario-worker",
        )
        self._rate_buckets: dict[str, deque[float]] = defaultdict(deque)
        self._global_rate_bucket: deque[float] = deque()
        self._futures: dict[str, Future[Any]] = {}

    @property
    def max_workers(self) -> int:
        return self._max_workers

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    def active_count(self, db: Session) -> int:
        return int(
            db.query(ScenarioInvestigation)
            .filter(ScenarioInvestigation.status.in_(ACTIVE_STATUSES))
            .count()
        )

    def _reserve_rate_slot_locked(self, client_key: str) -> float:
        """Reserve per-client and global rate slots; caller holds self._lock."""
        now = time.monotonic()
        cutoff = now - 60.0

        while self._global_rate_bucket and self._global_rate_bucket[0] < cutoff:
            self._global_rate_bucket.popleft()
        if len(self._global_rate_bucket) >= self._global_rate_limit_per_minute:
            raise RateLimitExceededError(
                f"Global submission rate limit reached ({self._global_rate_limit_per_minute} requests/minute)."
            )

        bucket = self._rate_buckets[client_key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self._rate_limit_per_minute:
            raise RateLimitExceededError(
                f"Rate limit exceeded ({self._rate_limit_per_minute} requests/minute). Please wait before retrying."
            )

        bucket.append(now)
        self._global_rate_bucket.append(now)
        return now

    def _release_rate_slot_locked(self, client_key: str, stamp: float) -> None:
        bucket = self._rate_buckets.get(client_key)
        if bucket and stamp in bucket:
            bucket.remove(stamp)
        if stamp in self._global_rate_bucket:
            self._global_rate_bucket.remove(stamp)

    def _check_server_usage_budget_locked(self, db: Session, workflow: str) -> None:
        """Check daily LLM count and token budget including in-flight reservations."""
        if workflow == "deterministic":
            return
        if self._chat_model_factory is None and not has_llm_credentials():
            raise LLMUnavailableError(
                "Hosted LLM credentials are not configured on the server. "
                "Select 'deterministic' or configure LLM credentials."
            )

        day_start = _utc_now_naive().replace(hour=0, minute=0, second=0, microsecond=0)
        todays_llm = (
            db.query(ScenarioInvestigation)
            .filter(
                ScenarioInvestigation.created_at >= day_start,
                ScenarioInvestigation.workflow.in_(("single_call_llm", "agentic")),
            )
            .all()
        )
        if len(todays_llm) >= self._daily_llm_runs_limit:
            raise UsageBudgetExceededError(
                f"Server daily LLM investigation count limit reached ({self._daily_llm_runs_limit} runs/day)."
            )

        committed_and_reserved_tokens = 0
        for item in todays_llm:
            recorded = int((item.metrics_json or {}).get("total_tokens") or 0)
            if item.status in ACTIVE_STATUSES and recorded == 0:
                committed_and_reserved_tokens += _INFLIGHT_TOKEN_RESERVATION.get(
                    item.workflow, 1500
                )
            else:
                committed_and_reserved_tokens += recorded

        prospective_tokens = committed_and_reserved_tokens + _INFLIGHT_TOKEN_RESERVATION.get(
            workflow, 1500
        )
        if committed_and_reserved_tokens >= self._daily_llm_tokens_limit or (
            prospective_tokens > self._daily_llm_tokens_limit and len(todays_llm) > 0
        ):
            raise UsageBudgetExceededError(
                f"Server daily LLM token budget reached ({self._daily_llm_tokens_limit} tokens/day)."
            )

    def submit_investigation(
        self,
        db: Session,
        *,
        scenario_id: str,
        workflow: str,
        telemetry_source: str = "fixture_replay",
        client_key: str = "anonymous",
        owner_session_hash: str | None = None,
        parent_investigation_id: str | None = None,
        retry_count: int = 0,
        execute_async: bool = True,
    ) -> ScenarioInvestigation:
        if workflow not in ALLOWED_WORKFLOWS:
            raise InvestigationRejectedError(
                f"Invalid workflow {workflow!r}; expected one of {', '.join(ALLOWED_WORKFLOWS)}",
                status_code=400,
            )
        if telemetry_source not in ALLOWED_TELEMETRY_SOURCES:
            raise InvestigationRejectedError(
                f"Invalid telemetry_source {telemetry_source!r}; expected one of {', '.join(ALLOWED_TELEMETRY_SOURCES)}",
                status_code=400,
            )
        if scenario_id not in set(list_scenario_ids()):
            raise InvestigationRejectedError(
                f"Scenario {scenario_id!r} was not found in synthetic scenario registry.",
                status_code=404,
            )

        env = load_scenario(scenario_id)
        incident = env.get_initial_incident()

        inv_id = f"inv-{uuid.uuid4().hex[:12]}"

        bind = db.get_bind()
        session_maker = (
            sessionmaker(bind=bind, expire_on_commit=False)
            if bind is not None
            else SessionLocal
        )

        # Atomic admission critical section: rate limit + concurrency + usage budget + DB row insert.
        with self._lock:
            rate_stamp = self._reserve_rate_slot_locked(client_key)
            row: ScenarioInvestigation | None = None
            try:
                if self.active_count(db) >= self._max_concurrent:
                    raise ConcurrencyLimitError(
                        f"Investigation concurrency limit reached ({self._max_concurrent} active tasks). Please retry shortly."
                    )
                self._check_server_usage_budget_locked(db, workflow)

                now = _utc_now_naive()
                row = ScenarioInvestigation(
                    id=inv_id,
                    owner_session_hash=owner_session_hash,
                    scenario_id=scenario_id,
                    telemetry_source=telemetry_source,
                    workflow=workflow,
                    status="queued",
                    diagnosis_status=None,
                    retry_count=retry_count,
                    parent_investigation_id=parent_investigation_id,
                    langsmith_trace_id=None,
                    initial_incident_json=incident.model_dump(mode="json"),
                    steps_json=[
                        {
                            "step_index": 1,
                            "stage": "queued",
                            "status": "queued",
                            "title": "Investigation queued",
                            "detail": (
                                f"Scheduled {workflow} workflow on {telemetry_source} "
                                f"for scenario {scenario_id}."
                            ),
                            "timestamp": _iso_utc(now),
                        }
                    ],
                    tool_events_json=[],
                    evidence_json=[],
                    guardrail_json=None,
                    report_json=None,
                    metrics_json=None,
                    error_message=None,
                    created_at=now,
                    updated_at=now,
                )
                db.add(row)
                db.commit()
                db.refresh(row)

                if execute_async:
                    future = self._executor.submit(
                        self._run_worker_task, inv_id, session_maker
                    )
                    self._futures[inv_id] = future
            except Exception as exc:
                self._release_rate_slot_locked(client_key, rate_stamp)
                if not isinstance(exc, InvestigationRejectedError):
                    db.rollback()
                    if row is not None:
                        # Clean up persisted reservation if executor submission failed.
                        persisted = (
                            db.query(ScenarioInvestigation)
                            .filter(ScenarioInvestigation.id == inv_id)
                            .first()
                        )
                        if persisted is not None:
                            persisted.status = "failed"
                            persisted.error_message = f"Submission failed: {type(exc).__name__}: {exc}"
                            persisted.finished_at = _utc_now_naive()
                            db.commit()
                raise

        if not execute_async:
            self._run_worker_task(inv_id, session_maker)
            db.refresh(row)

        return row

    def retry_investigation(
        self,
        db: Session,
        *,
        investigation_id: str,
        client_key: str = "anonymous",
        owner_session_hash: str | None = None,
        execute_async: bool = True,
    ) -> ScenarioInvestigation:
        existing = (
            db.query(ScenarioInvestigation)
            .filter(ScenarioInvestigation.id == investigation_id)
            .first()
        )
        if existing is None:
            raise InvestigationRejectedError(
                f"Investigation {investigation_id!r} not found.",
                status_code=404,
            )
        if existing.status not in RETRYABLE_STATUSES:
            raise InvestigationRejectedError(
                f"Only interrupted, failed, or timed_out investigations can be retried (current status: {existing.status}).",
                status_code=409,
            )
        return self.submit_investigation(
            db,
            scenario_id=existing.scenario_id,
            workflow=existing.workflow,
            telemetry_source=existing.telemetry_source or "fixture_replay",
            client_key=client_key,
            owner_session_hash=owner_session_hash or existing.owner_session_hash,
            parent_investigation_id=existing.id,
            retry_count=int(existing.retry_count or 0) + 1,
            execute_async=execute_async,
        )

    def submit_live_investigation(
        self,
        db: Session,
        *,
        incident: Any,
        project_id: str,
        workflow: str,
        client_key: str = "anonymous",
        execute_async: bool = True,
    ) -> ScenarioInvestigation:
        """Persist and enqueue an authenticated live incident investigation."""
        if workflow not in ALLOWED_WORKFLOWS:
            raise InvestigationRejectedError(f"Invalid workflow {workflow!r}")
        existing = (
            db.query(ScenarioInvestigation)
            .filter(
                ScenarioInvestigation.project_id == project_id,
                ScenarioInvestigation.incident_id == incident.incident_id,
                ScenarioInvestigation.workflow == workflow,
                ScenarioInvestigation.status.in_(ACTIVE_STATUSES),
            )
            .order_by(ScenarioInvestigation.created_at.desc())
            .first()
        )
        if existing is not None:
            return existing

        inv_id = f"inv-{uuid.uuid4().hex[:12]}"
        bind = db.get_bind()
        session_maker = sessionmaker(bind=bind, expire_on_commit=False) if bind is not None else SessionLocal
        now = _utc_now_naive()
        with self._lock:
            existing = (
                db.query(ScenarioInvestigation)
                .filter(
                    ScenarioInvestigation.project_id == project_id,
                    ScenarioInvestigation.incident_id == incident.incident_id,
                    ScenarioInvestigation.workflow == workflow,
                    ScenarioInvestigation.status.in_(ACTIVE_STATUSES),
                )
                .order_by(ScenarioInvestigation.created_at.desc())
                .first()
            )
            if existing is not None:
                return existing
            if self.active_count(db) >= self._max_concurrent:
                raise ConcurrencyLimitError(
                    f"Investigation concurrency limit reached ({self._max_concurrent} active tasks). Please retry shortly."
                )
            self._check_server_usage_budget_locked(db, workflow)
            row = ScenarioInvestigation(
                id=inv_id,
                project_id=project_id,
                incident_id=incident.incident_id,
                scenario_id=f"live-{incident.incident_id}",
                telemetry_source="live_grafana_loki",
                workflow=workflow,
                status="queued",
                initial_incident_json=incident.model_dump(mode="json"),
                steps_json=[{
                    "step_index": 1, "stage": "queued", "status": "queued",
                    "title": "Investigation queued",
                    "detail": f"Scheduled {workflow} workflow for {incident.source}.",
                    "timestamp": _iso_utc(now),
                }],
                tool_events_json=[], evidence_json=[], created_at=now, updated_at=now,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            if execute_async:
                self._futures[inv_id] = self._executor.submit(self._run_worker_task, inv_id, session_maker)
        if not execute_async:
            self._run_worker_task(inv_id, session_maker)
            db.refresh(row)
        return row

    def wait_for_investigation(self, investigation_id: str, timeout: float = 10.0) -> None:
        with self._lock:
            future = self._futures.get(investigation_id)
        if future is not None:
            future.result(timeout=timeout)

    def shutdown(self, wait: bool = False) -> None:
        self._executor.shutdown(wait=wait)

    def _run_worker_task(
        self,
        investigation_id: str,
        session_maker: Callable[[], Session],
    ) -> None:
        db = session_maker()
        persist_lock = threading.Lock()
        try:
            row = (
                db.query(ScenarioInvestigation)
                .filter(ScenarioInvestigation.id == investigation_id)
                .first()
            )
            if row is None or row.status == "interrupted":
                return

            started_at = _utc_now_naive()
            steps = list(row.steps_json or [])
            steps.append(
                {
                    "step_index": len(steps) + 1,
                    "stage": "started",
                    "status": "running",
                    "title": "Worker started investigation",
                    "detail": f"Executing bounded {row.workflow} workflow.",
                    "timestamp": _iso_utc(started_at),
                }
            )
            row.status = "running"
            row.started_at = started_at
            row.steps_json = steps
            row.updated_at = started_at
            db.commit()

            seen_evidence_ids: set[str] = {
                str(item.get("evidence_id"))
                for item in (row.evidence_json or [])
                if isinstance(item, dict) and item.get("evidence_id")
            }

            def _on_event(event: dict[str, Any]) -> None:
                with persist_lock:
                    target = (
                        db.query(ScenarioInvestigation)
                        .filter(ScenarioInvestigation.id == investigation_id)
                        .first()
                    )
                    if target is None:
                        return
                    now = _utc_now_naive()
                    ev_type = event.get("type")
                    if ev_type == "trace":
                        trace_id = event.get("langsmith_trace_id")
                        if trace_id:
                            target.langsmith_trace_id = str(trace_id)
                    elif ev_type == "step":
                        cur_steps = list(target.steps_json or [])
                        cur_steps.append(
                            {
                                "step_index": len(cur_steps) + 1,
                                "stage": event.get("stage", "step"),
                                "status": event.get("status", "completed"),
                                "title": event.get("title", "Step update"),
                                "detail": event.get("detail", ""),
                                "timestamp": _iso_utc(now),
                            }
                        )
                        target.steps_json = cur_steps
                        if event.get("tool_events"):
                            cur_tools = list(target.tool_events_json or [])
                            cur_tools.extend(event["tool_events"])
                            target.tool_events_json = cur_tools
                        if event.get("evidence"):
                            cur_ev = list(target.evidence_json or [])
                            for rec in event["evidence"]:
                                eid = str(rec.get("evidence_id") or "")
                                if eid and eid not in seen_evidence_ids:
                                    seen_evidence_ids.add(eid)
                                    cur_ev.append(rec)
                            target.evidence_json = cur_ev
                        if event.get("guardrail") is not None:
                            target.guardrail_json = event["guardrail"]
                    target.updated_at = now
                    db.commit()

            live_project_id = row.project_id if row.telemetry_source == "live_grafana_loki" else None
            if live_project_id:
                from app.control.models import ProjectIntegration
                from app.serving.evidence_provider import GrafanaLiveProvider, resolve_project_grafana_config
                from app.serving.grafana_mcp_provider import configured_grafana_mcp_sources
                from app.serving.mcp_guardrails import ToolAuthorizationContext
                from app.shared.schemas import IncidentInput

                incident_input = IncidentInput.model_validate(row.initial_incident_json)
                from types import SimpleNamespace
                project = SimpleNamespace(id=live_project_id)
                integrations = db.query(ProjectIntegration).filter(ProjectIntegration.project_id == live_project_id).all()
                grafana_config = resolve_project_grafana_config(db, project, service_fallback=incident_input.source)
                if grafana_config is None:
                    raise RuntimeError("Project Grafana integration is unavailable")
                integration = next((i for i in integrations if i.integration_type == "grafana_mcp" and i.enabled), None)
                cfg = dict(integration.config_json or {}) if integration else {}
                raw_scope = cfg.get("service_scope") or cfg.get("authorized_services") or cfg.get("service") or [incident_input.source]
                if isinstance(raw_scope, str):
                    raw_scope = [s.strip() for s in raw_scope.split(",") if s.strip()]
                allowed_services = tuple(dict.fromkeys(str(s).strip() for s in raw_scope if str(s).strip()))
                if incident_input.source not in allowed_services:
                    raise RuntimeError("Affected service is outside the project's authorized Grafana service scope")
                provider = GrafanaLiveProvider(
                    project=project, incident=incident_input, grafana_config=grafana_config,
                    allowed_services=allowed_services,
                    available_sources=configured_grafana_mcp_sources(integrations),
                )
                auth_context = ToolAuthorizationContext.from_project_integrations(
                    project_id=live_project_id, workflow="investigation", integrations=integrations,
                    allowed_services=allowed_services, strict_mcp_intersection=True,
                )
                extra_secrets = []
                from app.serving.live_incident_runner import _collect_project_secrets
                extra_secrets = _collect_project_secrets(integrations)
                from app.serving.mcp_runtime import select_incident_evidence_mcp_integrations
                mcp_rows = select_incident_evidence_mcp_integrations(integrations)
            else:
                provider = load_telemetry_provider(row.scenario_id)
                auth_context = None
                extra_secrets = []
                mcp_rows = []
            settings = configured_llm_settings()
            project_max_total_tokens = MAX_TOTAL_TOKENS
            if live_project_id and row.workflow != "deterministic":
                from app.serving.live_incident_runner import _resolve_project_llm_settings
                project_settings = _resolve_project_llm_settings(db, project)[1]
                if project_settings is not None:
                    settings = project_settings
                from app.control.models import Project
                proj_row = db.query(Project).filter(Project.id == live_project_id).first()
                if proj_row is not None and getattr(proj_row, "max_total_tokens", None):
                    try:
                        project_max_total_tokens = max(1000, min(200_000, int(proj_row.max_total_tokens)))
                    except (TypeError, ValueError):
                        project_max_total_tokens = MAX_TOTAL_TOKENS
            # End the setup transaction before any provider or model call. Each
            # progress callback opens and commits only its short persistence unit.
            db.commit()
            chat_model = (
                self._chat_model_factory(row.workflow)
                if self._chat_model_factory is not None
                else None
            )

            report: InvestigationReport
            from app.serving.mcp_runtime import MCPSessionPool

            def _run_with_mcp(investigator: Any, *args: Any, **kwargs: Any) -> Any:
                if not mcp_rows:
                    return investigator(*args, **kwargs)
                with MCPSessionPool() as mcp_runtime:
                    return investigator(
                        *args,
                        mcp_runtime=mcp_runtime,
                        mcp_integrations=mcp_rows,
                        **kwargs,
                    )

            try:
                if row.workflow == "deterministic":
                    report = _run_with_mcp(
                        run_deterministic_investigation,
                        provider,
                        investigation_id=row.id,
                        auth_context=auth_context,
                        extra_secrets=extra_secrets,
                        on_event=_on_event,
                    )
                elif row.workflow == "single_call_llm":
                    report = _run_with_mcp(
                        run_single_call_investigation,
                        provider,
                        investigation_id=row.id,
                        settings=settings,
                        chat_model=chat_model,
                        max_total_tokens=project_max_total_tokens,
                        auth_context=auth_context,
                        extra_secrets=extra_secrets,
                        on_event=_on_event,
                    )
                else:
                    report = _run_with_mcp(
                        run_agentic_investigation,
                        provider,
                        investigation_id=row.id,
                        settings=settings,
                        chat_model=chat_model,
                        max_tool_calls=MAX_TOOL_CALLS,
                        max_model_calls=MAX_MODEL_CALLS,
                        max_total_tokens=project_max_total_tokens,
                        timeout_seconds=MAX_INVESTIGATION_SECONDS,
                        prefetch_baseline=True,
                        auth_context=auth_context,
                        extra_secrets=extra_secrets,
                        on_event=_on_event,
                    )
            finally:
                if hasattr(provider, "close"):
                    provider.close()

            finished_at = _utc_now_naive()
            db.refresh(row)
            metrics_dict = report.metrics.model_dump(mode="json")
            metrics_dict["estimated_cost_usd"] = estimate_model_cost_usd(
                report.metrics.model_name,
                report.metrics.input_tokens,
                report.metrics.output_tokens,
            )

            final_steps = list(row.steps_json or [])
            final_steps.append(
                {
                    "step_index": len(final_steps) + 1,
                    "stage": "finished",
                    "status": report.execution_status.value,
                    "title": f"Investigation {report.execution_status.value}",
                    "detail": (
                        f"Diagnosis: {report.diagnosis_status.value} | "
                        f"Latency: {report.metrics.latency_ms:.1f}ms | "
                        f"Tools: {report.metrics.tool_calls}"
                    ),
                    "timestamp": _iso_utc(finished_at),
                }
            )
            row.status = report.execution_status.value
            row.diagnosis_status = report.diagnosis_status.value
            row.steps_json = final_steps
            row.guardrail_json = (
                report.guardrail_decision.model_dump(mode="json")
                if report.guardrail_decision
                else None
            )
            row.report_json = report.model_dump(mode="json")
            row.metrics_json = metrics_dict
            row.error_message = report.error_message
            row.finished_at = finished_at
            row.updated_at = finished_at
            db.commit()
        except Exception as exc:  # noqa: BLE001 - persist worker failures cleanly
            logger.exception("[SCENARIO_WORKER] Investigation %s failed", investigation_id)
            db.rollback()
            target = (
                db.query(ScenarioInvestigation)
                .filter(ScenarioInvestigation.id == investigation_id)
                .first()
            )
            if target is not None:
                now = _utc_now_naive()
                steps = list(target.steps_json or [])
                err_text = f"{type(exc).__name__}: {exc}"
                steps.append(
                    {
                        "step_index": len(steps) + 1,
                        "stage": "failed",
                        "status": "failed",
                        "title": "Investigation failed unexpectedly",
                        "detail": err_text,
                        "timestamp": _iso_utc(now),
                    }
                )
                target.status = "failed"
                target.steps_json = steps
                target.error_message = err_text
                target.finished_at = now
                target.updated_at = now
                db.commit()
        finally:
            db.close()


_default_manager = ScenarioInvestigationManager()


def get_investigation_manager() -> ScenarioInvestigationManager:
    return _default_manager
