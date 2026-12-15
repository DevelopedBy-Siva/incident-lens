"""Phase 7 API routes for scenarios, private visitor investigations, and evaluations."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.routes_auth import get_optional_project
from app.control.models import Project
from app.data.models import Incident
from app.data.scenarios import list_scenario_ids, load_scenario
from app.serving.evidence_provider import resolve_log_server_url
from app.serving.models import ScenarioInvestigation
from app.serving.scenario_runner import (
    ALLOWED_WORKFLOWS,
    InvestigationRejectedError,
    ScenarioInvestigationManager,
    get_investigation_manager,
)
from app.shared.database import get_db
from app.shared.langsmith import configured_langsmith_settings
from app.shared.llm import has_llm_credentials

router = APIRouter()

_DEFAULT_EVAL_RESULTS_DIR = Path(__file__).resolve().parents[2] / "evals" / "results"
SESSION_COOKIE_NAME = "il_visitor_session"
SESSION_HEADER_NAME = "x-visitor-session"
_MIN_SESSION_TOKEN_LEN = 24


class CreateInvestigationRequest(BaseModel):
    """Validated payload for launching a synthetic scenario investigation."""

    scenario_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    workflow: Literal["deterministic", "single_call_llm", "agentic"]
    telemetry_source: Literal["fixture_replay", "log_server"] = "fixture_replay"
    log_server_run_id: Optional[str] = Field(
        default=None, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$"
    )


class StartLogServerRunRequest(BaseModel):
    """Bounded parameters for starting or replaying a synthetic log-server scenario."""

    scenario_id: str = Field(..., min_length=1, max_length=64, pattern=r"^[a-zA-Z0-9_-]+$")
    seed: int = Field(default=42, ge=0, le=2_147_483_647)
    replay_immediately: bool = True
    step_size: int = Field(default=4, ge=1, le=50)


class InvestigationFeedbackRequest(BaseModel):
    """Human verification feedback on an investigation's root cause."""

    feedback: Literal["correct", "incorrect", "not_confirmed"]
    confirmed_root_cause: Optional[str] = Field(default=None, max_length=2000)


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc).isoformat()
    return dt.astimezone(timezone.utc).isoformat()


def _trust_proxy_headers() -> bool:
    return os.getenv("TRUST_PROXY_HEADERS", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _trusted_proxy_ips() -> set[str]:
    raw = os.getenv("TRUSTED_PROXY_IPS", "127.0.0.1,::1")
    return {item.strip() for item in raw.split(",") if item.strip()}


def _client_key(request: Request) -> str:
    """Resolve client IP without trusting arbitrary client-supplied forwarding headers."""
    direct_host = request.client.host if request.client and request.client.host else "anonymous"
    if not _trust_proxy_headers() or direct_host not in _trusted_proxy_ips():
        return direct_host

    raw_xff = request.headers.get("x-forwarded-for", "")
    if raw_xff:
        hops = [hop.strip() for hop in raw_xff.split(",") if hop.strip()]
        trusted = _trusted_proxy_ips()
        for hop in reversed(hops):
            if hop not in trusted:
                return hop
        if hops:
            return hops[-1]
    return direct_host


def _extract_session_token(request: Request) -> str | None:
    header_tok = (request.headers.get(SESSION_HEADER_NAME) or "").strip()
    cookie_tok = (request.cookies.get(SESSION_COOKIE_NAME) or "").strip()
    token = header_tok or cookie_tok
    if len(token) < _MIN_SESSION_TOKEN_LEN:
        return None
    return token


def _hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _set_session_cookie(response: Response, token: str) -> None:
    is_prod = os.getenv("APP_ENV", "development").strip().lower() in {"prod", "production"}
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="none" if is_prod else "lax",
        secure=is_prod,
        max_age=60 * 60 * 24 * 7,
    )


def _load_owned_investigation(
    db: Session,
    investigation_id: str,
    request: Request,
    project: Optional[Project] = None,
) -> ScenarioInvestigation:
    row = (
        db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.id == investigation_id)
        .first()
    )
    if row is None:
        raise HTTPException(status_code=404, detail="Investigation not found")

    if project is not None and row.project_id and row.project_id == project.id:
        return row

    token = _extract_session_token(request)
    if not token or not row.owner_session_hash:
        raise HTTPException(status_code=404, detail="Investigation not found")
    presented_hash = _hash_session_token(token)
    if not hmac.compare_digest(row.owner_session_hash, presented_hash):
        raise HTTPException(status_code=404, detail="Investigation not found")
    return row


def _eval_results_dir() -> Path:
    override = os.getenv("EVAL_RESULTS_DIR", "").strip()
    return Path(override) if override else _DEFAULT_EVAL_RESULTS_DIR


def _langsmith_trace_url(trace_id: str | None) -> str | None:
    if not trace_id:
        return None
    settings = configured_langsmith_settings()
    base = "https://smith.langchain.com"
    if "eu." in settings.endpoint:
        base = "https://eu.smith.langchain.com"
    return f"{base}/o/default/projects/p/{settings.project}/r/{trace_id}"


def _serialize_investigation(
    row: ScenarioInvestigation,
    *,
    authorized: bool,
    db: Session | None = None,
) -> dict[str, Any]:
    incident_display_id = None
    incident_title = None
    if row.incident_id and db is not None:
        inc = db.query(Incident).filter(Incident.id == row.incident_id).first()
        if inc:
            incident_display_id = f"INC-{inc.id[:8].upper()}"
            incident_title = inc.title or inc.monitor_name or inc.signature

    return {
        "investigation_id": row.id,
        "display_id": row.display_id or row.id,
        "incident_id": row.incident_id,
        "incident_display_id": incident_display_id,
        "incident_title": incident_title,
        "scenario_id": row.scenario_id,
        "telemetry_source": row.telemetry_source or "fixture_replay",
        "log_server_run_id": row.log_server_run_id,
        "workflow": row.workflow,
        "status": row.status,
        "diagnosis_status": row.diagnosis_status,
        "retry_count": int(row.retry_count or 0),
        "parent_investigation_id": row.parent_investigation_id,
        "langsmith_trace_id": row.langsmith_trace_id if authorized else None,
        "langsmith_trace_url": _langsmith_trace_url(row.langsmith_trace_id) if authorized else None,
        "langsmith_trace_restricted": bool(row.langsmith_trace_id and not authorized),
        "initial_incident": row.initial_incident_json,
        "steps": list(row.steps_json or []),
        "tool_events": list(row.tool_events_json or []),
        "evidence": list(row.evidence_json or []),
        "guardrail_decision": row.guardrail_json,
        "report": row.report_json,
        "metrics": row.metrics_json,
        "linked_pr": row.linked_pr_json,
        "human_feedback": row.human_feedback,
        "confirmed_root_cause": row.confirmed_root_cause,
        "feedback_updated_at": _iso_utc(row.feedback_updated_at),
        "error_message": row.error_message,
        "created_at": _iso_utc(row.created_at),
        "started_at": _iso_utc(row.started_at),
        "finished_at": _iso_utc(row.finished_at),
        "updated_at": _iso_utc(row.updated_at),
    }


def _serialize_summary(row: ScenarioInvestigation) -> dict[str, Any]:
    return {
        "investigation_id": row.id,
        "display_id": row.display_id or row.id,
        "incident_id": row.incident_id,
        "scenario_id": row.scenario_id,
        "telemetry_source": row.telemetry_source or "fixture_replay",
        "log_server_run_id": row.log_server_run_id,
        "workflow": row.workflow,
        "status": row.status,
        "diagnosis_status": row.diagnosis_status,
        "retry_count": int(row.retry_count or 0),
        "parent_investigation_id": row.parent_investigation_id,
        "human_feedback": row.human_feedback,
        "latency_ms": (row.metrics_json or {}).get("latency_ms"),
        "total_tokens": (row.metrics_json or {}).get("total_tokens"),
        "estimated_cost_usd": (row.metrics_json or {}).get("estimated_cost_usd"),
        "created_at": _iso_utc(row.created_at),
        "finished_at": _iso_utc(row.finished_at),
    }


@router.get("/scenarios")
def list_scenarios():
    """Return synthetic incident scenarios with symptom-only metadata."""
    scenarios: list[dict[str, Any]] = []
    for scenario_id in list_scenario_ids():
        env = load_scenario(scenario_id)
        incident = env.get_initial_incident()
        scenarios.append(
            {
                "scenario_id": env.scenario_id,
                "title": env.title,
                "description": env.description,
                "allowed_services": list(env.allowed_services),
                "incident": incident.model_dump(mode="json"),
            }
        )
    return {
        "scenarios": scenarios,
        "workflows": list(ALLOWED_WORKFLOWS),
        "llm_configured": has_llm_credentials(),
        "log_server_configured": bool(resolve_log_server_url()),
    }


def _require_log_server_url() -> str:
    url = resolve_log_server_url()
    if not url:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="LOG_SERVER_URL is not configured.",
        )
    return url


def _http_client(timeout: float = 5.0) -> httpx.Client:
    return httpx.Client(timeout=timeout)


@router.get("/log-server/status")
def log_server_status():
    """Return health/connectivity status of the companion scenario log-server."""
    url = resolve_log_server_url()
    if not url:
        return {"configured": False, "reachable": False}
    try:
        with _http_client(3.0) as client:
            resp = client.get(f"{url}/health")
            resp.raise_for_status()
            return {"configured": True, "reachable": True, **resp.json()}
    except Exception as exc:
        return {"configured": True, "reachable": False, "error": str(exc)}


@router.post("/log-server/runs", status_code=status.HTTP_201_CREATED)
def start_log_server_scenario_run(body: StartLogServerRunRequest):
    """Trigger a bounded synthetic scenario run on the log-server without Datadog secrets."""
    url = _require_log_server_url()
    try:
        with _http_client(10.0) as client:
            resp = client.post(
                f"{url}/runs",
                json=body.model_dump(mode="json"),
            )
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Log server unreachable: {exc}") from exc
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return resp.json()


@router.get("/log-server/runs/{run_id}")
def get_log_server_scenario_run(run_id: str):
    url = _require_log_server_url()
    try:
        with _http_client(5.0) as client:
            resp = client.get(f"{url}/runs/{run_id}")
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Log server unreachable: {exc}") from exc
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return resp.json()


@router.post("/log-server/runs/{run_id}/advance")
def advance_log_server_scenario_run(run_id: str, steps: int = Query(default=1, ge=1, le=50)):
    url = _require_log_server_url()
    try:
        with _http_client(5.0) as client:
            resp = client.post(f"{url}/runs/{run_id}/advance", json={"steps": steps})
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Log server unreachable: {exc}") from exc
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return resp.json()


@router.post("/log-server/runs/{run_id}/reset")
def reset_log_server_scenario_run(run_id: str):
    url = _require_log_server_url()
    try:
        with _http_client(5.0) as client:
            resp = client.post(f"{url}/runs/{run_id}/reset")
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail=f"Log server unreachable: {exc}") from exc
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return resp.json()


@router.post("/investigations", status_code=status.HTTP_202_ACCEPTED)
def create_investigation(
    body: CreateInvestigationRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    manager: ScenarioInvestigationManager = Depends(get_investigation_manager),
):
    """Validate scenario + workflow, bind visitor session, and enqueue bounded execution."""
    token = _extract_session_token(request) or secrets.token_urlsafe(32)
    owner_hash = _hash_session_token(token)
    try:
        row = manager.submit_investigation(
            db,
            scenario_id=body.scenario_id,
            workflow=body.workflow,
            telemetry_source=body.telemetry_source,
            log_server_run_id=body.log_server_run_id,
            client_key=_client_key(request),
            owner_session_hash=owner_hash,
        )
    except InvestigationRejectedError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    _set_session_cookie(response, token)
    return {
        "investigation_id": row.id,
        "session_token": token,
        "scenario_id": row.scenario_id,
        "telemetry_source": row.telemetry_source or "fixture_replay",
        "log_server_run_id": row.log_server_run_id,
        "workflow": row.workflow,
        "status": row.status,
        "created_at": _iso_utc(row.created_at),
    }


@router.post("/investigations/{investigation_id}/retry", status_code=status.HTTP_202_ACCEPTED)
def retry_investigation(
    investigation_id: str,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    manager: ScenarioInvestigationManager = Depends(get_investigation_manager),
):
    """Explicitly retry an interrupted, failed, or timed_out investigation owned by visitor."""
    owned = _load_owned_investigation(db, investigation_id, request)
    token = _extract_session_token(request)
    assert token is not None
    try:
        row = manager.retry_investigation(
            db,
            investigation_id=owned.id,
            client_key=_client_key(request),
            owner_session_hash=owned.owner_session_hash,
        )
    except InvestigationRejectedError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    _set_session_cookie(response, token)
    return {
        "investigation_id": row.id,
        "session_token": token,
        "parent_investigation_id": row.parent_investigation_id,
        "retry_count": int(row.retry_count or 0),
        "scenario_id": row.scenario_id,
        "telemetry_source": row.telemetry_source or "fixture_replay",
        "log_server_run_id": row.log_server_run_id,
        "workflow": row.workflow,
        "status": row.status,
        "created_at": _iso_utc(row.created_at),
    }


@router.get("/investigations")
def list_investigations(
    request: Request,
    limit: int = Query(default=20, ge=1, le=50),
    db: Session = Depends(get_db),
    project: Optional[Project] = Depends(get_optional_project),
):
    """List recent investigations belonging to the caller's visitor session or authenticated project."""
    token = _extract_session_token(request)
    query = db.query(ScenarioInvestigation)
    if project is not None and token:
        owner_hash = _hash_session_token(token)
        query = query.filter(
            (ScenarioInvestigation.project_id == project.id)
            | (ScenarioInvestigation.owner_session_hash == owner_hash)
        )
    elif project is not None:
        query = query.filter(ScenarioInvestigation.project_id == project.id)
    elif token:
        owner_hash = _hash_session_token(token)
        query = query.filter(ScenarioInvestigation.owner_session_hash == owner_hash)
    else:
        return {"investigations": []}

    rows = (
        query.order_by(ScenarioInvestigation.created_at.desc())
        .limit(limit)
        .all()
    )
    return {"investigations": [_serialize_summary(r) for r in rows]}


@router.get("/investigations/{investigation_id}")
def get_investigation(
    investigation_id: str,
    request: Request,
    db: Session = Depends(get_db),
    project: Optional[Project] = Depends(get_optional_project),
):
    """Return full investigation details for the owning visitor or project while protecting traces."""
    row = _load_owned_investigation(db, investigation_id, request, project=project)
    return _serialize_investigation(row, authorized=project is not None, db=db)


@router.get("/investigations/{investigation_id}/steps")
def get_investigation_steps(
    investigation_id: str,
    request: Request,
    db: Session = Depends(get_db),
    project: Optional[Project] = Depends(get_optional_project),
):
    """Return observable execution timeline steps for the owning visitor or project."""
    row = _load_owned_investigation(db, investigation_id, request, project=project)
    return {
        "investigation_id": row.id,
        "scenario_id": row.scenario_id,
        "workflow": row.workflow,
        "status": row.status,
        "diagnosis_status": row.diagnosis_status,
        "steps": list(row.steps_json or []),
        "updated_at": _iso_utc(row.updated_at),
    }


@router.post("/investigations/{investigation_id}/feedback")
def submit_investigation_feedback(
    investigation_id: str,
    body: InvestigationFeedbackRequest,
    request: Request,
    db: Session = Depends(get_db),
    project: Optional[Project] = Depends(get_optional_project),
):
    """Record human verification feedback (correct / incorrect / not_confirmed) and optional confirmed root cause."""
    row = _load_owned_investigation(db, investigation_id, request, project=project)
    row.human_feedback = body.feedback
    if body.confirmed_root_cause is not None:
        cleaned = body.confirmed_root_cause.strip()
        row.confirmed_root_cause = cleaned or None
    row.feedback_updated_at = datetime.utcnow()
    db.commit()
    db.refresh(row)
    return {
        "investigation_id": row.id,
        "human_feedback": row.human_feedback,
        "confirmed_root_cause": row.confirmed_root_cause,
        "feedback_updated_at": _iso_utc(row.feedback_updated_at),
    }


@router.get("/evaluations")
def get_evaluations(
    include_dry_run: bool = Query(default=False),
    project: Optional[Project] = Depends(get_optional_project),
):
    """Return published Phase 6 benchmark summaries without exposing eval references."""
    results_dir = _eval_results_dir()
    if not results_dir.exists() or not results_dir.is_dir():
        return {"available": False, "benchmarks": [], "latest": None}

    benchmarks: list[dict[str, Any]] = []
    dry_run_count = 0
    for path in sorted(results_dir.glob("*.json"), reverse=True):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        meta = raw.get("metadata")
        summaries = raw.get("workflow_summaries")
        if not isinstance(meta, dict) or not isinstance(summaries, dict):
            continue
        is_dry_run = bool(meta.get("dry_run"))
        if is_dry_run:
            dry_run_count += 1
            if not include_dry_run:
                continue

        sanitized_meta = {
            "timestamp_utc": meta.get("timestamp_utc"),
            "git_commit": meta.get("git_commit"),
            "fixtures_version": meta.get("fixtures_version"),
            "prompt_version": meta.get("prompt_version"),
            "model_name": meta.get("model_name"),
            "model_provider": meta.get("model_provider"),
            "dry_run": is_dry_run,
            "held_out_case_count": meta.get("held_out_case_count"),
            "total_runs": meta.get("total_runs"),
            "workflow_repetitions": meta.get("workflow_repetitions"),
            "run_configuration": meta.get("run_configuration"),
        }
        if project is not None:
            sanitized_meta["dataset_name"] = meta.get("dataset_name")
            sanitized_meta["experiment_links"] = meta.get("experiment_links")

        benchmarks.append(
            {
                "artifact_id": path.stem,
                "metadata": sanitized_meta,
                "workflow_summaries": summaries,
                "manual_evaluation_rubrics": raw.get("manual_evaluation_rubrics", {}),
            }
        )

    benchmarks.sort(
        key=lambda item: str((item.get("metadata") or {}).get("timestamp_utc") or ""),
        reverse=True,
    )
    return {
        "available": len(benchmarks) > 0,
        "benchmarks": benchmarks,
        "latest": benchmarks[0] if benchmarks else None,
        "dry_run_artifacts_present": dry_run_count,
    }
