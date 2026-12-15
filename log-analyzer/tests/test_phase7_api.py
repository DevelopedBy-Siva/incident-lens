"""Tests for Phase 7 FastAPI endpoints, atomic limits, session ownership, and security."""

from __future__ import annotations

import json
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes_auth import get_optional_project
from app.api.routes_phase7 import SESSION_HEADER_NAME, _hash_session_token
from app.control.models import Project
from app.main import app
from app.serving.models import ScenarioInvestigation
from app.serving.scenario_runner import (
    ScenarioInvestigationManager,
    get_investigation_manager,
    mark_interrupted_investigations,
)
from app.shared.database import Base, get_db
from app.shared.migrations.runner import run_migrations
from app.shared.schemas import DiagnosisStatus, ModelInvestigationOutput


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionTesting = sessionmaker(bind=engine, expire_on_commit=False)
    return engine, SessionTesting


def _setup_client(
    SessionTesting,
    *,
    manager: ScenarioInvestigationManager,
    authed_project: Project | None = None,
) -> TestClient:
    def _override_db():
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_investigation_manager] = lambda: manager
    app.dependency_overrides[get_optional_project] = lambda: authed_project
    return TestClient(app)


def test_v0016_and_v0017_migrations_create_scenario_investigations_with_owner_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    run_migrations(engine)
    inspector = inspect(engine)
    assert inspector.has_table("scenario_investigations")
    cols = {c["name"] for c in inspector.get_columns("scenario_investigations")}
    assert {
        "id",
        "owner_session_hash",
        "scenario_id",
        "workflow",
        "status",
        "steps_json",
        "tool_events_json",
        "evidence_json",
        "guardrail_json",
        "report_json",
        "metrics_json",
        "langsmith_trace_id",
    }.issubset(cols)


def test_health_scenarios_and_input_validation():
    _, SessionTesting = _make_test_db()
    manager = ScenarioInvestigationManager(max_workers=1, max_concurrent=2)
    client = _setup_client(SessionTesting, manager=manager)
    try:
        health_res = client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "healthy"
        assert health_res.json()["worker"]["max_workers"] == 1

        sc_res = client.get("/scenarios")
        assert sc_res.status_code == 200
        payload = sc_res.json()
        assert len(payload["scenarios"]) >= 18
        assert payload["workflows"] == ["deterministic", "single_call_llm", "agentic"]

        # Scenarios endpoint must not leak hidden root causes or evaluation metadata.
        dumped = json.dumps(payload["scenarios"]).lower()
        assert "actual_underlying_cause" not in dumped
        assert "acceptable_diagnoses" not in dumped
        assert "payment_credential_deploy" not in dumped

        # Input validation checks
        assert (
            client.post(
                "/investigations",
                json={"scenario_id": "../evaluations/ecom-inc-01", "workflow": "deterministic"},
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/investigations",
                json={"scenario_id": "nonexistent-scenario", "workflow": "deterministic"},
            ).status_code
            == 404
        )
        assert (
            client.post(
                "/investigations",
                json={"scenario_id": "ecom-inc-01", "workflow": "multi_agent"},
            ).status_code
            == 422
        )
    finally:
        app.dependency_overrides.clear()
        manager.shutdown(wait=False)


def test_create_investigation_poll_progress_session_isolation_and_trace_auth():
    _, SessionTesting = _make_test_db()
    manager = ScenarioInvestigationManager(max_workers=1, max_concurrent=2)
    visitor_a = _setup_client(SessionTesting, manager=manager, authed_project=None)
    try:
        create_res = visitor_a.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-01", "workflow": "deterministic"},
        )
        assert create_res.status_code == 202
        inv_id = create_res.json()["investigation_id"]
        session_token_a = create_res.json()["session_token"]
        assert len(session_token_a) >= 24
        headers_a = {SESSION_HEADER_NAME: session_token_a}

        manager.wait_for_investigation(inv_id, timeout=10.0)

        # Visitor A sees their investigation in list, steps, and detail
        list_a = visitor_a.get("/investigations", headers=headers_a).json()["investigations"]
        assert [item["investigation_id"] for item in list_a] == [inv_id]

        steps_res = visitor_a.get(f"/investigations/{inv_id}/steps", headers=headers_a)
        assert steps_res.status_code == 200
        steps_data = steps_res.json()
        assert steps_data["status"] == "completed"
        stages = [s["stage"] for s in steps_data["steps"]]
        assert {"queued", "evidence_retrieval", "report_validation", "finished"}.issubset(stages)

        detail_res = visitor_a.get(f"/investigations/{inv_id}", headers=headers_a)
        assert detail_res.status_code == 200
        detail = detail_res.json()
        assert detail["status"] == "completed"
        assert detail["diagnosis_status"] == "supported"
        assert detail["report"]["root_cause"] is not None
        assert len(detail["tool_events"]) == 35
        assert len(detail["evidence"]) > 0
        assert detail["guardrail_decision"] is not None
        assert detail["metrics"]["latency_ms"] >= 0.0

        # Visitor B (anonymous or different session token) cannot list, read, poll steps, or retry Visitor A's run
        visitor_b = TestClient(app)
        assert visitor_b.get("/investigations").json()["investigations"] == []
        assert visitor_b.get(f"/investigations/{inv_id}").status_code == 404
        assert visitor_b.get(f"/investigations/{inv_id}/steps").status_code == 404
        assert visitor_b.post(f"/investigations/{inv_id}/retry").status_code == 404

        headers_b = {SESSION_HEADER_NAME: "visitor-b-distinct-session-token-123456"}
        assert visitor_b.get("/investigations", headers=headers_b).json()["investigations"] == []
        assert visitor_b.get(f"/investigations/{inv_id}", headers=headers_b).status_code == 404
        assert visitor_b.get(f"/investigations/{inv_id}/steps", headers=headers_b).status_code == 404
        assert visitor_b.post(f"/investigations/{inv_id}/retry", headers=headers_b).status_code == 404

        # Verify LangSmith trace ID is hidden from unauthorized visitors and visible to authorized callers.
        db = SessionTesting()
        try:
            row = db.query(ScenarioInvestigation).filter(ScenarioInvestigation.id == inv_id).first()
            row.langsmith_trace_id = "ls-trace-secret-123"
            db.commit()
        finally:
            db.close()

        anon_detail = visitor_a.get(f"/investigations/{inv_id}", headers=headers_a).json()
        assert anon_detail["langsmith_trace_id"] is None
        assert anon_detail["langsmith_trace_restricted"] is True

        authed_project = Project(id="proj-1", name="demo-proj", password_hash="x")
        app.dependency_overrides[get_optional_project] = lambda: authed_project
        authed_detail = visitor_a.get(f"/investigations/{inv_id}", headers=headers_a).json()
        assert authed_detail["langsmith_trace_id"] == "ls-trace-secret-123"
        assert authed_detail["langsmith_trace_restricted"] is False
    finally:
        app.dependency_overrides.clear()
        manager.shutdown(wait=False)


def test_interrupted_task_recovery_and_explicit_retry():
    _, SessionTesting = _make_test_db()
    manager = ScenarioInvestigationManager(max_workers=1, max_concurrent=2)
    client = _setup_client(SessionTesting, manager=manager)
    owner_token = "owner-session-token-for-retry-test-0001"
    owner_headers = {SESSION_HEADER_NAME: owner_token}
    try:
        db = SessionTesting()
        try:
            stale_id = f"inv-{uuid.uuid4().hex[:8]}"
            db.add(
                ScenarioInvestigation(
                    id=stale_id,
                    owner_session_hash=_hash_session_token(owner_token),
                    scenario_id="ecom-inc-01",
                    workflow="deterministic",
                    status="running",
                    initial_incident_json={"incident_id": "inc-1", "source": "checkout-service"},
                    steps_json=[
                        {"step_index": 1, "stage": "started", "status": "running", "title": "Started"}
                    ],
                    tool_events_json=[],
                    evidence_json=[],
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow(),
                )
            )
            db.commit()

            marked = mark_interrupted_investigations(db)
            assert marked == 1
        finally:
            db.close()

        interrupted = client.get(f"/investigations/{stale_id}", headers=owner_headers).json()
        assert interrupted["status"] == "interrupted"
        assert interrupted["steps"][-1]["stage"] == "interrupted"

        retry_res = client.post(f"/investigations/{stale_id}/retry", headers=owner_headers)
        assert retry_res.status_code == 202
        retry_body = retry_res.json()
        assert retry_body["parent_investigation_id"] == stale_id
        assert retry_body["retry_count"] == 1

        new_id = retry_body["investigation_id"]
        manager.wait_for_investigation(new_id, timeout=10.0)
        completed = client.get(f"/investigations/{new_id}", headers=owner_headers).json()
        assert completed["status"] == "completed"
        assert completed["diagnosis_status"] == "supported"

        # Completed investigations cannot be retried
        assert client.post(f"/investigations/{new_id}/retry", headers=owner_headers).status_code == 409
    finally:
        app.dependency_overrides.clear()
        manager.shutdown(wait=False)


def test_spoofed_xff_trusted_proxy_and_global_rate_limits(monkeypatch):
    _, SessionTesting = _make_test_db()
    rate_manager = ScenarioInvestigationManager(
        max_workers=1,
        max_concurrent=10,
        rate_limit_per_minute=2,
        global_rate_limit_per_minute=10,
    )
    client = _setup_client(SessionTesting, manager=rate_manager)
    try:
        # Attacker rotating X-Forwarded-For cannot bypass per-client rate limit when proxy trust is disabled
        r1 = client.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-01", "workflow": "deterministic"},
            headers={"X-Forwarded-For": "10.0.0.1"},
        )
        r2 = client.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-02", "workflow": "deterministic"},
            headers={"X-Forwarded-For": "10.0.0.2"},
        )
        r3 = client.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-03", "workflow": "deterministic"},
            headers={"X-Forwarded-For": "10.0.0.3"},
        )
        assert r1.status_code == 202
        assert r2.status_code == 202
        assert r3.status_code == 429
        rate_manager.wait_for_investigation(r1.json()["investigation_id"], timeout=10.0)
        rate_manager.wait_for_investigation(r2.json()["investigation_id"], timeout=10.0)
    finally:
        app.dependency_overrides.clear()
        rate_manager.shutdown(wait=False)

    # Trusted proxy mode ignores leftmost spoofed XFF and uses rightmost untrusted hop; global limit still caps total traffic
    _, SessionTesting2 = _make_test_db()
    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    monkeypatch.setenv("TRUSTED_PROXY_IPS", "testclient,127.0.0.1")
    global_manager = ScenarioInvestigationManager(
        max_workers=1,
        max_concurrent=10,
        rate_limit_per_minute=5,
        global_rate_limit_per_minute=2,
    )
    client2 = _setup_client(SessionTesting2, manager=global_manager)
    try:
        # Leftmost spoofed IP changes, rightmost client IP is 198.51.100.10 then .11 -> global limit 2 still blocks 3rd
        g1 = client2.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-01", "workflow": "deterministic"},
            headers={"X-Forwarded-For": "1.1.1.1, 198.51.100.10, 127.0.0.1"},
        )
        g2 = client2.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-02", "workflow": "deterministic"},
            headers={"X-Forwarded-For": "2.2.2.2, 198.51.100.11, 127.0.0.1"},
        )
        g3 = client2.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-03", "workflow": "deterministic"},
            headers={"X-Forwarded-For": "3.3.3.3, 198.51.100.12, 127.0.0.1"},
        )
        assert g1.status_code == 202
        assert g2.status_code == 202
        assert g3.status_code == 429
        assert "global" in g3.json()["detail"].lower()
        global_manager.wait_for_investigation(g1.json()["investigation_id"], timeout=10.0)
        global_manager.wait_for_investigation(g2.json()["investigation_id"], timeout=10.0)
    finally:
        app.dependency_overrides.clear()
        global_manager.shutdown(wait=False)


def test_atomic_concurrency_and_usage_budget_under_parallel_submissions(monkeypatch):
    _, SessionTesting = _make_test_db()
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    # 1. Missing LLM credentials returns 503 for LLM workflows
    no_llm_manager = ScenarioInvestigationManager(max_workers=1, max_concurrent=2)
    client_no_llm = _setup_client(SessionTesting, manager=no_llm_manager)
    try:
        res_503 = client_no_llm.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-01", "workflow": "single_call_llm"},
        )
        assert res_503.status_code == 503
    finally:
        app.dependency_overrides.clear()
        no_llm_manager.shutdown(wait=False)

    # 2. Concurrent submit race test: 5 parallel threads contend for max_concurrent=1 & daily_llm_runs_limit=1
    def _slow_model(_wf: str):
        structured = MagicMock()
        structured.invoke.return_value = {
            "raw": AIMessage(content="ok", usage_metadata={"input_tokens": 100, "output_tokens": 40, "total_tokens": 140}),
            "parsed": ModelInvestigationOutput(
                diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                severity="high",
                disposition="NEEDS_ONCALL",
                confidence=0.5,
                summary="Inconclusive.",
                uncertainties=["Missing traces."],
                recommended_remediation=["Inspect logs."],
            ),
            "parsing_error": None,
        }
        model = MagicMock()
        model.with_structured_output.return_value = structured
        return model

    _, SessionConcurrent = _make_test_db()
    race_manager = ScenarioInvestigationManager(
        max_workers=1,
        max_concurrent=1,
        rate_limit_per_minute=20,
        global_rate_limit_per_minute=20,
        daily_llm_runs_limit=1,
        daily_llm_tokens_limit=5000,
        chat_model_factory=_slow_model,
    )

    def _submit_one(idx: int) -> tuple[str, str]:
        db = SessionConcurrent()
        try:
            row = race_manager.submit_investigation(
                db,
                scenario_id="ecom-inc-02",
                workflow="single_call_llm",
                client_key=f"client-{idx}",
                execute_async=True,
            )
            return ("accepted", row.id)
        except Exception as exc:
            return ("rejected", type(exc).__name__)
        finally:
            db.close()

    try:
        with ThreadPoolExecutor(max_workers=5) as pool:
            outcomes = list(pool.map(_submit_one, range(5)))

        accepted = [item for item in outcomes if item[0] == "accepted"]
        rejected = [item for item in outcomes if item[0] == "rejected"]
        assert len(accepted) == 1
        assert len(rejected) == 4
        race_manager.wait_for_investigation(accepted[0][1], timeout=10.0)
    finally:
        race_manager.shutdown(wait=False)

    # 3. In-flight token reservation blocks additional runs before active task finishes
    _, SessionTokens = _make_test_db()
    token_manager = ScenarioInvestigationManager(
        max_workers=1,
        max_concurrent=5,
        daily_llm_runs_limit=10,
        daily_llm_tokens_limit=2000,
        chat_model_factory=_slow_model,
    )
    try:
        db = SessionTokens()
        try:
            # Seed one active in-flight single_call_llm run (reserves 1500 tokens even before metrics_json is populated)
            db.add(
                ScenarioInvestigation(
                    id="inv-inflight-tok",
                    scenario_id="ecom-inc-02",
                    workflow="single_call_llm",
                    status="running",
                    initial_incident_json={"incident_id": "inc-1", "source": "checkout-service"},
                    steps_json=[],
                    tool_events_json=[],
                    evidence_json=[],
                    created_at=datetime.utcnow(),
                    updated_at=datetime.utcnow(),
                )
            )
            db.commit()

            client_tok = _setup_client(SessionTokens, manager=token_manager)
            blocked = client_tok.post(
                "/investigations",
                json={"scenario_id": "ecom-inc-02", "workflow": "single_call_llm"},
            )
            assert blocked.status_code == 429
            assert "token budget" in blocked.json()["detail"].lower()
        finally:
            db.close()
    finally:
        app.dependency_overrides.clear()
        token_manager.shutdown(wait=False)

    # 4. Failed submission releases rate-limit capacity
    _, SessionRelease = _make_test_db()
    rel_manager = ScenarioInvestigationManager(
        max_workers=1,
        max_concurrent=1,
        rate_limit_per_minute=1,
    )
    rel_manager._executor.shutdown(wait=False)  # force executor submit failure
    try:
        db = SessionRelease()
        try:
            try:
                rel_manager.submit_investigation(
                    db,
                    scenario_id="ecom-inc-01",
                    workflow="deterministic",
                    client_key="release-client",
                    execute_async=True,
                )
            except RuntimeError:
                pass
            # Rate slot should have been released when submission failed
            assert len(rel_manager._rate_buckets["release-client"]) == 0
        finally:
            db.close()
    finally:
        pass


def test_evaluations_endpoint_empty_state_and_published_filtering(tmp_path: Path, monkeypatch):
    _, SessionTesting = _make_test_db()
    manager = ScenarioInvestigationManager(max_workers=1, max_concurrent=2)
    client = _setup_client(SessionTesting, manager=manager)
    try:
        empty_dir = tmp_path / "empty_results"
        monkeypatch.setenv("EVAL_RESULTS_DIR", str(empty_dir))

        empty_res = client.get("/evaluations")
        assert empty_res.status_code == 200
        assert empty_res.json()["available"] is False
        assert empty_res.json()["latest"] is None

        # Write a dry-run artifact only -> hidden by default
        empty_dir.mkdir(parents=True, exist_ok=True)
        (empty_dir / "phase6_dry.json").write_text(
            json.dumps(
                {
                    "metadata": {
                        "timestamp_utc": "2026-12-12T00:00:00+00:00",
                        "dry_run": True,
                        "model_name": "gpt-4o-mini",
                        "model_provider": "openai",
                    },
                    "workflow_summaries": {"deterministic": {"run_count": 12}},
                    "runs": [{"secret_eval_leak": "should_not_appear"}],
                }
            ),
            encoding="utf-8",
        )
        dry_hidden = client.get("/evaluations").json()
        assert dry_hidden["available"] is False
        assert dry_hidden["dry_run_artifacts_present"] == 1

        # Write a real published benchmark artifact -> publicly accessible without session token
        (empty_dir / "phase6_real.json").write_text(
            json.dumps(
                {
                    "metadata": {
                        "timestamp_utc": "2026-12-12T01:00:00+00:00",
                        "dry_run": False,
                        "git_commit": "abc1234",
                        "fixtures_version": "sha256:123456",
                        "prompt_version": "impact-v4.1-compact-grounded",
                        "model_name": "gpt-4o-mini",
                        "model_provider": "openai",
                        "held_out_case_count": 12,
                        "total_runs": 84,
                        "dataset_name": "private-dataset",
                        "experiment_links": {"agentic": {"experiment_name": "private-exp"}},
                    },
                    "workflow_summaries": {
                        "deterministic": {"run_count": 12},
                        "single_call_llm": {"run_count": 36},
                        "agentic": {"run_count": 36},
                    },
                    "runs": [{"reference": "actual_underlying_cause_must_stay_hidden"}],
                }
            ),
            encoding="utf-8",
        )
        real_res = client.get("/evaluations").json()
        assert real_res["available"] is True
        assert real_res["latest"]["artifact_id"] == "phase6_real"
        assert "runs" not in real_res["latest"]
        assert "experiment_links" not in real_res["latest"]["metadata"]
    finally:
        app.dependency_overrides.clear()
        manager.shutdown(wait=False)
