"""End-to-end offline integration and provider-contract tests (Flows A-G)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes_auth import get_current_project
from app.api.routes_investigations import SESSION_HEADER_NAME
from app.control.models import ProjectIntegration
from app.data.ingestion.grafana_connector import GrafanaConfig
from app.data.models import Incident
from app.data.scenarios import SCENARIOS_DIR, list_scenario_ids, load_scenario
from app.main import app
from app.serving.agentic_investigator import run_agentic_investigation
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.evidence_provider import (
    GrafanaLiveProvider,
)
from app.serving.models import ScenarioInvestigation
from app.serving.scenario_runner import (
    ScenarioInvestigationManager,
    get_investigation_manager,
    mark_interrupted_investigations,
)
from app.serving.tools import build_investigation_tools
from app.shared.database import Base, SessionLocal, engine, get_db
from app.shared.langsmith import sanitize_sensitive_text
from app.shared.llm import LLMSettings
from app.shared.migrations.runner import run_migrations
from app.shared.schemas import DiagnosisStatus, ExecutionStatus, IncidentInput

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_database_pool_checks_connection_health_and_releases_sessions_after_commit():
    assert engine.pool._pre_ping is True
    assert engine.pool._recycle > 0
    assert SessionLocal.kw["expire_on_commit"] is False


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    run_migrations(engine)
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine)


def test_grafana_live_provider_redacts_secrets_and_reports_unavailable_sources():
    connector_calls = []

    class StubConnector:
        def __init__(self, _config):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def fetch(
            self,
            _start,
            _end,
            *,
            service=None,
            query=None,
            severity=None,
            correlation_id=None,
            trace_id=None,
        ):
            connector_calls.append({
                "service": service,
                "query": query,
                "severity": severity,
                "correlation_id": correlation_id,
                "trace_id": trace_id,
            })
            from app.data.ingestion.log_source import LogEnvelope

            return [
                LogEnvelope(
                    provider_id="gf-1",
                    timestamp=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
                    message=(
                        '{"severity":"ERROR","correlation_id":"corr-123","trace_id":"trace-456",'
                        '"message":"ERROR Authorization: Bearer secret-jwt-token-123456 '
                        'sk-live-secret9876543210 failed card 4111111111111111"}'
                    ),
                    source="checkout-service",
                    environment="prod",
                )
            ]

    project = SimpleNamespace(id="proj-1")
    inc = IncidentInput(
        incident_id="inc-live-1",
        project_id="proj-1",
        source="checkout-service",
        environment="prod",
        signature="sig-1",
        first_seen=datetime(2026, 12, 12, 9, 55, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 12, 10, 5, tzinfo=timezone.utc),
        sample_lines=["Bearer my-secret-header-token-xyz123"],
    )
    gf_cfg = GrafanaConfig(
        grafana_url="https://shopeasy.grafana.net",
        auth_token="gf-tok-1",
        service_filter="checkout-service",
    )
    gf_provider = GrafanaLiveProvider(
        project=project,
        incident=inc,
        grafana_config=gf_cfg,
        connector_factory=StubConnector,
    )
    assert gf_provider.get_initial_incident().sample_lines[0] == "Bearer [REDACTED]"
    tools = {t.name: t for t in build_investigation_tools(gf_provider)}
    window = {"start": "2026-12-12T09:50:00Z", "end": "2026-12-12T10:10:00Z"}

    log_res = tools["search_logs"].invoke({"service": "checkout-service", "time_range": window, "query": "ERROR"})
    assert log_res["status"] == "ok"
    content = log_res["output"]["records"][0]["content"]
    assert "secret-jwt-token-123456" not in content
    assert "sk-live-secret9876543210" not in content
    assert "4111111111111111" not in content
    assert "[REDACTED" in content
    assert connector_calls[-1] == {
        "service": "checkout-service",
        "query": "ERROR",
        "severity": None,
        "correlation_id": None,
        "trace_id": None,
    }

    filtered = tools["search_logs"].invoke({
        "service": "checkout-service",
        "time_range": window,
        "query": "ERROR",
        "severity": ["error"],
        "correlation_id": "corr-123",
        "trace_id": "trace-456",
    })
    assert filtered["status"] == "ok"
    assert connector_calls[-1] == {
        "service": "checkout-service",
        "query": "ERROR",
        "severity": ["error"],
        "correlation_id": "corr-123",
        "trace_id": "trace-456",
    }

    # Metrics, deployments, and traces explicitly report unavailable (never fabricated)
    assert tools["get_metrics"].invoke({"service": "checkout-service", "metric": "http_500_rate_pct", "time_range": window})["status"] == "unavailable"
    assert tools["get_deployments"].invoke({"service": "checkout-service", "time_range": window})["status"] == "unavailable"
    assert tools["get_traces"].invoke({"service": "checkout-service", "time_range": window})["status"] == "unavailable"

    assert "secret" not in sanitize_sensitive_text("api_key=abc123secretvalue")


def test_end_to_end_fixture_investigation_and_replay_routes_removed():
    _, SessionTesting = _make_test_db()
    manager = ScenarioInvestigationManager(max_workers=1, max_concurrent=2)

    def _override_db():
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_investigation_manager] = lambda: manager
    try:
        client = TestClient(app)
        assert "/log-server/status" not in client.get("/openapi.json").json()["paths"]
        response = client.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-01", "workflow": "deterministic"},
        )
        assert response.status_code == 202
        assert response.json()["telemetry_source"] == "fixture_replay"
        investigation_id = response.json()["investigation_id"]
        headers = {SESSION_HEADER_NAME: response.json()["session_token"]}
        manager.wait_for_investigation(investigation_id, timeout=10.0)
        detail = client.get(f"/investigations/{investigation_id}", headers=headers).json()
        assert detail["status"] == "completed"
        assert detail["diagnosis_status"] == "likely"
        assert detail["report"]["root_cause"]
        rejected = client.post(
            "/investigations",
            json={"scenario_id": "ecom-inc-01", "workflow": "deterministic", "telemetry_source": "log_server"},
        )
        assert rejected.status_code == 422
    finally:
        app.dependency_overrides.clear()
        manager.shutdown(wait=False)


def test_authenticated_live_incident_endpoint():
    _, SessionTesting = _make_test_db()

    def _override_db():
        db = SessionTesting()
        try:
            yield db
        finally:
            db.close()

    db = SessionTesting()
    inc = Incident(
        id="inc-auth-live-1",
        project_id="proj-live-1",
        source="checkout-service",
        environment="prod",
        signature="sig-live-1",
        first_seen=datetime(2026, 12, 12, 9, 55, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 12, 10, 5, tzinfo=timezone.utc),
        count=12,
        sample_lines=["ERROR [checkout-service] status=500"],
        status="open",
    )
    db.add(
        ProjectIntegration(
            project_id="proj-live-1",
            integration_type="grafana_mcp",
            enabled=True,
            status="connected",
            config_json={
                "provider": "grafana",
                "grafana_url": "https://shopeasy.grafana.net",
                "auth_token": "gf-tok-1",
                "service": "checkout-service",
            },
        )
    )
    db.add(inc)
    db.commit()
    db.close()

    fake_project = SimpleNamespace(id="proj-live-1")

    try:
        # Unauthenticated call rejected
        app.dependency_overrides[get_db] = _override_db
        unauth_client = TestClient(app)
        assert (
            unauth_client.post(
                "/api/live/incidents/inc-auth-live-1/investigate",
                json={"workflow": "deterministic"},
            ).status_code
            in {401, 403}
        )

        # Authenticated call persists and queues work outside the request lifecycle.
        app.dependency_overrides[get_current_project] = lambda: fake_project
        with patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn:
            mock_instance = mock_conn.return_value.__enter__.return_value
            mock_instance.fetch.return_value = []
            res = unauth_client.post(
                "/api/live/incidents/inc-auth-live-1/investigate",
                json={"workflow": "deterministic"},
            )
        assert res.status_code == 202
        body = res.json()
        assert body["telemetry_mode"] == "live_grafana_loki"
        assert body["investigation_id"].startswith("inv-")
        assert body["status"] in {"queued", "running", "completed"}
        stored_db = SessionTesting()
        try:
            stored = stored_db.query(ScenarioInvestigation).filter_by(id=body["investigation_id"]).one()
            assert stored.project_id == "proj-live-1"
            assert stored.initial_incident_json["source"] == "checkout-service"
        finally:
            stored_db.close()
    finally:
        app.dependency_overrides.clear()
