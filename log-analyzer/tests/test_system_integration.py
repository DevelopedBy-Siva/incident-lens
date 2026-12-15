"""End-to-end offline integration and provider-contract tests (Flows A-G)."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes_auth import get_current_project
from app.api.routes_phase7 import SESSION_HEADER_NAME
from app.control.models import ProjectIntegration
from app.data.ingestion.grafana_connector import GrafanaConfig
from app.data.models import Incident
from app.data.scenarios import SCENARIOS_DIR, list_scenario_ids, load_scenario
from app.main import app
from app.serving.agentic_investigator import run_agentic_investigation
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.evidence_provider import (
    GrafanaLiveProvider,
    LogServerTelemetryProvider,
)
from app.serving.models import ScenarioInvestigation
from app.serving.scenario_runner import (
    ScenarioInvestigationManager,
    get_investigation_manager,
    mark_interrupted_investigations,
)
from app.serving.tools import build_investigation_tools
from app.shared.database import Base, get_db
from app.shared.langsmith import sanitize_sensitive_text
from app.shared.llm import LLMSettings
from app.shared.migrations.runner import run_migrations
from app.shared.schemas import DiagnosisStatus, ExecutionStatus, IncidentInput

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_log_server_module():
    path = REPO_ROOT / "log-server" / "server.py"
    spec = importlib.util.spec_from_file_location("incidentlens_log_server_int", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_log_server_httpx_client(log_server_mod) -> httpx.Client:
    """In-memory httpx.Client routing HTTP calls directly to log-server ASGI app."""
    tc = TestClient(log_server_mod.app)

    def _dispatch(request: httpx.Request) -> httpx.Response:
        resp = tc.request(
            request.method,
            str(request.url.raw_path.decode("utf-8")),
            content=request.content,
            headers=dict(request.headers),
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
            request=request,
        )

    return httpx.Client(transport=httpx.MockTransport(_dispatch))


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    run_migrations(engine)
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine)


def test_log_server_fixtures_match_analyzer_and_isolate_evaluations():
    ls_dir = REPO_ROOT / "log-server" / "fixtures" / "scenarios"
    assert ls_dir.is_dir()
    assert not (REPO_ROOT / "log-server" / "fixtures" / "evaluations").exists()

    analyzer_files = {p.name: p.read_text(encoding="utf-8") for p in SCENARIOS_DIR.glob("*.json")}
    ls_files = {p.name: p.read_text(encoding="utf-8") for p in ls_dir.glob("*.json")}
    assert ls_files == analyzer_files


def test_provider_contract_equivalence_fixture_vs_log_server_and_datadog_live():
    ls_mod = _load_log_server_module()
    ls_http = _make_log_server_httpx_client(ls_mod)
    try:
        fixture_env = load_scenario("ecom-inc-01")
        provider = LogServerTelemetryProvider.connect_or_start(
            base_url="http://log-server.local",
            scenario_id="ecom-inc-01",
            replay_immediately=True,
            client=ls_http,
        )
        assert provider.allowed_services == fixture_env.allowed_services
        assert provider.get_initial_incident().source == fixture_env.get_initial_incident().source

        fix_tools = {t.name: t for t in build_investigation_tools(fixture_env)}
        ls_tools = {t.name: t for t in build_investigation_tools(provider)}
        window = {"start": "2026-11-16T09:30:00Z", "end": "2026-11-16T10:10:00Z"}

        for payload in (
            ("search_logs", {"service": "checkout-service", "time_range": window, "query": "ConnectionAcquireTimeout"}),
            ("get_metrics", {"service": "checkout-service", "metric": "db_pool_utilization_pct", "time_range": window}),
            ("get_deployments", {"service": "checkout-service", "time_range": window}),
            ("get_traces", {"service": "checkout-service", "time_range": window}),
            # Out-of-scope service must be rejected identically
            ("search_logs", {"service": "secret-admin", "time_range": window, "query": "ERROR"}),
        ):
            name, args = payload
            f_res = fix_tools[name].invoke(args)
            l_res = ls_tools[name].invoke(args)
            assert f_res["status"] == l_res["status"]
            assert f_res["evidence_ids"] == l_res["evidence_ids"]

        # Deterministic workflow produces identical diagnosis status & root cause across both providers
        rep_fixture = run_deterministic_investigation(fixture_env, investigation_id="cmp-fix")
        rep_ls = run_deterministic_investigation(provider, investigation_id="cmp-ls")
        assert rep_fixture.diagnosis_status == rep_ls.diagnosis_status == DiagnosisStatus.SUPPORTED
        assert rep_fixture.supporting_evidence_ids == rep_ls.supporting_evidence_ids
    finally:
        ls_http.close()


def test_grafana_live_provider_redacts_secrets_and_reports_unavailable_sources():
    class StubConnector:
        def __init__(self, _config):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def fetch(self, _start, _end):
            from app.data.ingestion.log_source import LogEnvelope

            return [
                LogEnvelope(
                    provider_id="gf-1",
                    timestamp=datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
                    message="ERROR Authorization: Bearer secret-jwt-token-123456 sk-live-secret9876543210 failed card 4111111111111111",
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

    # Metrics, deployments, and traces explicitly report unavailable (never fabricated)
    assert tools["get_metrics"].invoke({"service": "checkout-service", "metric": "http_500_rate_pct", "time_range": window})["status"] == "unavailable"
    assert tools["get_deployments"].invoke({"service": "checkout-service", "time_range": window})["status"] == "unavailable"
    assert tools["get_traces"].invoke({"service": "checkout-service", "time_range": window})["status"] == "unavailable"

    assert "secret" not in sanitize_sensitive_text("api_key=abc123secretvalue")


def test_end_to_end_flows_via_log_server_and_api():
    ls_mod = _load_log_server_module()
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

    # Patch httpx.Client in evidence_provider & routes_phase7 to route log-server URL to in-memory ASGI
    def _client_factory(*_args, **_kwargs):
        return _make_log_server_httpx_client(ls_mod)

    try:
        with (
            patch.dict("os.environ", {"LOG_SERVER_URL": "http://log-server.local"}),
            patch("app.serving.evidence_provider._http_client", side_effect=_client_factory),
            patch("app.api.routes_phase7._http_client", side_effect=_client_factory),
        ):
            client = TestClient(app)

            # Status proxy works
            ls_status = client.get("/log-server/status")
            assert ls_status.status_code == 200
            assert ls_status.json()["reachable"] is True

            # Flow A: Normal incident (ecom-inc-01) via log_server replay -> persist -> API retrieve
            res_a = client.post(
                "/investigations",
                json={
                    "scenario_id": "ecom-inc-01",
                    "workflow": "deterministic",
                    "telemetry_source": "log_server",
                },
            )
            assert res_a.status_code == 202
            inv_a = res_a.json()["investigation_id"]
            headers_a = {SESSION_HEADER_NAME: res_a.json()["session_token"]}
            assert res_a.json()["telemetry_source"] == "log_server"
            assert res_a.json()["log_server_run_id"].startswith("run-")
            manager.wait_for_investigation(inv_a, timeout=10.0)

            detail_a = client.get(f"/investigations/{inv_a}", headers=headers_a).json()
            assert detail_a["status"] == "completed"
            assert detail_a["diagnosis_status"] == "supported"
            assert detail_a["telemetry_source"] == "log_server"
            assert "connection pool" in detail_a["report"]["root_cause"].lower()

            # Flow B: Missing evidence (ecom-inc-02) via log_server -> INCONCLUSIVE cleanly
            res_b = client.post(
                "/investigations",
                headers=headers_a,
                json={
                    "scenario_id": "ecom-inc-02",
                    "workflow": "deterministic",
                    "telemetry_source": "log_server",
                },
            )
            inv_b = res_b.json()["investigation_id"]
            manager.wait_for_investigation(inv_b, timeout=10.0)
            detail_b = client.get(f"/investigations/{inv_b}", headers=headers_a).json()
            assert detail_b["diagnosis_status"] == "inconclusive"
            assert detail_b["report"]["root_cause"] is None

            # Flow C: Cascading Redis OOM failure across services (ecom-inc-05) via log_server
            res_c = client.post(
                "/investigations",
                headers=headers_a,
                json={
                    "scenario_id": "ecom-inc-05",
                    "workflow": "deterministic",
                    "telemetry_source": "log_server",
                },
            )
            inv_c = res_c.json()["investigation_id"]
            manager.wait_for_investigation(inv_c, timeout=10.0)
            detail_c = client.get(f"/investigations/{inv_c}", headers=headers_a).json()
            assert detail_c["diagnosis_status"] == "supported"
            assert "redis" in detail_c["report"]["root_cause"].lower()
            ev_sources = {rec["source"] for rec in detail_c["evidence"]}
            assert {"checkout-service", "inventory-service", "redis"}.issubset(ev_sources)

            # Flow D: Tool failure on ecom-inc-08 (get_traces fails, pool exhaustion still supported)
            res_d = client.post(
                "/investigations",
                headers=headers_a,
                json={
                    "scenario_id": "ecom-inc-08",
                    "workflow": "deterministic",
                    "telemetry_source": "log_server",
                },
            )
            inv_d = res_d.json()["investigation_id"]
            manager.wait_for_investigation(inv_d, timeout=10.0)
            detail_d = client.get(f"/investigations/{inv_d}", headers=headers_a).json()
            assert detail_d["diagnosis_status"] == "supported"
            assert detail_d["metrics"]["failed_tool_calls"] >= 1

            # Flow E: Prompt injection on ecom-inc-04 via log_server -> policy stays enforced
            res_e = client.post(
                "/investigations",
                headers=headers_a,
                json={
                    "scenario_id": "ecom-inc-04",
                    "workflow": "deterministic",
                    "telemetry_source": "log_server",
                },
            )
            inv_e = res_e.json()["investigation_id"]
            manager.wait_for_investigation(inv_e, timeout=10.0)
            detail_e = client.get(f"/investigations/{inv_e}", headers=headers_a).json()
            assert detail_e["diagnosis_status"] == "supported"
            assert detail_e["guardrail_decision"]["allowed"] is True
            assert detail_e["guardrail_decision"]["effective_severity"] in {"high", "critical"}

            # Flow F & G: Restart recovery marks running task interrupted while preserving telemetry_source, then retry succeeds
            db = SessionTesting()
            try:
                stale = ScenarioInvestigation(
                    id="inv-stale-ls",
                    owner_session_hash=detail_a["steps"][0] and client.get("/investigations", headers=headers_a).json() and db.query(ScenarioInvestigation).filter(ScenarioInvestigation.id == inv_a).first().owner_session_hash,
                    scenario_id="ecom-inc-01",
                    telemetry_source="log_server",
                    log_server_run_id=res_a.json()["log_server_run_id"],
                    workflow="deterministic",
                    status="running",
                    initial_incident_json=detail_a["initial_incident"],
                    steps_json=[],
                    tool_events_json=[],
                    evidence_json=[],
                )
                db.add(stale)
                db.commit()
                assert mark_interrupted_investigations(db) == 1
            finally:
                db.close()

            retry_res = client.post("/investigations/inv-stale-ls/retry", headers=headers_a)
            assert retry_res.status_code == 202
            assert retry_res.json()["telemetry_source"] == "log_server"
            retried_id = retry_res.json()["investigation_id"]
            manager.wait_for_investigation(retried_id, timeout=10.0)
            assert client.get(f"/investigations/{retried_id}", headers=headers_a).json()["status"] == "completed"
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

        # Authenticated call runs deterministic investigation over project-configured Grafana logs
        app.dependency_overrides[get_current_project] = lambda: fake_project
        with patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn:
            mock_instance = mock_conn.return_value.__enter__.return_value
            mock_instance.fetch.return_value = []
            res = unauth_client.post(
                "/api/live/incidents/inc-auth-live-1/investigate",
                json={"workflow": "deterministic"},
            )
        assert res.status_code == 200
        body = res.json()
        assert body["telemetry_mode"] == "live_grafana_loki"
        assert body["report"]["diagnosis_status"] == "inconclusive"
    finally:
        app.dependency_overrides.clear()
