"""Tests for Grafana/Supabase integrations, alert webhooks, investigation rules, safety policies, and feedback."""

from __future__ import annotations

from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import routes_monitors
from app.api.routes_auth import get_current_project, get_optional_project
from app.control.models import Project
from app.main import app
from app.shared.database import Base, get_db
from app.shared.migrations.runner import run_migrations


def _make_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SessionTesting = sessionmaker(bind=engine, expire_on_commit=False)

    db = SessionTesting()
    project = Project(name="shopeasy", password_hash="hash")
    db.add(project)
    db.commit()
    db.refresh(project)
    db.close()

    def _override_db():
        s = SessionTesting()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_project] = lambda: project
    app.dependency_overrides[get_optional_project] = lambda: project
    return TestClient(app), SessionTesting, project, engine


def test_v0019_and_v0020_migrations_create_alert_monitors_and_integrations():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE incidents (id VARCHAR PRIMARY KEY, project_id VARCHAR, source VARCHAR, signature VARCHAR)"
            )
        )
    run_migrations(engine)
    inspector = inspect(engine)
    for table in (
        "project_integrations",
        "investigation_rules",
        "agent_safety_policies",
        "alert_monitors",
        "incident_alert_events",
    ):
        assert inspector.has_table(table)
    assert not inspector.has_table("datadog_monitors")


def test_integrations_crud_and_mcp_tool_exposure():
    client, _, _, engine = _make_client()
    try:
        res = client.get("/api/integrations")
        assert res.status_code == 200
        body = res.json()
        assert body["observability_provider"] == "grafana"
        keys = [item["key"] for item in body["integrations"]]
        assert keys == ["grafana_mcp", "supabase_mcp", "github_mcp", "langsmith"]

        # Configure Supabase MCP with custom tool exposure
        sb = client.put(
            "/api/integrations/supabase_mcp",
            json={
                "enabled": True,
                "config": {
                    "project_ref": "shopeasy-testbed",
                    "endpoint": "https://mcp.shopeasy.internal/supabase",
                    "auth_token": "sb-secret",
                    "tools": [
                        {"name": "get_connection_stats", "exposed": True},
                        {"name": "mutate_schema", "exposed": False},
                    ],
                },
            },
        )
        assert sb.status_code == 200
        assert sb.json()["integration"]["connected"] is True
        assert sb.json()["integration"]["config"]["auth_token"] == "••••••"

        # Verify Supabase MCP
        v_sb = client.post(
            "/api/integrations/supabase_mcp/verify",
            json={
                "enabled": True,
                "config": {
                    "endpoint": "https://mcp.shopeasy.internal/supabase",
                    "tools": [{"name": "get_connection_stats", "exposed": True}],
                },
            },
        )
        assert v_sb.status_code == 200
        assert v_sb.json()["valid"] is True

        # Configure GitHub MCP & disconnect
        gh = client.put(
            "/api/integrations/github_mcp",
            json={
                "enabled": True,
                "config": {
                    "repositories": ["shopeasy/checkout-service"],
                    "auth_token": "ghp_secret123",
                },
            },
        )
        assert gh.status_code == 200
        assert gh.json()["integration"]["connected"] is True

        disc = client.delete("/api/integrations/github_mcp")
        assert disc.status_code == 200
        assert disc.json()["disconnected"] is True
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_grafana_monitors_sync_webhook_rules_lifecycle_and_feedback():
    client, _, project, engine = _make_client()
    try:
        gf_save = client.put(
            "/api/integrations/grafana_mcp",
            json={
                "enabled": True,
                "config": {
                    "provider": "grafana",
                    "grafana_url": "https://shopeasy.grafana.net",
                    "auth_token": "gf-tok-1",
                    "webhook_secret": "whsec-123",
                },
            },
        )
        assert gf_save.status_code == 200
        assert gf_save.json()["integration"]["connected"] is True

        pol_res = client.get("/api/safety-policies")
        assert pol_res.status_code == 200
        policies = pol_res.json()["policies"]
        assert any(p["policy_key"] == "never_restart_prod_service" and p["locked"] for p in policies)
        assert client.post(
            "/api/safety-policies",
            json={"title": "Custom", "description": "No custom policy builder"},
        ).status_code in {404, 405}
        assert client.get("/api/investigation-rules").status_code == 404

        class FakeGrafanaAlertConnector:
            def __init__(self, **kwargs):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return None

            def list_monitors(self, **kwargs):
                return [
                    {
                        "external_monitor_id": "gf-9001",
                        "name": "Checkout errors",
                        "monitor_type": "grafana alert",
                        "query": "HTTP 500 rate exceeds 5% for 5m",
                        "priority": "P1",
                        "overall_state": "OK",
                        "service": "checkout-service",
                        "tags": ["service:checkout-service", "env:prod"],
                        "group_states": {"service:checkout-service": "OK"},
                        "message": "Checkout 5xx exceeded threshold",
                    }
                ]

        with patch.object(routes_monitors, "GrafanaAlertConnector", FakeGrafanaAlertConnector):
            sync_res = client.post("/api/monitors/sync", json={"create_incidents_for_alerting": False})
        assert sync_res.status_code == 200
        assert sync_res.json()["provider"] == "grafana"
        assert sync_res.json()["synced_count"] == 1
        synced_monitor = sync_res.json()["monitors"][0]
        assert "auto_investigate" not in synced_monitor

        bad_wh = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"monitor_id": "gf-9001", "title": "Checkout failures", "priority": "P1", "service": "checkout-service"},
            headers={"X-Webhook-Secret": "wrong"},
        )
        assert bad_wh.status_code == 401

        wh_res = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={
                "monitor_id": "gf-9001",
                "monitor_name": "Checkout failures",
                "alert_transition": "Triggered",
                "priority": "P1",
                "service": "checkout-service",
                "query": "HTTP 500 rate exceeds 5% for 5m",
                "message": "Checkout HTTP 500 rate at 14.2% with DB pool timeout",
                "tags": ["service:checkout-service", "env:prod"],
            },
            headers={"X-Webhook-Secret": "whsec-123"},
        )
        assert wh_res.status_code == 200
        wh_data = wh_res.json()
        assert wh_data["provider"] == "grafana"
        assert wh_data["created"] is True
        assert wh_data["manual_action_required"] is True
        inc_id = wh_data["incident_id"]
        assert wh_data["investigation_id"] is None

        grafana_payload = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={
                "receiver": "IncidentLens",
                "status": "firing",
                "alerts": [{
                    "status": "firing",
                    "labels": {"alertname": "ShopEasy checkout error rate elevated", "service": "checkout", "severity": "critical"},
                    "annotations": {"summary": "Checkout failure rate exceeds 5%"},
                    "startsAt": "2026-12-14T10:00:00Z",
                }],
                "commonLabels": {"service": "checkout"},
            },
            headers={"X-Webhook-Secret": "whsec-123"},
        )
        assert grafana_payload.status_code == 200
        grafana_incident = client.get(f"/api/incidents/{grafana_payload.json()['incident_id']}").json()
        assert grafana_incident["source"] == "checkout"
        assert grafana_incident["monitor_name"] == "ShopEasy checkout error rate elevated"
        assert "Checkout failure rate exceeds 5%" in grafana_incident["sample_lines"][0]

        inc_detail = client.get(f"/api/incidents/{inc_id}").json()
        assert inc_detail["status"] != "closed"
        assert len(inc_detail["alert_timeline"]) == 1
        assert len(inc_detail["investigations"]) == 0

        manual_inv = client.post(f"/api/incidents/{inc_id}/investigate", json={})
        assert manual_inv.status_code == 200
        inv_id = manual_inv.json()["investigation_id"]
        inc_detail = client.get(f"/api/incidents/{inc_id}").json()
        assert len(inc_detail["investigations"]) == 1

        fb = client.post(
            f"/investigations/{inv_id}/feedback",
            json={
                "feedback": "correct",
                "confirmed_root_cause": "DB connection leak in checkout exception path",
            },
        )
        assert fb.status_code == 200
        assert fb.json()["human_feedback"] == "correct"

        st = client.post(f"/api/incidents/{inc_id}/status", json={"status": "closed"})
        assert st.status_code == 200
        assert st.json()["status"] == "closed"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
