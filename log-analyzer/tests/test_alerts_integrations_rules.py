"""Tests for Grafana/Supabase integrations, alert webhooks, investigation rules, safety policies, and feedback."""

from __future__ import annotations

import hmac
import logging
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import routes_monitors
from app.api.routes_auth import get_current_project, get_optional_project
from app.control.models import Project, ProjectIntegration
from app.main import _RedactWebhookQuerySecret, app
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
        with patch(
            "app.api.routes_integrations.discover_mcp_tools",
            return_value=[{"name": "get_connection_stats", "inputSchema": {"type": "object"}}],
        ):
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

        # Verify Supabase MCP (with mocked remote discovery)
        with patch(
            "app.api.routes_integrations.discover_mcp_tools",
            return_value=[{"name": "get_connection_stats", "inputSchema": {"type": "object"}}],
        ):
            v_sb = client.post(
                "/api/integrations/supabase_mcp/verify",
                json={
                    "enabled": True,
                    "config": {
                        "project_ref": "shopeasy-testbed",
                        "endpoint": "https://mcp.shopeasy.internal/supabase",
                        "tools": [{"name": "get_connection_stats", "exposed": True}],
                    },
                },
            )
        assert v_sb.status_code == 200
        assert v_sb.json()["valid"] is True

        # Configure GitHub MCP & disconnect
        with patch(
            "app.api.routes_integrations.discover_mcp_tools",
            return_value=[{"name": "list_commits", "inputSchema": {"type": "object"}}],
        ):
            gh = client.put(
                "/api/integrations/github_mcp",
                json={
                    "enabled": True,
                    "config": {
                        "server_url": "https://mcp.shopeasy.internal/github",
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
                },
            },
        )
        assert gf_save.status_code == 200
        assert gf_save.json()["integration"]["connected"] is True
        webhook_secret = client.get(
            "/api/integrations/grafana_mcp/webhook-secret"
        ).json()["webhook_secret"]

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
            headers={"X-Webhook-Secret": webhook_secret},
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
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert grafana_payload.status_code == 200
        grafana_incident = client.get(f"/api/incidents/{grafana_payload.json()['incident_id']}").json()
        assert grafana_incident["source"] == "checkout"
        assert grafana_incident["monitor_name"] == "ShopEasy checkout error rate elevated"
        assert "Checkout failure rate exceeds 5%" in grafana_incident["sample_lines"][0]
        assert grafana_incident["first_seen"].endswith("+00:00")
        assert grafana_incident["alert_timeline"][0]["condition"] == "Checkout failure rate exceeds 5%"

        # Multiple alerts in one Grafana notification are ingested separately, while
        # repeated firing notifications for the same rule continue the same incident.
        shared_alert = {
            "labels": {"alertname": "Checkout p95 elevated", "service": "checkout", "severity": "warning"},
            "annotations": {"summary": "Checkout p95 exceeds 5.5s", "metric_ref": "A", "metric_unit": "seconds", "threshold": "5.5", "comparator": ">"},
            "values": {"A": 8.083333333333332, "B": 8.08, "C": 1},
            "startsAt": "2026-12-14T10:00:00Z",
            "generatorURL": "http://localhost:3000/alerting/grafana/rule/view?orgId=1",
        }
        multiple = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [shared_alert, {
                **shared_alert,
                "labels": {"alertname": "Payment p95 elevated", "service": "payment", "severity": "warning"},
                "annotations": {"summary": "Payment p95 exceeds 2.75s"},
                "values": {"A": 3.125, "C": 1},
            }]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert multiple.status_code == 200
        multiple_data = multiple.json()
        assert len(multiple_data["alerts"]) == 2
        checkout_id = multiple_data["alerts"][0]["incident_id"]
        repeat = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [shared_alert]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert repeat.json()["incident_id"] == checkout_id
        checkout_detail = client.get(f"/api/incidents/{checkout_id}").json()
        assert checkout_detail["title"] == "Checkout p95 elevated"
        assert checkout_detail["count"] == 2
        assert checkout_detail["latest_metric"]["value"] == 8.083333333333332
        assert checkout_detail["latest_metric"]["threshold"] == "5.5"
        assert checkout_detail["alert_timeline"][0]["generator_url"].startswith("http://localhost:3001/")
        resolved = {**shared_alert, "status": "resolved", "endsAt": "2026-12-14T10:06:00Z"}
        recovery = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "resolved", "alerts": [resolved]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert recovery.json()["incident_id"] == checkout_id
        recovered_detail = client.get(f"/api/incidents/{checkout_id}").json()
        assert recovered_detail["status"] == "open"
        assert recovered_detail["alert_state"] == "Resolved"
        assert recovered_detail["count"] == 2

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


def test_grafana_webhook_secret_generation_persistence_rotation_and_auth():
    client, SessionTesting, project, engine = _make_client()
    try:
        saved = client.put(
            "/api/integrations/grafana_mcp",
            json={
                "enabled": True,
                "config": {
                    "grafana_url": "https://shopeasy.grafana.net",
                    "auth_token": "grafana-test-token",
                },
            },
        )
        assert saved.status_code == 200
        assert saved.json()["integration"]["config"]["webhook_secret"] == "••••••"

        secret_response = client.get("/api/integrations/grafana_mcp/webhook-secret")
        assert secret_response.status_code == 200
        first_secret = secret_response.json()["webhook_secret"]
        assert first_secret.startswith("whsec_")
        assert len(first_secret) > 40

        with SessionTesting() as db:
            other_project = Project(name="another-shop", password_hash="hash")
            db.add(other_project)
            db.commit()
            db.refresh(other_project)
        current_project_override = app.dependency_overrides[get_current_project]
        app.dependency_overrides[get_current_project] = lambda: other_project
        try:
            other_save = client.put(
                "/api/integrations/grafana_mcp",
                json={"enabled": True, "config": {"grafana_url": "https://other.grafana.net"}},
            )
            assert other_save.status_code == 200
            other_secret = client.get(
                "/api/integrations/grafana_mcp/webhook-secret"
            ).json()["webhook_secret"]
        finally:
            app.dependency_overrides[get_current_project] = current_project_override
        assert not hmac.compare_digest(other_secret, first_secret)

        # An integration edit and a fresh read preserve the generated credential.
        edited = client.put(
            "/api/integrations/grafana_mcp",
            json={
                "enabled": True,
                "config": {
                    "grafana_url": "https://shopeasy.grafana.net",
                    "service": "checkout-service",
                    # Client attempts to set a new credential are ignored.
                    "webhook_secret": "client-chosen-secret",
                },
            },
        )
        assert edited.status_code == 200
        refreshed_secret = client.get(
            "/api/integrations/grafana_mcp/webhook-secret"
        ).json()["webhook_secret"]
        assert hmac.compare_digest(refreshed_secret, first_secret)
        with SessionTesting() as db:
            row = (
                db.query(ProjectIntegration)
                .filter_by(project_id=project.id, integration_type="grafana_mcp")
                .one()
            )
            assert hmac.compare_digest(row.config_json["webhook_secret"], first_secret)

        # Reveal requires the authenticated project context.
        current_project_override = app.dependency_overrides.pop(get_current_project)
        try:
            unauthorized = client.get("/api/integrations/grafana_mcp/webhook-secret")
            assert unauthorized.status_code == 403
        finally:
            app.dependency_overrides[get_current_project] = current_project_override

        no_confirmation = client.post(
            "/api/integrations/grafana_mcp/webhook-secret/rotate", json={}
        )
        assert no_confirmation.status_code == 400
        rotated = client.post(
            "/api/integrations/grafana_mcp/webhook-secret/rotate",
            json={"confirm": True},
        )
        assert rotated.status_code == 200
        second_secret = client.get(
            "/api/integrations/grafana_mcp/webhook-secret"
        ).json()["webhook_secret"]
        assert not hmac.compare_digest(second_secret, first_secret)

        payload = {"title": "Webhook authentication regression", "status": "firing"}
        rejected = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json=payload,
            headers={"X-Webhook-Secret": first_secret},
        )
        assert rejected.status_code == 401

        real_compare_digest = hmac.compare_digest
        with patch.object(
            routes_monitors.hmac, "compare_digest", wraps=real_compare_digest
        ) as compare_digest:
            accepted = client.post(
                f"/api/webhooks/grafana/{project.id}",
                json=payload,
                headers={"X-Webhook-Secret": second_secret},
            )
        assert accepted.status_code == 200
        compare_digest.assert_called_once()
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_webhook_query_secret_is_redacted_from_access_logs():
    record = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname="test",
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=("127.0.0.1", "POST", "/api/webhooks/grafana/project?secret=synthetic-secret", "1.1", 401),
        exc_info=None,
    )
    assert _RedactWebhookQuerySecret().filter(record)
    assert record.args[2].endswith("secret=%5BREDACTED%5D")


def test_webhook_without_environment_does_not_infer_prod():
    client, _, project, engine = _make_client()
    try:
        client.put(
            "/api/integrations/grafana_mcp",
            json={
                "enabled": True,
                "config": {
                    "provider": "grafana",
                    "grafana_url": "https://shopeasy.grafana.net",
                    "auth_token": "gf-tok-1",
                },
            },
        )
        webhook_secret = client.get(
            "/api/integrations/grafana_mcp/webhook-secret"
        ).json()["webhook_secret"]
        resp = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={
                "status": "firing",
                "alerts": [{
                    "status": "firing",
                    "labels": {"alertname": "Checkout latency elevated", "service": "checkout", "severity": "warning"},
                    "annotations": {"summary": "p95 > 5.5s"},
                    "startsAt": "2026-12-16T02:48:10Z",
                }],
            },
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert resp.status_code == 200
        inc = client.get(f"/api/incidents/{resp.json()['incident_id']}").json()
        assert inc["environment"] == "unknown"
    finally:
        app.dependency_overrides.clear()
        engine.dispose()
