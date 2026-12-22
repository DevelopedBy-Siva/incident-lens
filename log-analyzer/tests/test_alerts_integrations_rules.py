"""Tests for Grafana/Supabase integrations, alert webhooks, investigation rules, safety policies, and feedback."""

from __future__ import annotations

import hmac
import logging
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import routes_monitors
from app.api.routes_auth import get_current_project, get_optional_project
from app.control.models import Project, ProjectIntegration
from app.data.models import Incident, IncidentAlertEvent
from app.api.routes_monitors import _ingest_monitor_alert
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


def test_legacy_incident_with_multiple_grafana_starts_is_forked_without_rewriting_history():
    _client, SessionTesting, project, engine = _make_client()
    first_start = datetime(2026, 12, 17, 0, 51, tzinfo=timezone.utc)
    latest_start = datetime(2026, 12, 17, 6, 31, tzinfo=timezone.utc)
    received = datetime(2026, 12, 17, 6, 32, tzinfo=timezone.utc)
    new_monitor_id = "grafana-fp-checkout-error-rate"
    session = SessionTesting()
    try:
        merged = Incident(
            id="legacy-merged-alert", project_id=project.id, source="checkout", environment="prod",
            signature="alert:Checkout error rate", title="Checkout error rate",
            monitor_id="Checkout error rate", first_seen=first_start, last_seen=received,
            count=2, sample_lines=["first episode", "latest episode"], status="open",
        )
        session.add(merged)
        session.flush()
        session.add_all([
            IncidentAlertEvent(
                incident_id=merged.id, project_id=project.id, source_system="grafana",
                monitor_id=merged.monitor_id, monitor_name=merged.title, alert_state="Alert",
                triggered_at=first_start, received_at=first_start,
                normalized_json={"starts_at": first_start.isoformat(), "state": "Alert"},
            ),
            IncidentAlertEvent(
                incident_id=merged.id, project_id=project.id, source_system="grafana",
                monitor_id=merged.monitor_id, monitor_name=merged.title, alert_state="Alert",
                triggered_at=latest_start, received_at=received,
                normalized_json={"starts_at": latest_start.isoformat(), "state": "Alert"},
            ),
        ])
        session.commit()

        result = _ingest_monitor_alert(
            session, project=project, source_system="grafana", monitor_id=new_monitor_id,
            monitor_name=merged.title, alert_state="Alert", priority="high", service="checkout",
            environment="prod", detection_rule="error rate", message="latest episode repeat", tags=[],
            raw_payload={}, triggered_at=latest_start, episode_started_at=latest_start,
            monitor_id_aliases=(merged.monitor_id,),
            received_at=received, normalized_metadata={"starts_at": latest_start.isoformat(), "state": "Alert"},
        )
        fork_id = result["incident_id"]
        assert fork_id != merged.id
        fork = session.query(Incident).filter(Incident.id == fork_id).one()
        assert fork.first_seen.replace(tzinfo=timezone.utc) == latest_start
        assert fork.monitor_id == new_monitor_id
        assert fork.signature == f"alert:{new_monitor_id}"
        assert fork.count == 2
        assert fork.status == "open"
        original_events = session.query(IncidentAlertEvent).filter(IncidentAlertEvent.incident_id == merged.id).all()
        fork_events = session.query(IncidentAlertEvent).filter(IncidentAlertEvent.incident_id == fork_id).all()
        assert len(original_events) == 1
        assert len(fork_events) == 2
        assert merged.count == 1
        assert merged.first_seen.replace(tzinfo=timezone.utc) == first_start
        assert {event.triggered_at.replace(tzinfo=timezone.utc) for event in fork_events} == {latest_start}

        repeated = _ingest_monitor_alert(
            session, project=project, source_system="grafana", monitor_id=new_monitor_id,
            monitor_name=merged.title, alert_state="Alert", priority="high", service="checkout",
            environment="prod", detection_rule="error rate", message="another repeat", tags=[],
            raw_payload={}, triggered_at=latest_start, episode_started_at=latest_start,
            monitor_id_aliases=(merged.monitor_id,),
            received_at=received, normalized_metadata={"starts_at": latest_start.isoformat(), "state": "Alert"},
        )
        assert repeated["incident_id"] == fork_id
        assert session.query(Incident).filter(Incident.id == merged.id).one().first_seen.replace(tzinfo=timezone.utc) == first_start
    finally:
        session.close()
        app.dependency_overrides.clear()
        engine.dispose()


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
        assert keys == ["grafana_mcp", "supabase_mcp", "langsmith"]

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
        assert grafana_incident["source"] == "shopeasy"
        assert grafana_incident["telemetry_service"] == "shopeasy"
        assert grafana_incident["application_operation"] == "checkout"
        assert grafana_incident["alert_service_label"] == "checkout"
        assert grafana_incident["monitor_name"] == "ShopEasy checkout error rate elevated"
        assert "Checkout failure rate exceeds 5%" in grafana_incident["sample_lines"][0]
        assert grafana_incident["first_seen"].endswith("+00:00")
        assert grafana_incident["alert_timeline"][0]["condition"] == "Checkout failure rate exceeds 5%"

        # Multiple alerts in one Grafana notification are ingested separately, while
        # repeated firing notifications for the same rule continue the same incident.
        shared_alert = {
            "labels": {"alertname": "Checkout p95 elevated", "service": "checkout", "severity": "warning"},
            "fingerprint": "grafana-fingerprint-checkout-p95",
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
                "fingerprint": "grafana-fingerprint-payment-p95",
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

        # A new Grafana startsAt is a new episode, even though the prior
        # Incident remains open until a person resolves it.
        next_episode = {**shared_alert, "startsAt": "2026-12-14T10:10:00Z"}
        next_firing = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [next_episode]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert next_firing.status_code == 200
        next_incident_id = next_firing.json()["incident_id"]
        assert next_incident_id != checkout_id
        next_detail = client.get(f"/api/incidents/{next_incident_id}").json()
        assert next_detail["first_seen"].startswith("2026-12-14T10:10:00")
        assert next_detail["count"] == 1
        assert next_detail["status"] == "open"
        assert len(next_detail["alert_timeline"]) == 1
        assert next_detail["alert_timeline"][0]["fingerprint"] == "grafana-fingerprint-checkout-p95"

        next_repeat = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [next_episode]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert next_repeat.json()["incident_id"] == next_incident_id
        repeated_next_detail = client.get(f"/api/incidents/{next_incident_id}").json()
        assert repeated_next_detail["count"] == 2
        assert len(repeated_next_detail["alert_timeline"]) == 2

        # Alert recovery is recorded, but still does not resolve the incident.
        next_recovery = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "resolved", "alerts": [{**next_episode, "status": "resolved", "endsAt": "2026-12-14T10:12:00Z"}]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert next_recovery.json()["incident_id"] == next_incident_id
        recovered_next_detail = client.get(f"/api/incidents/{next_incident_id}").json()
        assert recovered_next_detail["status"] == "open"
        assert recovered_next_detail["alert_state"] == "Resolved"
        assert recovered_next_detail["count"] == 2

        # The original episode and its investigation history remain untouched.
        original_after_split = client.get(f"/api/incidents/{checkout_id}").json()
        assert original_after_split["first_seen"].startswith("2026-12-14T10:00:00")
        assert original_after_split["status"] == "open"
        assert original_after_split["count"] == 2
        assert len(original_after_split["alert_timeline"]) == 3

        inc_detail = client.get(f"/api/incidents/{inc_id}").json()
        assert inc_detail["status"] != "closed"
        assert len(inc_detail["alert_timeline"]) == 1
        assert len(inc_detail["investigations"]) == 0

        with (
            patch(
                "app.serving.investigation_queue.get_sqs_queue_url",
                return_value="https://sqs.us-east-1.amazonaws.com/123456789012/incidentlens-investigations",
            ),
            patch(
                "app.serving.investigation_queue.enqueue_investigation_message",
                return_value="sqs-msg-manual-1",
            ),
            patch(
                "app.serving.live_incident_runner._resolve_project_llm_settings",
                return_value=(True, None),
            ),
        ):
            manual_inv = client.post(f"/api/incidents/{inc_id}/investigate", json={})
        assert manual_inv.status_code == 202
        assert manual_inv.json()["status"] == "queued"
        assert manual_inv.json()["queue_message_id"] == "sqs-msg-manual-1"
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


def test_webhook_episode_lifecycle_deduplication_recovery_replay_and_new_episode():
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
        ep1_alert = {
            "status": "firing",
            "fingerprint": "fp-checkout-5xx-ep-test",
            "labels": {
                "alertname": "ShopEasy checkout 5xx spike",
                "service": "checkout",
                "severity": "critical",
                "environment": "demo",
            },
            "annotations": {"summary": "Checkout error rate > 5%"},
            "startsAt": "2026-12-17T00:51:00Z",
        }
        # 1) Initial firing -> creates incident 1
        r1 = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [ep1_alert]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert r1.status_code == 200
        inc1_id = r1.json()["incident_id"]
        assert r1.json()["created"] is True

        # 2) Repeated firing in same episode -> deduplicates into incident 1
        r2 = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [ep1_alert]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert r2.status_code == 200
        assert r2.json()["incident_id"] == inc1_id
        assert r2.json()["created"] is False

        # 3) Resolved webhook -> records Recovered, updates last_seen, keeps status open
        r3 = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={
                "status": "resolved",
                "alerts": [{**ep1_alert, "status": "resolved", "endsAt": "2026-12-17T00:56:00Z"}],
            },
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert r3.status_code == 200
        assert r3.json()["incident_id"] == inc1_id
        inc1_after_rec = client.get(f"/api/incidents/{inc1_id}").json()
        assert inc1_after_rec["status"] == "open"
        assert inc1_after_rec["alert_state"] == "Resolved"
        assert inc1_after_rec["count"] == 2
        inc1_first_seen = inc1_after_rec["first_seen"]
        inc1_last_seen = inc1_after_rec["last_seen"]

        # 4) Duplicate replay of same startsAt -> stays in incident 1, no duplicate incident
        r4 = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [ep1_alert]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert r4.status_code == 200
        assert r4.json()["incident_id"] == inc1_id
        assert r4.json()["created"] is False

        # 5) New firing after recovery (new startsAt) -> new isolated incident; incident 1 untouched
        ep2_alert = {**ep1_alert, "startsAt": "2026-12-17T06:31:00Z"}
        r5 = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [ep2_alert]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert r5.status_code == 200
        inc2_id = r5.json()["incident_id"]
        assert r5.json()["created"] is True
        assert inc2_id != inc1_id

        inc2_detail = client.get(f"/api/incidents/{inc2_id}").json()
        assert inc2_detail["first_seen"].startswith("2026-12-17T06:31:00")
        assert inc2_detail["count"] == 1
        assert inc2_detail["status"] == "open"

        # An unmatched recovery for another episode must not attach to episode 2.
        unmatched_recovery = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "resolved", "alerts": [{
                **ep1_alert,
                "status": "resolved",
                "startsAt": "2026-12-17T06:30:00Z",
                "endsAt": "2026-12-17T06:31:00Z",
            }]},
            headers={"X-Webhook-Secret": webhook_secret},
        )
        assert unmatched_recovery.status_code == 200
        assert unmatched_recovery.json()["incident_id"] is None
        assert client.get(f"/api/incidents/{inc2_id}").json()["alert_event_count"] == 1

        inc1_recheck = client.get(f"/api/incidents/{inc1_id}").json()
        assert inc1_recheck["first_seen"] == inc1_first_seen
        assert inc1_recheck["count"] == 3
        assert inc1_recheck["last_seen"] >= inc1_last_seen
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_webhook_delivery_id_dedupes_transport_retries_but_preserves_unidentified_repeats():
    client, _, project, engine = _make_client()
    try:
        client.put(
            "/api/integrations/grafana_mcp",
            json={"enabled": True, "config": {"provider": "grafana", "grafana_url": "https://grafana.test", "auth_token": "token"}},
        )
        secret = client.get("/api/integrations/grafana_mcp/webhook-secret").json()["webhook_secret"]
        alert = {
            "status": "firing",
            "fingerprint": "delivery-id-fingerprint",
            "labels": {"alertname": "Checkout errors", "service": "checkout"},
            "annotations": {"summary": "Checkout errors elevated"},
            "startsAt": "2026-12-19T10:00:00Z",
        }
        first = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"notification_id": "delivery-1", "status": "firing", "alerts": [alert]},
            headers={"X-Webhook-Secret": secret},
        ).json()
        retry = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"notification_id": "delivery-1", "status": "firing", "alerts": [alert]},
            headers={"X-Webhook-Secret": secret},
        ).json()
        assert retry["incident_id"] == first["incident_id"]
        assert retry["duplicate_delivery"] is True
        detail = client.get(f"/api/incidents/{first['incident_id']}").json()
        assert detail["alert_event_count"] == 1
        assert detail["count"] == 1

        # Without an explicit provider ID, payload similarity is not proof of a retry.
        repeat = client.post(
            f"/api/webhooks/grafana/{project.id}",
            json={"status": "firing", "alerts": [alert]},
            headers={"X-Webhook-Secret": secret},
        ).json()
        assert repeat["incident_id"] == first["incident_id"]
        assert client.get(f"/api/incidents/{first['incident_id']}").json()["alert_event_count"] == 2
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_live_runner_scopes_legacy_merged_incident_to_latest_episode_and_preserves_single_episode():
    from app.data.alert_normalization import parse_utc_timestamp
    from app.serving.live_incident_runner import run_incident_investigation_sync

    _client, SessionTesting, project, engine = _make_client()
    ep1_start = datetime(2026, 12, 17, 0, 51, tzinfo=timezone.utc)   # 5:51 PM MST
    ep1_end = datetime(2026, 12, 17, 0, 56, tzinfo=timezone.utc)     # 5:56 PM MST
    ep2_start = datetime(2026, 12, 17, 6, 31, tzinfo=timezone.utc)   # 11:31 PM MST
    ep2_end = datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc)     # 11:33 PM MST

    db = SessionTesting()
    try:
        merged = Incident(
            id="legacy-merged-9e62afc7",
            project_id=project.id,
            source="checkout",
            environment="demo",
            signature="alert:checkout-latency",
            title="Checkout latency elevated",
            priority="P1",
            monitor_id="fp-checkout-latency",
            monitor_name="Checkout latency elevated",
            first_seen=ep1_start,
            last_seen=ep2_end,
            count=2,
            status="open",
            sample_lines=["Checkout p95 exceeded threshold"],
        )
        db.add(merged)
        db.flush()
        db.add_all([
            IncidentAlertEvent(
                incident_id=merged.id,
                project_id=project.id,
                source_system="grafana",
                monitor_id="fp-checkout-latency",
                monitor_name="Checkout latency elevated",
                alert_state="Alert",
                priority="P1",
                triggered_at=ep1_start,
                received_at=ep1_start,
                normalized_json={"starts_at": ep1_start.isoformat(), "state": "Alert", "environment": "demo"},
            ),
            IncidentAlertEvent(
                incident_id=merged.id,
                project_id=project.id,
                source_system="grafana",
                monitor_id="fp-checkout-latency",
                monitor_name="Checkout latency elevated",
                alert_state="Recovered",
                priority="P1",
                triggered_at=ep1_start,
                received_at=ep1_end,
                normalized_json={"starts_at": ep1_start.isoformat(), "ends_at": ep1_end.isoformat(), "state": "Recovered", "environment": "demo"},
            ),
            IncidentAlertEvent(
                incident_id=merged.id,
                project_id=project.id,
                source_system="grafana",
                monitor_id="fp-checkout-latency",
                monitor_name="Checkout latency elevated",
                alert_state="Alert",
                priority="P1",
                triggered_at=ep2_start,
                received_at=ep2_start,
                normalized_json={"starts_at": ep2_start.isoformat(), "state": "Alert", "environment": "demo"},
            ),
            IncidentAlertEvent(
                incident_id=merged.id,
                project_id=project.id,
                source_system="grafana",
                monitor_id="fp-checkout-latency",
                monitor_name="Checkout latency elevated",
                alert_state="Recovered",
                priority="P1",
                triggered_at=ep2_start,
                received_at=ep2_end,
                normalized_json={"starts_at": ep2_start.isoformat(), "ends_at": ep2_end.isoformat(), "state": "Recovered", "environment": "demo"},
            ),
        ])
        db.commit()

        inv = run_incident_investigation_sync(
            db,
            project=project,
            incident=merged,
            workflow="deterministic",
            trigger_source="manual",
        )
        scoped_first = parse_utc_timestamp(inv.initial_incident_json["first_seen"])
        scoped_last = parse_utc_timestamp(inv.initial_incident_json["last_seen"])
        assert scoped_first is not None and scoped_last is not None
        # Must scope around the 06:31 UTC episode (5m lookback = 06:26 UTC), never spanning 6h back to 00:51 UTC
        assert scoped_first >= datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc)
        assert scoped_first <= ep2_start
        assert scoped_last == ep2_end
        assert (scoped_last - scoped_first).total_seconds() <= 600
        # Full alert history in DB must remain untouched
        assert db.query(IncidentAlertEvent).filter(IncidentAlertEvent.incident_id == merged.id).count() == 4
        assert merged.first_seen == ep1_start or merged.first_seen.replace(tzinfo=timezone.utc) == ep1_start

        # Single-episode incident preserves its exact incident window unchanged
        single = Incident(
            id="single-episode-incident",
            project_id=project.id,
            source="checkout",
            environment="demo",
            signature="alert:checkout-single",
            title="Checkout single episode",
            priority="P1",
            monitor_id="fp-single",
            monitor_name="Checkout single episode",
            first_seen=ep2_start,
            last_seen=ep2_end,
            count=1,
            status="open",
            sample_lines=["Checkout timeout"],
        )
        db.add(single)
        db.flush()
        db.add(
            IncidentAlertEvent(
                incident_id=single.id,
                project_id=project.id,
                source_system="grafana",
                monitor_id="fp-single",
                monitor_name="Checkout single episode",
                alert_state="Alert",
                priority="P1",
                triggered_at=ep2_start,
                received_at=ep2_end,
                normalized_json={"starts_at": ep2_start.isoformat(), "state": "Alert", "environment": "demo"},
            )
        )
        db.commit()

        single_inv = run_incident_investigation_sync(
            db,
            project=project,
            incident=single,
            workflow="deterministic",
            trigger_source="manual",
        )
        assert parse_utc_timestamp(single_inv.initial_incident_json["first_seen"]) == ep2_start
        assert parse_utc_timestamp(single_inv.initial_incident_json["last_seen"]) == ep2_end
    finally:
        db.close()
        app.dependency_overrides.clear()
        engine.dispose()
