"""Tests for SQS-backed investigation queueing and AWS Lambda/DLQ workers."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes_auth import get_current_project
from app.control.models import Project, ProjectIntegration
from app.data.models import Incident
from app.main import app
from app.serving.investigation_queue import (
    QueueNotConfiguredError,
    QueuePublishError,
    enqueue_investigation_message,
    get_sqs_queue_url,
    queue_status,
)
from app.serving.lambda_handler import dlq_handler, handler
from app.serving.models import Analysis, ScenarioInvestigation
from app.serving.scenario_runner import mark_interrupted_investigations
from app.shared.database import Base, get_db
from app.shared.migrations.runner import run_migrations
from app.shared.schemas import DiagnosisStatus, ExecutionStatus, InvestigationReport


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    run_migrations(engine)
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _seed(db, *, with_llm: bool = True):
    project = Project(
        name="sqs-test-proj",
        password_hash="hashed",
        max_daily_investigations=20,
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    if with_llm:
        db.add(
            ProjectIntegration(
                project_id=project.id,
                integration_type="llm_provider",
                enabled=True,
                status="connected",
                config_json={
                    "provider": "groq",
                    "model": "openai/gpt-oss-120b",
                    "api_key": "gsk_test_secret_123456",
                    "access_mode": "custom",
                },
            )
        )

    incident = Incident(
        id="inc-sqs-1",
        project_id=project.id,
        source="checkout",
        environment="prod",
        signature="alert:Checkout latency elevated",
        title="Checkout latency elevated",
        priority="P2",
        monitor_id="mon-1",
        monitor_name="Checkout latency elevated",
        first_seen=datetime(2026, 12, 21, 10, 0, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 21, 10, 5, 0, tzinfo=timezone.utc),
        count=3,
        sample_lines=["ERROR timeout calling payment service"],
        status="open",
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return project, incident


def test_sqs_queue_requires_url_and_reports_status(monkeypatch):
    monkeypatch.delenv("SQS_QUEUE_URL", raising=False)
    monkeypatch.delenv("SQS_DLQ_URL", raising=False)

    with pytest.raises(QueueNotConfiguredError):
        get_sqs_queue_url()

    status = queue_status()
    assert status["provider"] == "aws_sqs"
    assert status["configured"] is False
    assert status["dlq_configured"] is False

    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/111/inv-queue")
    monkeypatch.setenv("SQS_DLQ_URL", "https://sqs.us-east-1.amazonaws.com/111/inv-dlq")
    assert get_sqs_queue_url() == "https://sqs.us-east-1.amazonaws.com/111/inv-queue"
    status = queue_status()
    assert status["configured"] is True
    assert status["dlq_configured"] is True


def test_enqueue_investigation_message_standard_and_fifo(monkeypatch):
    fake_client = MagicMock()
    fake_client.send_message.return_value = {"MessageId": "msg-abc-123"}

    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/111/inv-queue")
    msg_id = enqueue_investigation_message(
        investigation_id="inv-1",
        incident_id="inc-1",
        project_id="proj-1",
        workflow="agentic",
        client=fake_client,
    )
    assert msg_id == "msg-abc-123"
    kwargs = fake_client.send_message.call_args.kwargs
    assert "MessageGroupId" not in kwargs
    body = json.loads(kwargs["MessageBody"])
    assert body["investigation_id"] == "inv-1"
    assert body["incident_id"] == "inc-1"
    assert body["project_id"] == "proj-1"
    assert body["workflow"] == "agentic"

    fake_client.send_message.reset_mock()
    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/111/inv-queue.fifo")
    enqueue_investigation_message(
        investigation_id="inv-2",
        incident_id="inc-1",
        project_id="proj-1",
        workflow="agentic",
        client=fake_client,
    )
    fifo_kwargs = fake_client.send_message.call_args.kwargs
    assert fifo_kwargs["MessageGroupId"] == "proj-1:inc-1"
    assert fifo_kwargs["MessageDeduplicationId"] == "inv-2"


def test_enqueue_investigation_message_failure_raises_publish_error(monkeypatch):
    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/111/inv-queue")
    fake_client = MagicMock()
    fake_client.send_message.side_effect = RuntimeError("network error")
    with pytest.raises(QueuePublishError):
        enqueue_investigation_message(
            investigation_id="inv-1",
            incident_id="inc-1",
            project_id="proj-1",
            workflow="agentic",
            client=fake_client,
        )

    fake_client.send_message.side_effect = None
    fake_client.send_message.return_value = {}
    with pytest.raises(QueuePublishError):
        enqueue_investigation_message(
            investigation_id="inv-1",
            incident_id="inc-1",
            project_id="proj-1",
            workflow="agentic",
            client=fake_client,
        )


def test_api_returns_503_when_sqs_not_configured(monkeypatch):
    monkeypatch.delenv("SQS_QUEUE_URL", raising=False)
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project, inc = _seed(db)
    project_proxy = SimpleNamespace(id=project.id, name=project.name, max_daily_investigations=20)
    db.close()

    def _override_db():
        s = SessionTesting()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_project] = lambda: project_proxy
    try:
        client = TestClient(app)
        res = client.post(f"/api/incidents/{inc.id}/investigate", json={"workflow": "agentic"})
        assert res.status_code == 503
        assert "SQS_QUEUE_URL" in res.json()["detail"]
        with SessionTesting() as check_db:
            assert check_db.query(ScenarioInvestigation).count() == 0
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_api_enqueues_once_deduplicates_and_handles_publish_failure(monkeypatch):
    monkeypatch.setenv("SQS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/111/inv-queue")
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project, inc = _seed(db)
    project_proxy = SimpleNamespace(id=project.id, name=project.name, max_daily_investigations=20)
    db.close()

    def _override_db():
        s = SessionTesting()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_project] = lambda: project_proxy
    try:
        client = TestClient(app)
        with patch(
            "app.serving.investigation_queue.enqueue_investigation_message",
            return_value="sqs-msg-1",
        ) as mock_enqueue:
            first = client.post(f"/api/incidents/{inc.id}/investigate", json={"workflow": "agentic"})
            second = client.post(f"/api/incidents/{inc.id}/investigate", json={"workflow": "agentic"})

        assert first.status_code == 202
        assert first.json()["status"] == "queued"
        assert first.json()["queue_message_id"] == "sqs-msg-1"
        assert second.status_code == 202
        assert second.json()["investigation_id"] == first.json()["investigation_id"]
        assert second.json()["queue_message_id"] is None
        mock_enqueue.assert_called_once()

        # Mark first row completed so a new submission attempts to enqueue and hits publish failure.
        with SessionTesting() as check_db:
            row = check_db.query(ScenarioInvestigation).filter_by(id=first.json()["investigation_id"]).one()
            row.status = "completed"
            check_db.commit()

        with patch(
            "app.serving.investigation_queue.enqueue_investigation_message",
            side_effect=QueuePublishError("SQS unavailable"),
        ):
            failed = client.post(f"/api/incidents/{inc.id}/investigate", json={"workflow": "agentic"})
        assert failed.status_code == 503
        with SessionTesting() as check_db:
            rows = check_db.query(ScenarioInvestigation).order_by(ScenarioInvestigation.created_at.desc()).all()
            assert len(rows) == 2
            assert rows[0].status == "failed"
            assert "SQS unavailable" in (rows[0].error_message or "")
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_lambda_handler_executes_idempotently_and_reports_batch_failures():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project, inc = _seed(db, with_llm=False)
    row = ScenarioInvestigation(
        id="inv-lambda-1",
        project_id=project.id,
        incident_id=inc.id,
        display_id="INV-001",
        scenario_id="mon-1",
        telemetry_source="alert_snapshot",
        workflow="deterministic",
        status="queued",
        initial_incident_json={
            "incident_id": inc.id,
            "project_id": project.id,
            "source": inc.source,
            "environment": "prod",
            "metadata": {"trigger_source": "manual"},
        },
        steps_json=[{"step_index": 1, "stage": "queued", "status": "queued", "title": "Queued"}],
        tool_events_json=[],
        evidence_json=[],
    )
    db.add(row)
    db.commit()
    incident_id = inc.id
    db.close()

    def _fake_det(_provider, **kwargs):
        return InvestigationReport(
            investigation_id=kwargs["investigation_id"],
            incident_id=incident_id,
            execution_status=ExecutionStatus.COMPLETED,
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.75,
            summary="Payment timeout caused checkout latency.",
            root_cause="Payment service timeout",
        )

    event = {
        "Records": [
            {
                "messageId": "m-good",
                "attributes": {"ApproximateReceiveCount": "1"},
                "body": json.dumps({"investigation_id": "inv-lambda-1"}),
            },
            {
                "messageId": "m-bad",
                "attributes": {"ApproximateReceiveCount": "1"},
                "body": "not-json{{{",
            },
        ]
    }
    with (
        patch("app.serving.lambda_handler.SessionLocal", SessionTesting),
        patch("app.serving.live_incident_runner.run_deterministic_investigation", side_effect=_fake_det) as mock_run,
    ):
        result = handler(event)
        assert result == {"batchItemFailures": [{"itemIdentifier": "m-bad"}]}
        assert mock_run.call_count == 1

        # Redelivery of an already-completed investigation is a no-op.
        redeliver = handler({"Records": [event["Records"][0]]})
        assert redeliver == {"batchItemFailures": []}
        assert mock_run.call_count == 1

    with SessionTesting() as check_db:
        persisted = check_db.query(ScenarioInvestigation).filter_by(id="inv-lambda-1").one()
        assert persisted.status == "completed"
        assert persisted.diagnosis_status == "likely"
        assert persisted.report_json["root_cause"] == "Payment service timeout"
        assert check_db.query(Analysis).filter_by(incident_id=incident_id).count() == 1
        assert check_db.query(Incident).filter_by(id=incident_id).one().status == "open"
    engine.dispose()


def test_dlq_handler_marks_active_row_failed_and_skips_completed():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project, inc = _seed(db, with_llm=False)
    db.add_all(
        [
            ScenarioInvestigation(
                id="inv-dlq-active",
                project_id=project.id,
                incident_id=inc.id,
                scenario_id="mon-1",
                telemetry_source="alert_snapshot",
                workflow="agentic",
                status="running",
                initial_incident_json={"incident_id": inc.id, "source": "checkout"},
                steps_json=[],
                tool_events_json=[],
                evidence_json=[],
            ),
            ScenarioInvestigation(
                id="inv-dlq-done",
                project_id=project.id,
                incident_id=inc.id,
                scenario_id="mon-1",
                telemetry_source="alert_snapshot",
                workflow="agentic",
                status="completed",
                initial_incident_json={"incident_id": inc.id, "source": "checkout"},
                steps_json=[],
                tool_events_json=[],
                evidence_json=[],
            ),
        ]
    )
    db.commit()
    db.close()

    event = {
        "Records": [
            {
                "messageId": "dlq-1",
                "attributes": {"ApproximateReceiveCount": "3"},
                "body": json.dumps({"investigation_id": "inv-dlq-active"}),
            },
            {
                "messageId": "dlq-2",
                "attributes": {"ApproximateReceiveCount": "3"},
                "body": json.dumps({"investigation_id": "inv-dlq-done"}),
            },
        ]
    }
    with patch("app.serving.lambda_handler.SessionLocal", SessionTesting):
        res = dlq_handler(event)
    assert res == {"processed": 2, "failed": 0}

    with SessionTesting() as check_db:
        active = check_db.query(ScenarioInvestigation).filter_by(id="inv-dlq-active").one()
        done = check_db.query(ScenarioInvestigation).filter_by(id="inv-dlq-done").one()
        assert active.status == "failed"
        assert "dead-letter queue" in (active.error_message or "").lower()
        assert active.steps_json[-1]["stage"] == "dlq_failed"
        assert done.status == "completed"
    engine.dispose()


def test_mark_interrupted_skips_sqs_lambda_investigations():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        db.add_all(
            [
                ScenarioInvestigation(
                    id="inv-local",
                    scenario_id="ecom-inc-01",
                    telemetry_source="fixture_replay",
                    workflow="deterministic",
                    status="running",
                    initial_incident_json={"incident_id": "inc-1", "source": "checkout"},
                    steps_json=[],
                    tool_events_json=[],
                    evidence_json=[],
                ),
                ScenarioInvestigation(
                    id="inv-sqs-queued",
                    scenario_id="mon-1",
                    telemetry_source="grafana_mcp",
                    workflow="agentic",
                    status="queued",
                    initial_incident_json={"incident_id": "inc-1", "source": "checkout"},
                    steps_json=[],
                    tool_events_json=[],
                    evidence_json=[],
                ),
                ScenarioInvestigation(
                    id="inv-sqs-running",
                    scenario_id="mon-2",
                    telemetry_source="alert_snapshot",
                    workflow="agentic",
                    status="running",
                    initial_incident_json={"incident_id": "inc-2", "source": "checkout"},
                    steps_json=[],
                    tool_events_json=[],
                    evidence_json=[],
                ),
            ]
        )
        db.commit()

        marked = mark_interrupted_investigations(db)
        assert marked == 1
        assert db.query(ScenarioInvestigation).filter_by(id="inv-local").one().status == "interrupted"
        assert db.query(ScenarioInvestigation).filter_by(id="inv-sqs-queued").one().status == "queued"
        assert db.query(ScenarioInvestigation).filter_by(id="inv-sqs-running").one().status == "running"
    finally:
        db.close()
        engine.dispose()
