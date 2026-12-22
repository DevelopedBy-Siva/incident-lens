"""Live investigation callbacks, authorization, logging, and persistence tests."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx
import pytest
from fastapi.testclient import TestClient
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes_auth import get_current_project
from app.control.models import Project, ProjectIntegration
from app.data.ingestion.grafana_connector import GrafanaConfig, GrafanaLogConnector
from app.data.ingestion.log_source import LogEnvelope
from app.data.models import Incident
from app.main import app
from app.serving.live_incident_runner import run_incident_investigation_sync
from app.serving.mcp_guardrails import ToolAuthorizationContext, authorize_tool_call
from app.serving.models import Analysis, ScenarioInvestigation
from app.shared.database import Base, get_db
from app.shared.migrations.runner import run_migrations
from app.shared.schemas import (
    DiagnosisStatus,
    ExecutionStatus,
    InvestigationReport,
    ModelInvestigationOutput,
)


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    run_migrations(engine)
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine)


def _seed_project_and_incident(
    db,
    *,
    with_grafana: bool = True,
    with_llm: bool = True,
    service: str = "checkout",
    service_config_key: str = "service_filter",
):
    project = Project(
        name="shopeasy-live",
        password_hash="hashed",
        max_daily_investigations=20,
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    if with_grafana:
        db.add(
            ProjectIntegration(
                project_id=project.id,
                integration_type="grafana_mcp",
                enabled=True,
                status="connected",
                config_json={
                    "provider": "grafana",
                    "grafana_url": "http://grafana:3000",
                    "loki_url": "http://grafana:3000/api/datasources/proxy/uid/loki",
                    "auth_token": "glsa_super_secret_token_123456",
                    "webhook_secret": "whsec_super_secret_webhook_654321",
                    service_config_key: service,
                    "tools": [],
                    "server_tool_names": [],
                },
            )
        )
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
                    "api_key": "gsk_super_secret_groq_key_987654",
                    "access_mode": "custom",
                },
            )
        )
    inc = Incident(
        id="inc-checkout-live-1",
        project_id=project.id,
        source=service,
        environment="prod",
        signature="alert:ShopEasy checkout latency elevated",
        title="ShopEasy checkout latency elevated",
        priority="P3",
        monitor_id="ShopEasy checkout latency elevated",
        monitor_name="ShopEasy checkout latency elevated",
        first_seen=datetime(2026, 12, 16, 2, 48, 10, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 16, 2, 48, 10, tzinfo=timezone.utc),
        count=3,
        sample_lines=["WARN payment outcome requires reconciliation"],
        status="open",
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return project, inc


@pytest.mark.parametrize("workflow", ["deterministic", "single_call_llm"])
def test_live_runner_passes_mcp_runtime_to_predefined_workflows(workflow):
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        project, inc = _seed_project_and_incident(db, with_grafana=True, with_llm=True)
        grafana = (
            db.query(ProjectIntegration)
            .filter_by(project_id=project.id, integration_type="grafana_mcp")
            .one()
        )
        grafana.config_json = {
            **grafana.config_json,
            "mcp_endpoint": "http://grafana-mcp:8000/mcp",
            "server_tool_names": ["query_loki_logs"],
            "authorized_mcp_tools": ["query_loki_logs"],
        }
        db.add(
            ProjectIntegration(
                project_id=project.id,
                integration_type="supabase_mcp",
                enabled=True,
                config_json={
                    "endpoint": "http://supabase-mcp:8000/mcp",
                    "incident_evidence_enabled": False,
                },
            )
        )
        db.commit()

        runtime_marker = object()
        pool = MagicMock()
        pool.__enter__.return_value = runtime_marker
        pool.__exit__.return_value = False
        captured = {}

        def fake_investigator(_provider, **kwargs):
            captured.update(kwargs)
            return InvestigationReport(
                investigation_id=kwargs["investigation_id"],
                incident_id=inc.id,
                execution_status=ExecutionStatus.COMPLETED,
                diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                severity="medium",
                disposition="NEEDS_DEV",
                confidence=0.3,
                summary="Predefined retrieval MCP wiring test.",
            )

        investigator_name = (
            "run_deterministic_investigation"
            if workflow == "deterministic"
            else "run_single_call_investigation"
        )
        with (
            patch("app.serving.live_incident_runner.MCPSessionPool", return_value=pool) as pool_factory,
            patch(
                f"app.serving.live_incident_runner.{investigator_name}",
                side_effect=fake_investigator,
            ),
        ):
            row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow=workflow
            )

        pool_factory.assert_called_once_with()
        assert pool.__enter__.called
        assert pool.__exit__.called
        assert row.status == "completed"
        assert captured["mcp_runtime"] is runtime_marker
        assert [item.id for item in captured["mcp_integrations"]] == [grafana.id]
        assert captured["auth_context"] is not None
        assert callable(captured["on_event"])
    finally:
        db.close()
        engine.dispose()


def test_direct_grafana_vs_strict_mcp_authorization():
    direct_grafana = ProjectIntegration(
        project_id="proj-1",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={
            "grafana_url": "http://grafana:3000",
            "loki_url": "http://grafana:3000/api/datasources/proxy/uid/loki",
            "auth_token": "glsa_tok",
            "tools": [],
            "server_tool_names": [],
        },
    )
    supabase_mcp = ProjectIntegration(
        project_id="proj-1",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "endpoint": "https://mcp.internal/supabase",
            "project_ref": "shopeasy-app",
            "tools": [{"name": "get_connection_stats", "available": True}],
            "server_tool_names": ["get_connection_stats"],
        },
    )
    ctx = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-1",
        workflow="investigation",
        integrations=[direct_grafana, supabase_mcp],
        allowed_services=["checkout"],
        strict_mcp_intersection=True,
    )

    # Direct Grafana authorizes implemented logs tool within service scope
    assert authorize_tool_call(
        tool_name="search_logs",
        arguments={"service": "checkout"},
        auth_context=ctx,
    ).allowed

    # Unimplemented direct Grafana tools and prohibited tools remain denied
    assert not authorize_tool_call(
        tool_name="get_metrics",
        arguments={"service": "checkout"},
        auth_context=ctx,
    ).allowed
    assert not authorize_tool_call(
        tool_name="get_traces",
        arguments={"service": "checkout"},
        auth_context=ctx,
    ).allowed
    assert not authorize_tool_call(
        tool_name="update_dashboard",
        arguments={},
        auth_context=ctx,
    ).allowed

    # Service and project isolation remain enforced
    assert not authorize_tool_call(
        tool_name="search_logs",
        arguments={"service": "payment"},
        auth_context=ctx,
    ).allowed
    assert not authorize_tool_call(
        tool_name="search_logs",
        arguments={"service": "checkout", "project_id": "proj-other"},
        auth_context=ctx,
    ).allowed

    # Strict MCP intersection remains enforced for MCP integrations
    assert authorize_tool_call(
        tool_name="get_connection_stats",
        arguments={"project_ref": "shopeasy-app"},
        auth_context=ctx,
    ).allowed
    assert not authorize_tool_call(
        tool_name="get_lock_waits",
        arguments={"project_ref": "shopeasy-app"},
        auth_context=ctx,
    ).allowed
    assert not authorize_tool_call(
        tool_name="unapproved_admin_tool",
        arguments={},
        auth_context=ctx,
    ).allowed


def test_grafana_connector_pushes_query_to_logql():
    captured_queries: list[str] = []

    def handler(request):
        captured_queries.append(request.url.params.get("query", ""))
        return httpx.Response(
            200,
            json={
                "status": "success",
                "data": {
                    "result": [
                        {
                            "stream": {"service_name": "checkout", "env": "demo"},
                            "values": [
                                [
                                    "1765853313000000000",
                                    '{"level":"warn","message":"payment outcome requires reconciliation"}',
                                ]
                            ],
                        }
                    ]
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = GrafanaConfig(
        grafana_url="http://grafana:3000",
        auth_token="glsa_tok",
        service_filter="checkout",
    )
    with GrafanaLogConnector(cfg, client=client) as conn:
        rows = conn.fetch(
            datetime(2026, 12, 16, 2, 40, tzinfo=timezone.utc),
            datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc),
            service="checkout",
            query="WARN",
        )
    assert len(rows) == 1
    assert captured_queries == [
        '{service_name="checkout"} |= "WARN"'
    ]


def test_live_runner_all_three_workflows_persist_events_evidence_and_project_llm():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        service = "billing-api"
        project, inc = _seed_project_and_incident(
            db,
            with_grafana=True,
            with_llm=True,
            service=service,
            service_config_key="service",
        )
        envelopes = [
            LogEnvelope(
                provider_id="gf-warn-1",
                timestamp=datetime(2026, 12, 16, 2, 48, 30, tzinfo=timezone.utc),
                message='{"level":"warn","message":"payment outcome requires reconciliation"}',
                source=service,
                environment="demo",
            )
        ]

        # 1. Deterministic workflow
        with patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn:
            mock_conn.return_value.__enter__.return_value.fetch.return_value = envelopes
            det_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="deterministic"
            )
        assert det_row.status == "completed"
        assert det_row.diagnosis_status == "inconclusive"
        assert det_row.started_at is not None and det_row.finished_at is not None
        assert det_row.metrics_json["latency_ms"] >= 0
        assert len(det_row.tool_events_json) > 0
        assert len(det_row.evidence_json) == 1
        assert det_row.guardrail_json is not None
        # Auth context was propagated to predefined retrieval: metrics/traces/deployments rejected
        rejected_tools = [
            ev for ev in det_row.tool_events_json
            if ev["result"]["tool_name"] in {"get_metrics", "get_traces", "get_deployments"}
        ]
        assert rejected_tools
        assert all(ev["result"]["status"] == "invalid_query" for ev in rejected_tools)

        # 2. Single-call LLM workflow using project Groq settings (unpriced model -> cost is None)
        single_out = ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.65,
            summary="Checkout logged payment reconciliation warnings; metrics and traces are unavailable.",
            root_cause=None,
            observed_facts=["[ev-gf-gf-warn-1] payment outcome requires reconciliation"],
            uncertainties=["Metrics, traces, and downstream payment logs are unavailable."],
            supporting_evidence_ids=["ev-gf-gf-warn-1"],
            recommended_remediation=["Inspect payment service latency in Grafana."],
        )

        class FakeStructured:
            def invoke(self, _messages, config=None):
                return {
                    "raw": SimpleNamespace(
                        usage_metadata={"input_tokens": 120, "output_tokens": 60, "total_tokens": 180}
                    ),
                    "parsed": single_out,
                    "parsing_error": None,
                }

        class FakeModel:
            def with_structured_output(self, _schema, include_raw=True):
                return FakeStructured()

        with (
            patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn,
            patch("app.serving.single_call_investigator.get_chat_model", return_value=FakeModel()) as mock_get_model,
        ):
            mock_conn.return_value.__enter__.return_value.fetch.return_value = envelopes
            sc_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="single_call_llm"
            )
        called_settings = mock_get_model.call_args.args[0]
        assert called_settings.provider == "groq"
        assert called_settings.model == "openai/gpt-oss-120b"
        assert sc_row.status == "completed"
        assert sc_row.diagnosis_status == "inconclusive"
        assert sc_row.metrics_json["provider"] == "groq"
        assert sc_row.metrics_json["model_name"] == "openai/gpt-oss-120b"
        assert sc_row.metrics_json["total_tokens"] == 180
        assert sc_row.metrics_json["estimated_cost_usd"] is None
        assert len(sc_row.evidence_json) == 1

        # 3. Agentic LangGraph workflow invoking search_logs and producing grounded report
        final_agent_json = ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.7,
            summary="Checkout experienced latency with payment reconciliation warnings; metrics/traces unavailable.",
            root_cause=None,
            observed_facts=["[ev-gf-gf-warn-1] Checkout logged payment outcome requires reconciliation."],
            hypotheses=["Downstream payment service delay may be triggering checkout reconciliation."],
            uncertainties=["Metrics, traces, and payment service logs are unavailable."],
            supporting_evidence_ids=["ev-gf-gf-warn-1"],
            recommended_remediation=["Inspect payment latency and reconciliation telemetry."],
        ).model_dump_json()

        tool_call_msg = AIMessage(
            content="",
            tool_calls=[
                {
                    "id": "call-loki-1",
                    "name": "search_logs",
                    "args": {
                        "service": service,
                        "time_range": {
                            "start": "2026-12-16T02:40:00Z",
                            "end": "2026-12-16T02:55:00Z",
                        },
                        "severity": ["warn"],
                    },
                }
            ],
            usage_metadata={"input_tokens": 200, "output_tokens": 40, "total_tokens": 240},
        )
        final_msg = AIMessage(
            content=final_agent_json,
            usage_metadata={"input_tokens": 350, "output_tokens": 110, "total_tokens": 460},
        )
        bound_stub = SimpleNamespace(invoke=None)
        responses = iter([tool_call_msg, final_msg])
        bound_calls = []

        def fake_invoke(messages, config=None):
            bound_calls.append(messages)
            return next(responses)

        bound_stub.invoke = fake_invoke
        bound_tool_names = []

        class FakeAgentModel:
            def bind_tools(self, tools):
                bound_tool_names.append([t.name for t in tools])
                return bound_stub

            def invoke(self, _messages, config=None):
                return final_msg

        with (
            patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn,
            patch("app.serving.agentic_investigator.get_chat_model", return_value=FakeAgentModel()) as mock_agent_llm,
        ):
            mock_conn.return_value.__enter__.return_value.fetch.return_value = envelopes
            ag_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="agentic"
            )
        assert mock_agent_llm.call_args.args[0].provider == "groq"
        assert mock_agent_llm.call_args.args[0].model == "openai/gpt-oss-120b"
        assert bound_tool_names[0] == ["search_logs"]
        assert ag_row.status == "completed"
        assert ag_row.diagnosis_status == "inconclusive"
        assert ag_row.metrics_json["provider"] == "groq"
        assert ag_row.metrics_json["model_name"] == "openai/gpt-oss-120b"
        assert ag_row.metrics_json["total_tokens"] == 700
        assert ag_row.metrics_json["estimated_cost_usd"] is None
        assert ag_row.metrics_json["latency_ms"] > 0
        assert len(ag_row.tool_events_json) == 9  # Step 0 baseline dossier (8) + 1 targeted search_logs follow-up
        assert any(
            ev["request"]["tool_name"] == "search_logs" and ev["result"]["status"] == "ok"
            for ev in ag_row.tool_events_json
        )
        assert len(ag_row.evidence_json) == 1
        assert ag_row.evidence_json[0]["evidence_id"] == "ev-gf-gf-warn-1"
        # Inconclusive diagnoses are capped at confidence 0.50, below the
        # side-effect policy threshold, so requested actions stay blocked.
        assert ag_row.guardrail_json["allowed"] is False
        assert "low_confidence" in ag_row.guardrail_json["tags"]
        assert ag_row.report_json["supporting_evidence_ids"] == ["ev-gf-gf-warn-1"]
        # Ensure steps have unique monotonic step_index and include model & tool stages
        stages = [s["stage"] for s in ag_row.steps_json]
        assert "initialize_state" in stages
        assert "model_invocation" in stages
        assert "tool_execution" in stages
        assert "report_validation" in stages
        assert [s["step_index"] for s in ag_row.steps_json] == list(range(1, len(ag_row.steps_json) + 1))
        # Workflow execution status lives on the investigation row; live telemetry
        # execution does not overwrite the incident lifecycle state.
        assert inc.status == "open"
        assert db.query(Analysis).filter(Analysis.incident_id == inc.id).count() >= 1
    finally:
        db.close()
        engine.dispose()


def test_live_runner_logs_sanitized_exception_and_persists_failed_metrics(caplog):
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        project, inc = _seed_project_and_incident(db, with_grafana=True, with_llm=True)

        with (
            patch(
                "app.serving.live_incident_runner.run_agentic_investigation",
                side_effect=RuntimeError(
                    "upstream error with token glsa_super_secret_token_123456 and key gsk_super_secret_groq_key_987654"
                ),
            ),
            caplog.at_level(logging.ERROR, logger="app.serving.live_incident_runner"),
        ):
            failed_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="agentic"
            )

        assert failed_row.status == "failed"
        assert failed_row.diagnosis_status == "inconclusive"
        assert failed_row.started_at is not None
        assert failed_row.finished_at is not None
        assert failed_row.metrics_json["latency_ms"] >= 0
        assert failed_row.metrics_json["provider"] == "groq"
        assert failed_row.metrics_json["model_name"] == "openai/gpt-oss-120b"
        assert failed_row.metrics_json["estimated_cost_usd"] is None
        assert "glsa_super_secret_token_123456" not in failed_row.error_message
        assert "gsk_super_secret_groq_key_987654" not in failed_row.error_message
        assert "[REDACTED" in failed_row.error_message
        assert inc.status == "open"
        assert db.query(Analysis).filter(Analysis.incident_id == inc.id).count() == 0

        log_text = "\n".join(rec.getMessage() for rec in caplog.records)
        assert failed_row.id in log_text
        assert inc.id in log_text
        assert project.id in log_text
        assert "RuntimeError" in log_text
        assert "glsa_super_secret_token_123456" not in log_text
        assert "gsk_super_secret_groq_key_987654" not in log_text
    finally:
        db.close()
        engine.dispose()


def test_live_runner_handles_llm_provider_failure_cleanly(caplog):
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        project, inc = _seed_project_and_incident(db, with_grafana=False, with_llm=True)

        class BrokenBound:
            def invoke(self, _messages, config=None):
                raise ConnectionError("Groq upstream 503 with key gsk_super_secret_groq_key_987654")

        class BrokenModel:
            def bind_tools(self, _tools):
                return BrokenBound()

        with (
            patch("app.serving.agentic_investigator.get_chat_model", return_value=BrokenModel()),
            caplog.at_level(logging.ERROR, logger="app.serving.live_incident_runner"),
        ):
            row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="agentic"
            )

        assert row.status == "failed"
        assert row.diagnosis_status == "inconclusive"
        assert row.error_message is not None
        assert "gsk_super_secret_groq_key_987654" not in row.error_message
        assert row.metrics_json["provider"] == "groq"
        assert row.metrics_json["model_name"] == "openai/gpt-oss-120b"
        assert row.metrics_json["latency_ms"] >= 0
        assert inc.status == "open"
        assert any("LIVE_INVESTIGATION_TERMINATED" in r.getMessage() for r in caplog.records)
    finally:
        db.close()
        engine.dispose()


def test_live_endpoint_without_integrations_falls_back_to_alert_snapshot():
    engine, SessionTesting = _make_test_db()

    def _override_db():
        s = SessionTesting()
        try:
            yield s
        finally:
            s.close()

    db = SessionTesting()
    project, inc = _seed_project_and_incident(db, with_grafana=False, with_llm=False)
    project_proxy = SimpleNamespace(
        id=project.id,
        name=project.name,
        max_daily_investigations=project.max_daily_investigations,
    )
    db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_project] = lambda: project_proxy
    try:
        client = TestClient(app)
        with (
            patch("app.serving.live_incident_runner.has_llm_credentials", return_value=False),
            patch(
                "app.serving.investigation_queue.get_sqs_queue_url",
                return_value="https://sqs.us-east-1.amazonaws.com/123456789012/incidentlens-investigations",
            ),
            patch(
                "app.serving.investigation_queue.enqueue_investigation_message",
                return_value="sqs-msg-det-1",
            ) as mock_enqueue,
        ):
            res_det = client.post(
                f"/api/incidents/{inc.id}/investigate",
                json={"workflow": "deterministic"},
            )
            res_ai = client.post(
                f"/api/incidents/{inc.id}/investigate",
                json={"workflow": "agentic"},
            )
        assert res_det.status_code == 202
        body = res_det.json()
        assert body["status"] == "queued"
        assert body["queue_message_id"] == "sqs-msg-det-1"
        mock_enqueue.assert_called_once()
        inv_id = body["investigation_id"]
        with SessionTesting() as check_db:
            persisted = (
                check_db.query(ScenarioInvestigation)
                .filter(ScenarioInvestigation.id == inv_id)
                .one()
            )
            assert persisted.telemetry_source == "alert_snapshot"
            assert persisted.workflow == "deterministic"
            assert persisted.status == "queued"
            assert len(persisted.steps_json) == 1

        assert res_ai.status_code == 202
        ai_body = res_ai.json()
        assert ai_body["status"] == "failed"
        assert ai_body["queue_message_id"] is None
        with SessionTesting() as check_db:
            ai_row = (
                check_db.query(ScenarioInvestigation)
                .filter(ScenarioInvestigation.id == ai_body["investigation_id"])
                .one()
            )
            assert ai_row.workflow == "agentic"
            assert "not configured" in (ai_row.error_message or "").lower()
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_model_investigation_output_schema_sets_additional_properties_false_on_structured_remediation():
    schema = ModelInvestigationOutput.model_json_schema()
    step_def = schema["$defs"]["StructuredRemediationStep"]
    assert step_def["additionalProperties"] is False


def test_agentic_uses_base_chat_model_prompt_json_without_tool_binding():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        project, inc = _seed_project_and_incident(db, with_grafana=False, with_llm=True)
        final_json = ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.6,
            summary="Returned a valid report through direct prompt-based JSON.",
            root_cause=None,
            observed_facts=["[E001] WARN payment outcome requires reconciliation"],
            uncertainties=["Metrics and traces are unavailable."],
            supporting_evidence_ids=["E001"],
            recommended_remediation=["Inspect payment service latency."],
        ).model_dump_json()

        class PromptJsonModel(BaseChatModel):
            direct_calls: int = 0
            prompts: list[str] = []

            @property
            def _llm_type(self) -> str:
                return "prompt_json_test_model"

            def bind_tools(self, _tools, **_kwargs):
                raise AssertionError("BaseChatModel must use prompt-based JSON without bind_tools")

            def _generate(self, messages, stop=None, run_manager=None, **_kwargs):
                self.direct_calls += 1
                self.prompts.append("\n".join(str(message.content) for message in messages))
                return ChatResult(
                    generations=[
                        ChatGeneration(
                            message=AIMessage(
                                content=final_json,
                                usage_metadata={
                                    "input_tokens": 100,
                                    "output_tokens": 50,
                                    "total_tokens": 150,
                                },
                            )
                        )
                    ]
                )

        fake_model = PromptJsonModel()
        with patch("app.serving.agentic_investigator.get_chat_model", return_value=fake_model):
            row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="agentic"
            )
        assert row.status == "completed"
        assert row.diagnosis_status == "inconclusive"
        assert fake_model.direct_calls >= 1
        assert row.metrics_json["model_calls"] == fake_model.direct_calls
        assert row.metrics_json["total_tokens"] == fake_model.direct_calls * 150
        assert "Respond with ONE JSON object" in fake_model.prompts[0]
    finally:
        db.close()
        engine.dispose()


def test_get_chat_model_sets_low_reasoning_effort_for_groq_gpt_oss():
    from app.shared.llm import LLMSettings, get_chat_model

    captured_calls = []

    def fake_init_chat_model(**kwargs):
        captured_calls.append(kwargs)
        return MagicMock()

    with patch("app.shared.llm.init_chat_model", side_effect=fake_init_chat_model):
        get_chat_model(
            LLMSettings(provider="groq", model="openai/gpt-oss-120b", api_key="test-key")
        )
        get_chat_model(
            LLMSettings(provider="openai", model="gpt-4o-mini", api_key="test-key")
        )

    assert len(captured_calls) == 2
    assert captured_calls[0]["model_kwargs"] == {"reasoning_effort": "low"}
    assert "model_kwargs" not in captured_calls[1]


def test_investigation_serializer_exposes_direct_api_transport_and_budgets():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        project, inc = _seed_project_and_incident(db, with_grafana=True, with_llm=True)
        det_row = run_incident_investigation_sync(
            db, project=project, incident=inc, workflow="deterministic"
        )
        from app.api.routes_investigations import _serialize_investigation

        payload = _serialize_investigation(det_row, authorized=True, db=db)
        assert payload["integration_transports"]["grafana_mcp"] == {
            "label": "Grafana / Loki",
            "transport": "direct_api",
        }
        assert payload["execution_budgets"] == {"max_model_calls": 0}
        assert payload["confidence_threshold"] == 0.55
    finally:
        db.close()
        engine.dispose()


def test_invoke_with_tpm_backoff_retries_once_on_rate_limit():
    from time import perf_counter
    from app.shared.llm import invoke_with_tpm_backoff

    calls = 0

    class FakeRunnable:
        def invoke(self, _messages, config=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("Error code: 429 - Rate limit reached. Please try again in 0.1s.")
            if calls == 2:
                raise RuntimeError("Error code: 429 - Rate limit reached. Please try again in 0.2s.")
            return "ok"

    with patch("app.shared.llm.time.sleep") as mock_sleep:
        result = invoke_with_tpm_backoff(
            FakeRunnable(),
            [],
            config={},
            timeout_seconds=30.0,
            started_at_monotonic=perf_counter(),
        )

    assert result == "ok"
    assert calls == 3
    assert mock_sleep.call_count == 2
    assert mock_sleep.call_args_list[0].args[0] == pytest.approx(0.6)
    assert mock_sleep.call_args_list[1].args[0] == pytest.approx(0.7)
