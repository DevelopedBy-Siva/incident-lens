"""Multi-provider LLM configuration and interaction tests."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import tool
from pydantic import SecretStr
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.routes_auth import get_current_project, get_optional_project
from app.control.models import Project, ProjectIntegration
from app.data.ingestion.log_source import LogEnvelope
from app.data.models import Incident
from app.main import app
from app.serving.live_incident_runner import run_incident_investigation_sync
from app.serving.models import ScenarioInvestigation
from app.shared.database import Base, get_db
from app.shared.gemini_interactions import GeminiInteractionsChatModel
from app.shared.llm import (
    DEFAULT_NVIDIA_MODEL,
    LLMSettings,
    extract_token_usage,
    get_chat_model,
    has_llm_credentials,
    invoke_with_backoff,
    normalize_llm_error,
    normalize_project_llm_provider,
    default_model_for_provider,
    extract_project_llm_providers,
)
from app.shared.pricing import estimate_model_cost_usd
from app.shared.schemas import DiagnosisStatus, ModelInvestigationOutput


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine)


def _seed_project_and_incident(
    db, *, service: str = "checkout", service_config_key: str = "service_filter"
):
    project = Project(name="multi-llm-proj", password_hash="hash")
    db.add(project)
    db.commit()
    db.refresh(project)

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
                "auth_token": "glsa_test_token_123456",
                service_config_key: service,
            },
        )
    )
    inc = Incident(
        project_id=project.id,
        source=service,
        environment="prod",
        signature="checkout_latency_spike",
        count=3,
        first_seen=datetime(2026, 12, 16, 2, 45, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 16, 2, 48, 0, tzinfo=timezone.utc),
        sample_lines=["WARNING payment outcome requires reconciliation"],
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return project, inc


def test_multi_provider_settings_persistence_switching_and_isolation():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project = Project(name="provider-switch-proj", password_hash="hash")
    db.add(project)
    db.commit()
    db.refresh(project)

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_project] = lambda: project
    app.dependency_overrides[get_optional_project] = lambda: project
    client = TestClient(app)

    try:
        # Reject unsupported provider
        bad = client.put(
            "/api/auth/settings",
            json={"llm_provider": "openai", "llm_model": "gpt-4o-mini"},
        )
        assert bad.status_code == 422

        # Save Groq credentials first
        r1 = client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "groq",
                "llm_model": "openai/gpt-oss-120b",
                "llm_api_key": "gsk_live_secret_alpha_12345",
            },
        )
        assert r1.status_code == 200
        p1 = r1.json()["project"]
        assert p1["llm_provider"] == "groq"
        assert p1["llm_model"] == "openai/gpt-oss-120b"
        assert p1["llm_api_key_configured"] is True
        assert p1["llm_api_key"] == "••••••"
        assert "gsk_live_secret_alpha_12345" not in r1.text

        # Switch to Gemini WITHOUT providing a Gemini key yet -> must NOT reuse Groq key
        r2 = client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "gemini",
                "llm_model": "gemini-4-hydrogen",
            },
        )
        assert r2.status_code == 200
        p2 = r2.json()["project"]
        assert p2["llm_provider"] == "gemini"
        assert p2["llm_model"] == "gemini-4-hydrogen"
        assert p2["llm_api_key_configured"] is False
        assert p2["llm_api_key"] is None
        assert p2["llm_providers"]["groq"]["api_key_configured"] is True
        assert p2["llm_providers"]["gemini"]["api_key_configured"] is False

        # Save Gemini key
        r3 = client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "gemini",
                "llm_model": "gemini-4-hydrogen",
                "llm_api_key": "AIza_gemini_secret_beta_67890",
            },
        )
        assert r3.status_code == 200
        p3 = r3.json()["project"]
        assert p3["llm_provider"] == "gemini"
        assert p3["llm_api_key_configured"] is True
        assert "AIza_gemini_secret_beta_67890" not in r3.text
        assert p3["llm_providers"]["groq"]["api_key_configured"] is True
        assert p3["llm_providers"]["gemini"]["api_key_configured"] is True

        # Switch back to Groq without re-entering key -> Groq key remains intact
        r4 = client.put(
            "/api/auth/settings",
            json={"llm_provider": "groq"},
        )
        assert r4.status_code == 200
        p4 = r4.json()["project"]
        assert p4["llm_provider"] == "groq"
        assert p4["llm_model"] == "openai/gpt-oss-120b"
        assert p4["llm_api_key_configured"] is True
        assert p4["llm_providers"]["gemini"]["api_key_configured"] is True

        # Add NVIDIA and confirm switching providers retains each independent entry.
        r5 = client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "nvidia",
                "llm_model": DEFAULT_NVIDIA_MODEL,
                "llm_api_key": "nvapi_nvidia_secret_12345",
            },
        )
        assert r5.status_code == 200
        p5 = r5.json()["project"]
        assert p5["llm_provider"] == "nvidia"
        assert p5["llm_model"] == DEFAULT_NVIDIA_MODEL
        assert p5["llm_api_key_configured"] is True
        assert "nvapi_nvidia_secret_12345" not in r5.text
        assert all(
            p5["llm_providers"][provider]["api_key_configured"]
            for provider in ("groq", "gemini", "nvidia")
        )

        r6 = client.put("/api/auth/settings", json={"llm_provider": "gemini"})
        assert r6.status_code == 200
        p6 = r6.json()["project"]
        assert p6["llm_provider"] == "gemini"
        assert p6["llm_providers"]["nvidia"]["model"] == DEFAULT_NVIDIA_MODEL
        assert all(
            p6["llm_providers"][provider]["api_key_configured"]
            for provider in ("groq", "gemini", "nvidia")
        )
    finally:
        app.dependency_overrides.clear()
        db.close()
        engine.dispose()


def test_connection_test_endpoint_uses_unsaved_or_stored_provider_key_without_saving():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project = Project(name="conn-test-proj", password_hash="hash")
    db.add(project)
    db.commit()
    db.refresh(project)
    db.add(
        ProjectIntegration(
            project_id=project.id,
            integration_type="llm_provider",
            enabled=True,
            status="connected",
            config_json={
                "provider": "groq",
                "model": "openai/gpt-oss-120b",
                "api_key": "gsk_stored_only_key_123456",
            },
        )
    )
    db.commit()

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_project] = lambda: project
    app.dependency_overrides[get_optional_project] = lambda: project
    client = TestClient(app)

    try:
        # Testing Gemini with blank key must fail cleanly instead of reusing Groq's stored key
        missing = client.post(
            "/api/auth/settings/llm/test",
            json={"llm_provider": "gemini", "llm_model": "gemini-4-hydrogen"},
        )
        assert missing.status_code == 400
        assert "Google Gemini" in missing.json()["detail"]
        with patch.dict(os.environ, {"NVIDIA_API_KEY": ""}):
            nvidia_missing = client.post(
                "/api/auth/settings/llm/test",
                json={"llm_provider": "nvidia", "llm_model": DEFAULT_NVIDIA_MODEL},
            )
        assert nvidia_missing.status_code == 400
        assert "NVIDIA" in nvidia_missing.json()["detail"]

        # Testing unsaved Gemini key performs inference without altering DB active provider
        captured = {}

        def fake_test_conn(settings, **_kwargs):
            captured["provider"] = settings.provider
            captured["model"] = settings.model
            captured["api_key"] = settings.api_key
            return {
                "ok": True,
                "provider": settings.provider,
                "model": settings.model,
                "latency_ms": 42.5,
                "message": "Connected to Google Gemini (gemini-4-hydrogen).",
                "usage": {"input_tokens": 5, "output_tokens": 2, "total_tokens": 7},
            }

        with patch("app.api.routes_auth.test_llm_connection", side_effect=fake_test_conn):
            ok = client.post(
                "/api/auth/settings/llm/test",
                json={
                    "llm_provider": "gemini",
                    "llm_model": "gemini-4-hydrogen",
                    "llm_api_key": "AIza_unsaved_test_key_99999",
                },
            )
        assert ok.status_code == 200
        assert ok.json()["ok"] is True
        assert captured == {
            "provider": "gemini",
            "model": "gemini-4-hydrogen",
            "api_key": "AIza_unsaved_test_key_99999",
        }
        # Stored provider remained groq because test did not save
        me = client.get("/api/auth/me").json()
        assert me["llm_provider"] == "groq"

        # Testing provider failure redacts secret cleanly
        with patch(
            "app.api.routes_auth.test_llm_connection",
            side_effect=RuntimeError("401 Unauthorized for key AIza_unsaved_secret_key_777"),
        ):
            failed = client.post(
                "/api/auth/settings/llm/test",
                json={
                    "llm_provider": "gemini",
                    "llm_model": "gemini-4-hydrogen",
                    "llm_api_key": "AIza_unsaved_secret_key_777",
                },
            )
        assert failed.status_code == 400
        assert "AIza_unsaved_secret_key_777" not in failed.text
        assert "authentication failed" in failed.json()["detail"].lower()

        captured.clear()
        with patch("app.api.routes_auth.test_llm_connection", side_effect=fake_test_conn):
            nvidia_ok = client.post(
                "/api/auth/settings/llm/test",
                json={
                    "llm_provider": "nvidia",
                    "llm_model": DEFAULT_NVIDIA_MODEL,
                    "llm_api_key": "nvapi_unsaved_test_key_12345",
                },
            )
        assert nvidia_ok.status_code == 200
        assert captured == {
            "provider": "nvidia",
            "model": DEFAULT_NVIDIA_MODEL,
            "api_key": "nvapi_unsaved_test_key_12345",
        }
        assert client.get("/api/auth/me").json()["llm_provider"] == "groq"
    finally:
        app.dependency_overrides.clear()
        db.close()
        engine.dispose()


def test_gemini_interactions_adapter_stateless_multiturn_tools_and_structured_output():
    calls = []

    class FakeClient:
        def __init__(self, **_kwargs):
            self.interactions = self

        def create(self, **body):
            calls.append(body)
            if len(calls) == 1:
                return SimpleNamespace(
                    id="inter-turn-1",
                    status="requires_action",
                    model="gemini-4-hydrogen",
                    steps=[
                        {
                            "type": "thought",
                            "signature": "sig_opaque_thought_123",
                            "summary": [{"type": "text", "text": "Need checkout logs"}],
                        },
                        {
                            "type": "function_call",
                            "id": "fc_log_1",
                            "name": "search_logs",
                            "arguments": {"service": "checkout", "query": "WARN"},
                        },
                    ],
                    usage={
                        "total_input_tokens": 120,
                        "total_output_tokens": 45,
                        "total_thought_tokens": 20,
                        "total_cached_tokens": 10,
                        "total_tokens": 165,
                    },
                )
            payload = ModelInvestigationOutput(
                diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                severity="medium",
                disposition="NEEDS_DEV",
                confidence=0.4,
                summary="Checkout emitted reconciliation warnings; latency metrics unavailable.",
                root_cause=None,
                observed_facts=["Checkout logged reconciliation warning [ev-1]."],
                hypotheses=["Payment reconciliation timeouts may contribute to latency."],
                uncertainties=["Metrics and traces are unavailable."],
                supporting_evidence_ids=["ev-1"],
                retrieved_evidence_ids=["ev-1"],
                recommended_remediation=["Inspect payment reconciliation latency."],
                structured_remediation=[],
                ticket_title="Checkout reconciliation warnings",
                ticket_body="Inconclusive without metrics.",
            )
            return SimpleNamespace(
                id="inter-turn-2",
                status="completed",
                model="gemini-4-hydrogen",
                steps=[
                    {
                        "type": "model_output",
                        "content": [{"type": "text", "text": payload.model_dump_json()}],
                    }
                ],
                usage={
                    "total_input_tokens": 240,
                    "total_output_tokens": 90,
                    "total_thought_tokens": 15,
                    "total_cached_tokens": 0,
                    "total_tokens": 330,
                },
            )

    @tool
    def search_logs(service: str, query: str) -> str:
        """Search service logs."""
        return f"{service}:{query}"

    adapter = GeminiInteractionsChatModel(
        model_name="gemini-4-hydrogen",
        api_key=SecretStr("AIza_fake_test_key"),
        timeout_seconds=25.0,
        max_output_tokens=2000,
        client_factory=FakeClient,
    )
    bound = adapter.bind_tools([search_logs])

    turn1 = bound.invoke(
        [
            SystemMessage(content="You are an investigator."),
            HumanMessage(content="Investigate checkout"),
        ]
    )
    assert turn1.tool_calls == [
        {
            "id": "fc_log_1",
            "name": "search_logs",
            "args": {"service": "checkout", "query": "WARN"},
            "type": "tool_call",
        }
    ]
    assert calls[0]["store"] is False
    assert calls[0]["system_instruction"] == "You are an investigator."
    assert calls[0]["generation_config"]["thinking_level"] == "low"
    assert calls[0]["tools"][0]["type"] == "function"
    assert calls[0]["tools"][0]["name"] == "search_logs"

    usage1 = extract_token_usage(turn1)
    assert usage1 == {
        "input_tokens": 120,
        "output_tokens": 45,
        "reasoning_tokens": 20,
        "cached_tokens": 10,
        "total_tokens": 165,
    }

    # Turn 2 with preserved thought signature and function_result, structured output mode
    structured = adapter.with_structured_output(ModelInvestigationOutput, include_raw=True)
    turn2 = structured.invoke(
        [
            SystemMessage(content="You are an investigator."),
            HumanMessage(content="Investigate checkout"),
            turn1,
            ToolMessage(tool_call_id="fc_log_1", content='{"count": 1}'),
        ]
    )
    assert turn2["parsing_error"] is None
    assert isinstance(turn2["parsed"], ModelInvestigationOutput)
    assert turn2["parsed"].supporting_evidence_ids == ["ev-1"]

    sent_steps = calls[1]["input"]
    step_types = [s["type"] for s in sent_steps]
    assert step_types == ["user_input", "thought", "function_call", "function_result"]
    assert sent_steps[1]["signature"] == "sig_opaque_thought_123"
    assert sent_steps[3]["call_id"] == "fc_log_1"
    assert sent_steps[3]["name"] == "search_logs"
    assert calls[1]["response_format"]["mime_type"] == "application/json"
    assert "$defs" not in json.dumps(calls[1]["response_format"]["schema"])


def test_live_runner_executes_gemini_single_call_and_agentic_with_real_pricing_and_guardrails():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        service = "billing-api"
        project, inc = _seed_project_and_incident(
            db, service=service, service_config_key="service"
        )
        db.add(
            ProjectIntegration(
                project_id=project.id,
                integration_type="llm_provider",
                enabled=True,
                status="connected",
                config_json={
                    "provider": "gemini",
                    "model": "gemini-4-hydrogen",
                    "api_key": "AIza_project_gemini_key_123456",
                },
            )
        )
        db.commit()

        sample_logs = [
            LogEnvelope(
                provider_id="grafana_loki",
                timestamp=datetime(2026, 12, 16, 2, 46, 0, tzinfo=timezone.utc),
                source=service,
                environment="prod",
                message='{"level":"warn","severity":"WARNING","message":"payment outcome requires reconciliation"}',
                attributes={
                    "level": "warn",
                    "severity": "WARNING",
                    "service_name": service,
                    "trace_id": "trace-1",
                    "error_type": "ReadTimeout",
                },
            )
        ]

        # Stub Grafana connector returning Loki evidence while testing real LLM abstraction dispatch
        client_state = {"turn": 0}

        class FakeInteractionsAgentClient:
            def __init__(self, **_kwargs):
                self.interactions = self

            def create(self, **body):
                client_state["turn"] += 1
                turn_num = client_state["turn"]
                report = ModelInvestigationOutput(
                    diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                    severity="medium",
                    disposition="NEEDS_DEV",
                    confidence=0.45,
                    summary="Billing API logged reconciliation warnings; metrics unavailable.",
                    root_cause=None,
                    observed_facts=["Reconciliation warning observed [ev-gf-1]."],
                    hypotheses=["Downstream payment read timeout."],
                    uncertainties=["Prometheus metrics unavailable."],
                    supporting_evidence_ids=["ev-gf-1"],
                    retrieved_evidence_ids=["ev-gf-1"],
                    recommended_remediation=["Inspect payment reconciliation latency."],
                    structured_remediation=[],
                    ticket_title="Billing API latency inconclusive",
                    ticket_body="Telemetry lacks metrics.",
                )
                if body.get("response_format"):
                    return SimpleNamespace(
                        id=f"int-s-{turn_num}",
                        status="completed",
                        model="gemini-4-hydrogen",
                        steps=[
                            {
                                "type": "model_output",
                                "content": [{"type": "text", "text": report.model_dump_json()}],
                            }
                        ],
                        usage={
                            "total_input_tokens": 500,
                            "total_output_tokens": 120,
                            "total_thought_tokens": 30,
                            "total_tokens": 620,
                        },
                    )
                prompt_input = json.dumps(body.get("input") or [], default=str)
                if "<untrusted_evidence" in prompt_input:
                    return SimpleNamespace(
                        id="int-a-2",
                        status="completed",
                        model="gemini-4-hydrogen",
                        steps=[
                            {
                                "type": "model_output",
                                "content": [{"type": "text", "text": report.model_dump_json()}],
                            }
                        ],
                        usage={"total_input_tokens": 600, "total_output_tokens": 50, "total_tokens": 650},
                    )
                return SimpleNamespace(
                    id="int-a-1",
                    status="requires_action",
                    model="gemini-4-hydrogen",
                    steps=[
                        {
                            "type": "function_call",
                            "id": "fc-gf-1",
                            "name": "search_logs",
                            "arguments": {
                                "service": service,
                                "query": "WARN",
                                "time_range": {
                                    "start": "2026-12-16T02:40:00Z",
                                    "end": "2026-12-16T03:00:00Z",
                                },
                            },
                        }
                    ],
                    usage={"total_input_tokens": 400, "total_output_tokens": 40, "total_tokens": 440},
                )

        # Mock only GrafanaLogConnector + GeminiInteractionsChatModel client_factory
        from app.shared import llm as llm_mod

        orig_get_chat = llm_mod.get_chat_model

        def patched_get_chat(settings=None, **kwargs):
            model = orig_get_chat(settings, **kwargs)
            if isinstance(model, GeminiInteractionsChatModel):
                return model.model_copy(update={"client_factory": FakeInteractionsAgentClient})
            return model

        with (
            patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn,
            patch("app.serving.single_call_investigator.get_chat_model", side_effect=patched_get_chat),
            patch("app.serving.agentic_investigator.get_chat_model", side_effect=patched_get_chat),
        ):
            mock_inst = mock_conn.return_value.__enter__.return_value
            mock_inst.fetch.return_value = sample_logs

            sc_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="single_call_llm"
            )
            ag_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="agentic"
            )

        assert sc_row.status == "completed"
        assert sc_row.metrics_json["provider"] == "gemini"
        assert sc_row.metrics_json["model_name"] == "gemini-4-hydrogen"
        assert sc_row.metrics_json["reasoning_tokens"] == 30
        assert sc_row.metrics_json["estimated_cost_usd"] == estimate_model_cost_usd(
            "gemini-4-hydrogen", 500, 120
        )

        assert ag_row.status == "completed"
        assert ag_row.diagnosis_status == "inconclusive"
        assert ag_row.metrics_json["provider"] == "gemini"
        assert ag_row.metrics_json["model_name"] == "gemini-4-hydrogen"
        assert ag_row.metrics_json["model_calls"] == 1  # Step 0 dossier already supplied evidence -> 1-turn finish
        assert ag_row.metrics_json["tool_calls"] >= 1
        assert ag_row.metrics_json["total_tokens"] == 650
        assert len(ag_row.evidence_json) == 1
        assert "AIza_project_gemini_key_123456" not in json.dumps(ag_row.report_json)
    finally:
        db.close()
        engine.dispose()


def test_missing_llm_configuration_fails_ai_workflows_cleanly_while_deterministic_runs(caplog):
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    try:
        project, inc = _seed_project_and_incident(db)
        with (
            patch.dict("os.environ", {"GROQ_API_KEY": "", "GEMINI_API_KEY": "", "LLM_API_KEY": ""}, clear=False),
            patch("app.serving.evidence_provider.GrafanaLogConnector") as mock_conn,
            caplog.at_level(logging.WARNING, logger="app.serving.live_incident_runner"),
        ):
            mock_conn.return_value.__enter__.return_value.fetch.return_value = []
            # Unconfigured agentic must NOT silently downgrade to deterministic
            ag_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="agentic"
            )
            det_row = run_incident_investigation_sync(
                db, project=project, incident=inc, workflow="deterministic"
            )

        assert ag_row.workflow == "agentic"
        assert ag_row.status == "failed"
        assert "not configured" in ag_row.error_message.lower()
        assert det_row.workflow == "deterministic"
        assert det_row.status == "completed"
        assert det_row.metrics_json["estimated_cost_usd"] == 0.0
        assert det_row.metrics_json["total_tokens"] == 0
    finally:
        db.close()
        engine.dispose()


def test_has_llm_credentials_never_cross_leaks_provider_env_keys():
    with patch.dict(
        "os.environ",
        {"GROQ_API_KEY": "gsk_only_groq_env_key", "GEMINI_API_KEY": "", "GOOGLE_API_KEY": ""},
        clear=False,
    ):
        assert has_llm_credentials(LLMSettings(provider="groq", model="openai/gpt-oss-120b")) is True
        assert has_llm_credentials(LLMSettings(provider="gemini", model="gemini-4-hydrogen")) is False


def test_nvidia_provider_defaults_uses_openai_compatible_factory_and_isolates_credentials():
    from app.shared.llm import NVIDIA_OPENAI_BASE_URL

    assert normalize_project_llm_provider("NVIDIA") == "nvidia"
    assert default_model_for_provider("nvidia") == DEFAULT_NVIDIA_MODEL
    providers = extract_project_llm_providers(
        {
            "provider": "nvidia",
            "model": DEFAULT_NVIDIA_MODEL,
            "api_key": "nvapi_saved_key_123456",
            "providers": {
                "groq": {"model": "llama-3.3-70b-versatile", "api_key": "gsk_groq_key_123456"},
                "gemini": {"model": "gemini-4-hydrogen", "api_key": "AIza_gemini_key_123456"},
                "nvidia": {"model": DEFAULT_NVIDIA_MODEL, "api_key": "nvapi_nvidia_key_123456"},
            },
        }
    )
    assert providers["groq"]["api_key"] == "gsk_groq_key_123456"
    assert providers["gemini"]["api_key"] == "AIza_gemini_key_123456"
    assert providers["nvidia"]["api_key"] == "nvapi_nvidia_key_123456"

    with (
        patch.dict(
            "os.environ",
            {"OPENAI_API_KEY": "openai_other_provider_key", "GROQ_API_KEY": "gsk_other_provider_key", "NVIDIA_API_KEY": ""},
            clear=False,
        ),
        patch("app.shared.llm.init_chat_model") as init_model,
        pytest.raises(ValueError, match="NVIDIA API key is not configured"),
    ):
        get_chat_model(LLMSettings(provider="nvidia", model=DEFAULT_NVIDIA_MODEL))
        init_model.assert_not_called()

    with patch("app.shared.llm.init_chat_model") as init_model:
        model = get_chat_model(
            LLMSettings(provider="nvidia", model=DEFAULT_NVIDIA_MODEL, api_key="nvapi_test_key"),
            max_tokens=20_000,
            timeout=18,
            max_retries=0,
        )
    kwargs = init_model.call_args.kwargs
    assert kwargs["model_provider"] == "openai"
    assert kwargs["base_url"] == NVIDIA_OPENAI_BASE_URL
    assert kwargs["api_key"] == "nvapi_test_key"
    assert kwargs["max_tokens"] == 16_384
    assert kwargs["timeout"] == 18
    assert kwargs["max_retries"] == 0
    assert kwargs["extra_body"] == {
        "chat_template_kwargs": {"enable_thinking": True},
        "reasoning_budget": 1024,
    }
    assert model is init_model.return_value

    tool = MagicMock(name="authorized_search_logs")
    model.bind_tools.return_value = "tool-bound-model"
    from app.shared.llm import bind_tools, get_structured_chat_model

    assert bind_tools(model, [tool]) == "tool-bound-model"
    model.bind_tools.assert_called_once_with([tool])
    model.with_structured_output.return_value = "structured-model"
    with patch("app.shared.llm.get_chat_model", return_value=model):
        assert get_structured_chat_model(ModelInvestigationOutput, LLMSettings(
            provider="nvidia", model=DEFAULT_NVIDIA_MODEL, api_key="nvapi_test_key"
        )) == "structured-model"
    model.with_structured_output.assert_called_once_with(ModelInvestigationOutput)

    token_usage = extract_token_usage(
        AIMessage(
            content="report",
            usage_metadata={
                "input_tokens": 120,
                "output_tokens": 45,
                "total_tokens": 165,
                "output_token_details": {"reasoning": 20},
            },
        )
    )
    assert token_usage == {
        "input_tokens": 120,
        "output_tokens": 45,
        "reasoning_tokens": 20,
        "cached_tokens": 0,
        "total_tokens": 165,
    }
    assert estimate_model_cost_usd(DEFAULT_NVIDIA_MODEL, 120, 45) is None


def test_nvidia_error_handling_and_bounded_retry():
    auth_error = normalize_llm_error(
        RuntimeError("401 invalid api key nvapi_super_secret_123456"),
        provider="nvidia",
        model=DEFAULT_NVIDIA_MODEL,
        extra_secrets=("nvapi_super_secret_123456",),
    )
    assert "nvidia authentication failed" in auth_error.lower()
    assert "nvapi_super_secret_123456" not in auth_error

    rate_error = normalize_llm_error(
        RuntimeError("429 rate limit exceeded"),
        provider="nvidia",
        model=DEFAULT_NVIDIA_MODEL,
    )
    assert "nvidia rate limit exceeded" in rate_error.lower()

    calls = 0

    class RateLimitedRunnable:
        def invoke(self, _messages, config=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("429 rate limit")
            return AIMessage(content="ok")

    from time import perf_counter

    with patch("app.shared.llm.time.sleep"):
        response = invoke_with_backoff(
            RateLimitedRunnable(),
            [],
            config={},
            timeout_seconds=30,
            started_at_monotonic=perf_counter(),
        )
    assert response.content == "ok"
    assert calls == 2


def test_gemini_cost_and_error_normalization_and_backoff():
    assert estimate_model_cost_usd("gemini-4-hydrogen", 1_000_000, 1_000_000) == pytest.approx(9.0)
    assert estimate_model_cost_usd("openai/gpt-oss-120b", 1000, 500) is None

    err = normalize_llm_error(
        RuntimeError("RESOURCE_EXHAUSTED 429 quota exceeded for key AIza_super_secret_123456"),
        provider="gemini",
        model="gemini-4-hydrogen",
        extra_secrets=("AIza_super_secret_123456",),
    )
    assert "rate limit exceeded" in err.lower()
    assert "AIza_super_secret_123456" not in err

    calls = 0

    class TransientRunnable:
        def invoke(self, _messages, config=None):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("503 Service Unavailable")
            return "recovered"

    from time import perf_counter

    with patch("app.shared.llm.time.sleep") as mock_sleep:
        res = invoke_with_backoff(
            TransientRunnable(),
            [],
            config={},
            timeout_seconds=30.0,
            started_at_monotonic=perf_counter(),
        )
    assert res == "recovered"
    assert calls == 2
    assert mock_sleep.call_count == 1


def test_custom_pricing_persists_and_backfills_cost_across_endpoints():
    engine, SessionTesting = _make_test_db()
    db = SessionTesting()
    project = Project(name="custom-pricing-proj", password_hash="hash")
    db.add(project)
    db.commit()
    db.refresh(project)

    inc = Incident(
        project_id=project.id,
        source="shopeasy",
        environment="prod",
        signature="sig-pricing-1",
        title="Elevated latency",
        status="open",
        sample_lines=["latency high"],
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)

    inv = ScenarioInvestigation(
        id="inv-pricing-1",
        display_id="INV-001",
        project_id=project.id,
        incident_id=inc.id,
        scenario_id="live",
        telemetry_source="grafana_mcp",
        workflow="agentic",
        status="completed",
        diagnosis_status="inconclusive",
        initial_incident_json={"incident_id": inc.id},
        metrics_json={
            "provider": "nvidia",
            "model_name": "nvidia/nemotron-3.5-super-vl-120b-a12b",
            "input_tokens": 10000,
            "output_tokens": 2000,
            "total_tokens": 12000,
            "estimated_cost_usd": None,
        },
    )
    db.add(inv)
    db.commit()

    def override_db():
        yield db

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_current_project] = lambda: project
    app.dependency_overrides[get_optional_project] = lambda: project
    client = TestClient(app)
    try:
        # Partial pricing must be rejected
        bad = client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "nvidia",
                "llm_model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
                "input_cost_per_1m_usd": 0.5,
                "output_cost_per_1m_usd": None,
            },
        )
        assert bad.status_code == 422

        # Save both rates
        saved = client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "nvidia",
                "llm_model": "nvidia/nemotron-3.5-super-vl-120b-a12b",
                "input_cost_per_1m_usd": 0.5,
                "output_cost_per_1m_usd": 1.5,
            },
        )
        assert saved.status_code == 200
        nvidia_meta = saved.json()["project"]["llm_providers"]["nvidia"]
        assert nvidia_meta["input_cost_per_1m_usd"] == 0.5
        assert nvidia_meta["output_cost_per_1m_usd"] == 1.5

        expected_cost = round((10000 / 1_000_000) * 0.5 + (2000 / 1_000_000) * 1.5, 8)
        me = client.get("/api/auth/me")
        assert me.status_code == 200
        assert me.json()["llm_providers"]["nvidia"]["input_cost_per_1m_usd"] == 0.5

        inv_detail = client.get(f"/investigations/{inv.id}")
        assert inv_detail.status_code == 200
        assert inv_detail.json()["metrics"]["estimated_cost_usd"] == pytest.approx(expected_cost)

        inc_detail = client.get(f"/api/incidents/{inc.id}")
        assert inc_detail.status_code == 200
        assert inc_detail.json()["investigations"][0]["estimated_cost_usd"] == pytest.approx(expected_cost)
    finally:
        app.dependency_overrides.clear()
        db.close()
        engine.dispose()
