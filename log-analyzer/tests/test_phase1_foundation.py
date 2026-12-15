"""Unit tests for Phase 1 AI engineering foundation (no paid API calls)."""

from __future__ import annotations

import os
from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError

from app.serving.investigation_state import InvestigationState, create_initial_state
from app.shared import langsmith as langsmith_mod
from app.shared import llm as llm_mod
from app.shared.incident_policy import POLICY_VERSION
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    GuardrailDecision,
    IncidentInput,
    InvestigationReport,
    ModelInvestigationOutput,
    ToolRequest,
    ToolResult,
)


def _synthetic_incident() -> IncidentInput:
    return IncidentInput(
        incident_id="inc-synth-001",
        project_id="proj-synth",
        source="checkout-api",
        environment="staging",
        signature="db-pool-exhausted",
        count=4,
        first_seen=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 1, 1, 12, 2, tzinfo=timezone.utc),
        sample_lines=[
            "2026-01-01T12:00:00Z ERROR [checkout-api] ConnectionPoolExhaustedError: pool limit 20 reached",
            "2026-01-01T12:01:00Z ERROR [checkout-api] Request failed waiting for database connection",
        ],
        metadata={"region": "us-east-1"},
    )


def test_llm_settings_load_from_env_and_hide_api_key():
    env = {
        "LLM_PROVIDER": "anthropic",
        "LLM_MODEL": "claude-3-5-haiku-latest",
        "LLM_TIMEOUT_SECONDS": "45",
        "LLM_TEMPERATURE": "0.1",
        "LLM_MAX_TOKENS": "900",
        "LLM_API_KEY": "sk-test-secret-value",
    }
    with patch.dict(os.environ, env, clear=False):
        settings = llm_mod.configured_llm_settings()

    assert settings.provider == "anthropic"
    assert settings.model == "claude-3-5-haiku-latest"
    assert settings.timeout_seconds == 45.0
    assert settings.temperature == 0.1
    assert settings.max_tokens == 900
    assert settings.api_key == "sk-test-secret-value"
    assert "sk-test-secret-value" not in repr(settings)
    assert llm_mod.has_llm_credentials(settings)


def test_llm_settings_validation_rejects_invalid_values():
    with pytest.raises(ValueError, match="LLM_TIMEOUT_SECONDS"):
        llm_mod.LLMSettings(timeout_seconds=0)
    with pytest.raises(ValueError, match="LLM_MODEL"):
        llm_mod.LLMSettings(model="  ")
    with pytest.raises(ValueError, match="LLM_MAX_TOKENS"):
        llm_mod.LLMSettings(max_tokens=-5)


def test_get_chat_model_supports_structured_output_and_tool_calling():
    fake_model = MagicMock()
    fake_structured = MagicMock()
    fake_bound = MagicMock()
    fake_model.with_structured_output.return_value = fake_structured
    fake_model.bind_tools.return_value = fake_bound

    @tool
    def fetch_service_logs(service: str) -> str:
        """Fetch sanitized logs for a service."""
        return f"logs for {service}"

    settings = llm_mod.LLMSettings(
        provider="openai",
        model="gpt-4o-mini",
        timeout_seconds=20.0,
        temperature=0.0,
        max_tokens=800,
    )
    with patch.object(llm_mod, "init_chat_model", return_value=fake_model) as init_mock:
        structured = llm_mod.get_structured_chat_model(
            ModelInvestigationOutput, settings=settings
        )
        bound = llm_mod.bind_tools(llm_mod.get_chat_model(settings=settings), [fetch_service_logs])

    assert structured is fake_structured
    assert bound is fake_bound
    fake_model.with_structured_output.assert_called_once_with(ModelInvestigationOutput)
    fake_model.bind_tools.assert_called_once_with([fetch_service_logs])
    init_mock.assert_called_with(
        model="gpt-4o-mini",
        model_provider="openai",
        temperature=0.0,
        timeout=20.0,
        max_tokens=800,
    )


def test_mocked_model_structured_response_and_failure_paths():
    expected = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.SUPPORTED,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.88,
        summary="Checkout requests failed because the database connection pool was exhausted.",
        root_cause="Database connection pool reached its 20-connection limit.",
        supporting_evidence_ids=["ev-log-1"],
        recommended_remediation=["Inspect active database sessions and pool wait time."],
        ticket_title="checkout-api: connection pool exhaustion",
        ticket_body="Observed ConnectionPoolExhaustedError across 4 events.",
    )
    structured_runnable = MagicMock()
    structured_runnable.invoke.return_value = expected

    result = structured_runnable.invoke([HumanMessage(content="Investigate incident")])
    assert result.diagnosis_status == DiagnosisStatus.SUPPORTED
    assert result.severity == "high"
    assert result.supporting_evidence_ids == ["ev-log-1"]

    structured_runnable.invoke.side_effect = TimeoutError("LLM request timed out")
    with pytest.raises(TimeoutError, match="timed out"):
        structured_runnable.invoke([HumanMessage(content="Investigate incident")])

    with pytest.raises(ValidationError):
        ModelInvestigationOutput(
            diagnosis_status="unknown_status",  # type: ignore[arg-type]
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.8,
            summary="Invalid diagnosis status",
        )


def test_shared_schemas_separate_execution_and_diagnosis_statuses():
    ev1 = EvidenceRecord(
        source_type="log",
        source="checkout-api",
        summary="Pool exhausted error",
        content="ConnectionPoolExhaustedError",
    )
    ev2 = EvidenceRecord(
        source_type="log",
        source="checkout-api",
        summary="Retry failed",
        content="Request failed waiting for connection",
    )
    assert ev1.evidence_id != ev2.evidence_id

    req = ToolRequest(tool_name="fetch_logs", arguments={"service": "checkout-api"}, iteration=1)
    res = ToolResult(
        call_id=req.call_id,
        tool_name=req.tool_name,
        success=True,
        output={"lines": 2},
        evidence_ids=[ev1.evidence_id, ev2.evidence_id],
        duration_ms=12.5,
    )
    guardrail = GuardrailDecision(
        allowed=True,
        reason="Policy approved",
        original_severity="HIGH",
        original_disposition="needs_oncall",
        effective_severity="high",
        effective_disposition="NEEDS_ONCALL",
        requested_actions=["auto_enrich", "notify_oncall"],
        allowed_actions=["auto_enrich", "notify_oncall"],
    )
    metrics = ExecutionMetrics(
        model_calls=1,
        tool_calls=1,
        iterations=1,
        input_tokens=150,
        output_tokens=60,
        total_tokens=210,
        latency_ms=420.0,
        model_name="gpt-4o-mini",
        provider="openai",
    )
    report = InvestigationReport(
        investigation_id="inv-001",
        incident_id="inc-synth-001",
        execution_status=ExecutionStatus.TIMED_OUT,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.75,
        summary="Investigation timed out; deterministic baseline retained.",
        supporting_evidence_ids=res.evidence_ids,
        guardrail_decision=guardrail,
        metrics=metrics,
        error_message="Exceeded model timeout",
    )

    assert report.execution_status == ExecutionStatus.TIMED_OUT
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert {s.value for s in ExecutionStatus} == {
        "completed",
        "failed",
        "timed_out",
        "interrupted",
    }
    assert {s.value for s in DiagnosisStatus} == {
        "supported",
        "likely",
        "inconclusive",
    }


def test_minimal_langgraph_investigation_state_compiles_and_updates():
    incident = _synthetic_incident()
    ev = EvidenceRecord(
        evidence_id="ev-seed-1",
        source_type="log",
        source=incident.source,
        summary="Seed sample log",
        content=incident.sample_lines[0],
    )
    initial = create_initial_state(
        incident,
        investigation_id="inv-graph-1",
        messages=[HumanMessage(content="Start investigation")],
        initial_evidence=[ev],
    )

    def record_step(state: InvestigationState) -> dict:
        tool_res = ToolResult(
            call_id="call-1",
            tool_name="collect_logs",
            success=True,
            evidence_ids=["ev-tool-1"],
        )
        new_ev = EvidenceRecord(
            evidence_id="ev-tool-1",
            source_type="log",
            source=state["incident"].source,
            summary="Follow-up log",
            content=state["incident"].sample_lines[1],
        )
        return {
            "messages": [AIMessage(content="Collected evidence")],
            "retrieved_evidence": [new_ev],
            "tool_history": [tool_res],
            "tool_call_count": state["tool_call_count"] + 1,
            "model_call_count": state["model_call_count"] + 1,
            "execution_status": ExecutionStatus.COMPLETED,
        }

    graph = StateGraph(InvestigationState)
    graph.add_node("record_step", record_step)
    graph.add_edge(START, "record_step")
    graph.add_edge("record_step", END)
    compiled = graph.compile()

    config = langsmith_mod.langsmith_run_config(
        investigation_id=initial["investigation_id"],
        workflow_name="phase1_state_smoke",
        model_name="gpt-4o-mini",
        model_provider="openai",
    )
    final_state = compiled.invoke(initial, config=config)

    assert final_state["investigation_id"] == "inv-graph-1"
    assert final_state["execution_status"] == ExecutionStatus.COMPLETED
    assert final_state["tool_call_count"] == 1
    assert final_state["model_call_count"] == 1
    assert [e.evidence_id for e in final_state["retrieved_evidence"]] == [
        "ev-seed-1",
        "ev-tool-1",
    ]
    assert len(final_state["tool_history"]) == 1
    assert len(final_state["messages"]) == 2
    assert final_state["final_report"] is None


def test_langsmith_metadata_sanitization_and_workflow_tracing():
    sanitized = langsmith_mod.sanitize_trace_metadata(
        {
            "investigation_id": "inv-123",
            "workflow_name": "single_call_investigation",
            "model_name": "gpt-4o-mini",
            "prompt_version": POLICY_VERSION,
            "api_key": "secret-key",
            "openai_api_key": "sk-secret",
            "database_url": "postgresql://user:pass@host/db",
            "discord_webhook": "https://discord.com/api/webhooks/1/2",
            "raw_prompt": "should not pass allowlist",
        }
    )
    assert sanitized == {
        "investigation_id": "inv-123",
        "workflow_name": "single_call_investigation",
        "model_name": "gpt-4o-mini",
        "prompt_version": POLICY_VERSION,
    }

    recorded: list[tuple[tuple, dict]] = []

    @contextmanager
    def fake_trace(*args, **kwargs):
        recorded.append((args, kwargs))
        yield SimpleNamespace(id="run-1")

    with (
        patch.dict(
            os.environ,
            {
                "LANGSMITH_TRACING": "true",
                "LANGSMITH_API_KEY": "lsv2_test_key",
                "LANGSMITH_PROJECT": "incident-lens-test",
            },
            clear=False,
        ),
        patch.object(langsmith_mod, "_langsmith_trace", fake_trace),
        langsmith_mod.trace_workflow(
            investigation_id="inv-123",
            workflow_name="phase1_foundation",
            model_name="gpt-4o-mini",
            model_provider="openai",
            inputs={"incident_id": "inc-synth-001", "api_key": "must-be-stripped"},
            extra_metadata={"secret_token": "must-be-stripped", "incident_id": "inc-synth-001"},
        ) as run,
    ):
        assert run is not None

    assert len(recorded) == 1
    kwargs = recorded[0][1]
    assert kwargs["name"] == "phase1_foundation"
    assert kwargs["project_name"] == "incident-lens-test"
    assert kwargs["inputs"] == {"incident_id": "inc-synth-001"}
    assert kwargs["metadata"]["investigation_id"] == "inv-123"
    assert kwargs["metadata"]["prompt_version"] == POLICY_VERSION
    assert "secret_token" not in kwargs["metadata"]
