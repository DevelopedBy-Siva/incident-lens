"""Explicitly opt-in live smoke checks for hosted LLM + LangSmith integration."""

from __future__ import annotations

import os

import pytest
from langchain_core.messages import HumanMessage, SystemMessage

from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import run_agentic_investigation
from app.shared.incident_policy import POLICY_VERSION, SYSTEM_PROMPT
from app.shared.langsmith import langsmith_run_config, trace_workflow
from app.shared.llm import (
    configured_llm_settings,
    get_structured_chat_model,
    has_llm_credentials,
)
from app.shared.schemas import ExecutionStatus, InvestigationReport, ModelInvestigationOutput


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_LLM_SMOKE", "").strip() != "1" or not has_llm_credentials(),
    reason="Set RUN_LIVE_LLM_SMOKE=1 and configure a provider to run hosted smoke tests.",
)
def test_hosted_llm_structured_smoke_call():
    settings = configured_llm_settings()
    investigation_id = "inv-smoke-001"
    runnable = get_structured_chat_model(ModelInvestigationOutput, settings=settings)
    config = langsmith_run_config(
        investigation_id=investigation_id,
        workflow_name="llm_smoke",
        model_name=settings.model,
        model_provider=settings.provider,
        prompt_version=POLICY_VERSION,
        extra_metadata={"incident_id": "inc-smoke-001", "environment": "synthetic"},
    )
    messages = [
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(
            content=(
                "Synthetic incident inc-smoke-001 in service checkout-api.\n"
                "Evidence [ev-smoke-1]: 2026-01-01T00:00:00Z ERROR [checkout-api] "
                "ConnectionPoolExhaustedError: all 20 DB connections in use.\n"
                "Cite ev-smoke-1 in supporting_evidence_ids."
            )
        ),
    ]

    with trace_workflow(
        investigation_id=investigation_id,
        workflow_name="llm_smoke",
        model_name=settings.model,
        model_provider=settings.provider,
        prompt_version=POLICY_VERSION,
        inputs={"incident_id": "inc-smoke-001", "evidence_ids": ["ev-smoke-1"]},
    ):
        result = runnable.invoke(messages, config=config)

    assert isinstance(result, ModelInvestigationOutput)
    assert result.summary.strip()
    assert 0.0 <= result.confidence <= 1.0


@pytest.mark.skipif(
    os.getenv("RUN_LIVE_LLM_SMOKE", "").strip() != "1" or not has_llm_credentials(),
    reason="Set RUN_LIVE_LLM_SMOKE=1 and configure a provider to run hosted smoke tests.",
)
def test_agentic_investigation_live_e2e():
    scenario = load_scenario("ecom-checkout-500-01")
    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-live-e2e-01",
    )
    assert isinstance(report, InvestigationReport)
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.model_calls >= 1
    assert report.metrics.tool_calls >= 1
    assert len(report.supporting_evidence_ids) >= 1

