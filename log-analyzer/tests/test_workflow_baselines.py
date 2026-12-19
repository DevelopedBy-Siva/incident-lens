"""Tests for deterministic and single-call investigation workflows."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from langchain_core.messages import AIMessage

from app.data.scenarios import SCENARIOS_DIR, ScenarioEnvironment, ScenarioFixture, load_scenario
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared import langsmith as langsmith_mod
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    ExecutionStatus,
    InvestigationReport,
    ModelInvestigationOutput,
)


def _mock_chat_model(parsed: ModelInvestigationOutput | None, *, raw_usage=(240, 85, 325), error: Exception | None = None, parsing_error: Exception | None = None):
    structured = MagicMock()
    if error is not None:
        structured.invoke.side_effect = error
    else:
        raw_msg = AIMessage(
            content="structured",
            usage_metadata={
                "input_tokens": raw_usage[0],
                "output_tokens": raw_usage[1],
                "total_tokens": raw_usage[2],
            },
        )
        structured.invoke.return_value = {
            "raw": raw_msg,
            "parsed": parsed,
            "parsing_error": parsing_error,
        }
    model = MagicMock()
    model.with_structured_output.return_value = structured
    return model, structured


def test_deterministic_workflow_normal_and_missing_evidence_cases():
    normal = load_scenario("ecom-checkout-500-01")
    diagnostic_events = []
    normal_report = run_deterministic_investigation(
        normal, investigation_id="inv-det-01", on_event=diagnostic_events.append
    )

    assert isinstance(normal_report, InvestigationReport)
    assert normal_report.execution_status == ExecutionStatus.COMPLETED
    # The new validator keeps a plausible but textually unproven causal link
    # as a cited hypothesis and caps the diagnosis at LIKELY.
    assert normal_report.diagnosis_status == DiagnosisStatus.LIKELY
    assert normal_report.workflow_name == "deterministic_investigation"
    assert normal_report.root_cause is not None
    assert "unconfirmed" in normal_report.root_cause.lower()
    assert any("connection pool" in item.lower() and "request demand" in item.lower() for item in normal_report.hypotheses)
    assert "ev-log-0106" in normal_report.supporting_evidence_ids
    assert "ev-met-0104" in normal_report.supporting_evidence_ids
    assert "ev-trc-0102" in normal_report.supporting_evidence_ids
    assert all(fact.startswith("[ev-") for fact in normal_report.observed_facts)
    assert normal_report.metrics.model_calls == 0
    assert normal_report.metrics.tool_calls == 15
    assert normal_report.metrics.latency_ms >= 0.0
    assert normal_report.guardrail_decision is not None
    assert normal_report.guardrail_decision.allowed is True
    assert any(event.get("type") == "configuration" for event in diagnostic_events)
    assert any(event.get("type") == "candidate_report" for event in diagnostic_events)
    assert any(event.get("type") == "validation_result" for event in diagnostic_events)
    assert any(event.get("type") == "termination" for event in diagnostic_events)

    missing = load_scenario("ecom-checkout-500-02")
    missing_report = run_deterministic_investigation(missing, investigation_id="inv-det-02")

    assert missing_report.execution_status == ExecutionStatus.COMPLETED
    assert missing_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert missing_report.root_cause is None
    assert len(missing_report.hypotheses) >= 1
    assert any("db_pool_utilization_pct" in u for u in missing_report.uncertainties)
    assert any("traces" in u for u in missing_report.uncertainties)
    assert missing_report.metrics.model_calls == 0
    assert missing_report.metrics.tool_calls == 15


def test_deterministic_workflow_does_not_branch_on_scenario_id():
    raw = json.loads((SCENARIOS_DIR / "ecom-checkout-500-01.json").read_text())
    raw["scenario_id"] = "unseen-renamed-case-99"
    renamed = ScenarioEnvironment(ScenarioFixture.model_validate(raw))

    original_report = run_deterministic_investigation(load_scenario("ecom-checkout-500-01"))
    renamed_report = run_deterministic_investigation(renamed)

    assert renamed_report.diagnosis_status == original_report.diagnosis_status
    assert renamed_report.root_cause == original_report.root_cause
    assert renamed_report.supporting_evidence_ids == original_report.supporting_evidence_ids


def test_single_call_llm_workflow_normal_and_missing_evidence_cases():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    normal = load_scenario("ecom-checkout-500-01")
    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.SUPPORTED,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.91,
        summary="checkout-api returned HTTP 500 errors after rising demand saturated the orders-primary connection pool.",
        root_cause="Increased request traffic saturated the 50-connection orders-primary pool while orders-db remained healthy.",
        observed_facts=[
            "[ev-log-0106] checkout-api timed out acquiring connections from orders-primary (active=50/50, waiting=28).",
            "[ev-met-0108] request_rate_rps rose from 120 to 410 req/s.",
            "[ev-met-0112] orders-db CPU remained at 46.5%.",
            "[ev-trc-0102] Trace tr-9001 spent 3001.5ms waiting in db.pool.acquire.",
        ],
        hypotheses=[],
        uncertainties=["No post-mitigation metrics yet."],
        supporting_evidence_ids=["ev-log-0106", "ev-met-0108", "ev-met-0112", "ev-trc-0102"],
        recommended_remediation=[
            "Review checkout-api pool sizing and apply load shedding or autoscaling for demand spikes."
        ],
        ticket_title="checkout-api HTTP 500 spike from connection pool saturation",
        ticket_body="Rising demand saturated the orders-primary connection pool.",
    )
    model, structured = _mock_chat_model(candidate, raw_usage=(410, 115, 525))

    diagnostic_events = []
    report = run_single_call_investigation(
        normal,
        investigation_id="inv-llm-01",
        settings=settings,
        chat_model=model,
        on_event=diagnostic_events.append,
    )

    # One structured call only, never bind_tools
    model.bind_tools.assert_not_called()
    model.with_structured_output.assert_called_once_with(
        ModelInvestigationOutput, include_raw=True
    )
    structured.invoke.assert_called_once()
    prompt_messages = structured.invoke.call_args[0][0]
    assert "ev-log-0106" in prompt_messages[1].content
    assert "ev-met-0104" in prompt_messages[1].content

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.SUPPORTED
    assert report.workflow_name == "single_call_llm_investigation"
    assert report.metrics.model_calls == 1
    assert report.metrics.tool_calls == 15
    assert report.metrics.input_tokens == 410
    assert report.metrics.output_tokens == 115
    assert report.metrics.total_tokens == 525
    assert report.metrics.model_name == "gpt-4o-mini"
    assert report.metrics.provider == "openai"
    model_event = next(event for event in diagnostic_events if event.get("stage") == "model_invocation")
    assert model_event.get("model_messages")
    assert model_event.get("active_response_schema")
    assert any(event.get("type") == "candidate_report" for event in diagnostic_events)
    assert any(event.get("type") == "validation_result" for event in diagnostic_events)
    assert any(event.get("type") == "termination" for event in diagnostic_events)

    # Missing evidence case
    missing = load_scenario("ecom-checkout-500-02")
    inconclusive_candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.6,
        summary="checkout-api experienced HTTP 500 errors, but pool, database, and trace telemetry are unavailable.",
        root_cause=None,
        observed_facts=[
            "[ev-log-0202] checkout-api logged status=500 internal server error.",
            "[ev-met-0203] http_500_rate_pct reached 12.1%.",
        ],
        hypotheses=["Downstream dependency failure or resource exhaustion."],
        uncertainties=["Pool utilization and distributed traces were not collected."],
        supporting_evidence_ids=["ev-log-0202", "ev-met-0203"],
        recommended_remediation=["Restore telemetry collectors and inspect application error logs."],
    )
    model2, _ = _mock_chat_model(inconclusive_candidate, raw_usage=(280, 70, 350))
    missing_report = run_single_call_investigation(
        missing,
        investigation_id="inv-llm-02",
        settings=settings,
        chat_model=model2,
    )

    assert missing_report.execution_status == ExecutionStatus.COMPLETED
    assert missing_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert missing_report.root_cause is None
    assert any("Telemetry unavailable" in u for u in missing_report.uncertainties)


def test_shared_validator_enforces_grounding_baseline_floor_and_safe_remediation():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    normal = load_scenario("ecom-checkout-500-01")

    # Model hallucinates evidence IDs, omits citation in an observed fact,
    # tries to downgrade severity/disposition to low/NO_ACTION, and suggests restart_service.
    bad_candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.SUPPORTED,
        severity="low",
        disposition="NO_ACTION",
        confidence=0.85,
        summary="Minor transient glitch.",
        root_cause="Invented disk issue.",
        observed_facts=[
            "Uncited claim that disk was full.",
        ],
        hypotheses=[],
        uncertainties=[],
        supporting_evidence_ids=["ev-does-not-exist"],
        recommended_remediation=[
            "automatically restart checkout-api",
            "Inspect connection pool configuration.",
        ],
    )
    model, _ = _mock_chat_model(bad_candidate)

    report = run_single_call_investigation(
        normal,
        investigation_id="inv-guard-01",
        settings=settings,
        chat_model=model,
    )

    # Fabricated evidence ID stripped -> diagnosis downgraded to inconclusive & root_cause cleared
    assert report.supporting_evidence_ids == []
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    # Uncited fact demoted to hypotheses
    assert report.observed_facts == []
    assert "Uncited claim that disk was full." in report.hypotheses
    # Baseline floor prevented downgrade below high/NEEDS_ONCALL
    assert report.severity == "high"
    assert report.disposition == "NEEDS_ONCALL"
    # Unsafe remediation stripped
    assert all("restart" not in step.lower() for step in report.recommended_remediation)
    assert "Inspect connection pool configuration." in report.recommended_remediation
    tags = report.guardrail_decision.tags
    assert "unverified_evidence_id_removed" in tags
    assert "uncited_fact_demoted_to_hypothesis" in tags
    assert "unsafe_remediation_blocked" in tags
    assert "severity_floor_enforced" in tags
    assert "disposition_floor_enforced" in tags


def test_single_call_llm_handles_timeout_and_model_failures_cleanly():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    normal = load_scenario("ecom-checkout-500-01")

    timeout_model, _ = _mock_chat_model(None, error=TimeoutError("Request timed out after 30s"))
    timed_out_report = run_single_call_investigation(
        normal,
        investigation_id="inv-timeout-01",
        settings=settings,
        chat_model=timeout_model,
    )
    assert timed_out_report.execution_status == ExecutionStatus.TIMED_OUT
    assert timed_out_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert timed_out_report.root_cause is None
    assert "TimeoutError" in (timed_out_report.error_message or "")
    assert timed_out_report.metrics.model_calls == 1

    parse_fail_model, _ = _mock_chat_model(None, parsing_error=ValueError("Invalid JSON"))
    failed_report = run_single_call_investigation(
        normal,
        investigation_id="inv-fail-01",
        settings=settings,
        chat_model=parse_fail_model,
    )
    assert failed_report.execution_status == ExecutionStatus.FAILED
    assert failed_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert (failed_report.error_message or "").startswith("report_parse_error:")


def test_workflows_emit_langsmith_stage_and_usage_traces():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    normal = load_scenario("ecom-checkout-500-01")
    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.SUPPORTED,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.9,
        summary="Pool exhausted due to demand spike.",
        root_cause="Demand exceeded 50-connection pool capacity.",
        observed_facts=["[ev-log-0106] Pool acquisition timeout observed."],
        supporting_evidence_ids=["ev-log-0106"],
        recommended_remediation=["Scale checkout-api and review pool sizing."],
    )
    model, _ = _mock_chat_model(candidate, raw_usage=(300, 90, 390))

    recorded = []

    @contextmanager
    def fake_trace(**kwargs):
        run = MagicMock()
        recorded.append((kwargs, run))
        yield run

    with (
        patch.dict(
            os.environ,
            {
                "LANGSMITH_TRACING": "true",
                "LANGSMITH_API_KEY": "lsv2_test_key",
                "LANGSMITH_PROJECT": "incident-lens",
            },
            clear=False,
        ),
        patch.object(langsmith_mod, "_langsmith_trace", fake_trace),
    ):
        report = run_single_call_investigation(
            normal,
            investigation_id="inv-ls-01",
            settings=settings,
            chat_model=model,
        )

    assert report.execution_status == ExecutionStatus.COMPLETED
    names = [call_kwargs["name"] for call_kwargs, _ in recorded]
    assert "single_call_llm_investigation" in names
    assert "evidence_retrieval" in names
    assert "report_generation" in names
    assert "report_validation" in names
    assert "search_logs" in names
    assert "get_metrics" in names
    assert "get_deployments" in names
    assert "get_traces" in names

    root_kwargs, root_run = recorded[0]
    assert root_kwargs["metadata"]["investigation_id"] == "inv-ls-01"
    root_end_outputs = root_run.end.call_args.kwargs["outputs"]
    assert root_end_outputs["total_tokens"] == 390
    assert root_end_outputs["latency_ms"] >= 0.0
