"""Focused regression tests for post-replay cleanup fixes and default workflow."""

from __future__ import annotations

import inspect
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage

from app.api.routes_incidents import ManualIncidentInvestigateRequest
from app.api.routes_investigation import LiveInvestigateRequest
from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import run_agentic_investigation
from app.serving.evidence_aggregation import format_evidence_for_prompt
from app.serving.live_incident_runner import (
    _LiveInvestigationEventAdapter,
    run_incident_investigation_sync,
)
from app.serving.report_validator import validate_and_finalize_report
from app.serving.tools import GetTracesInput
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    IncidentInput,
    ModelInvestigationOutput,
)


def _settings() -> LLMSettings:
    return LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")


def test_default_workflow_is_agentic_while_single_call_llm_remains_opt_in():
    assert ManualIncidentInvestigateRequest().workflow == "agentic"
    assert ManualIncidentInvestigateRequest(workflow="single_call_llm").workflow == "single_call_llm"
    assert LiveInvestigateRequest().workflow == "agentic"
    assert LiveInvestigateRequest(workflow="single_call_llm").workflow == "single_call_llm"
    assert inspect.signature(run_incident_investigation_sync).parameters["workflow"].default == "agentic"


def test_action_repair_and_baseline_dossier_persist_metrics_and_counts():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []

    model = MagicMock()
    bound = MagicMock()
    bound.invoke.side_effect = [
        # mc=1: invalid non-JSON text triggers action_repair
        AIMessage(
            content="Let me think about this before answering.",
            usage_metadata={"input_tokens": 100, "output_tokens": 25, "total_tokens": 125},
        ),
        # mc=2: valid final report
        AIMessage(
            content=ModelInvestigationOutput(
                diagnosis_status=DiagnosisStatus.LIKELY,
                severity="high",
                disposition="NEEDS_ONCALL",
                confidence=0.65,
                summary="Checkout errors coincided with pool saturation.",
                root_cause="Connection pool exhaustion.",
                observed_facts=["[ev-log-0106] Checkout returned HTTP 500."],
                supporting_evidence_ids=["ev-log-0106"],
                recommended_remediation=["Inspect connection pool sizing."],
            ).model_dump_json(),
            usage_metadata={"input_tokens": 120, "output_tokens": 60, "total_tokens": 180},
        ),
    ]
    model.bind_tools.return_value = bound

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-cleanup-ar",
        settings=_settings(),
        chat_model=model,
        prefetch_baseline=True,
        max_followup_tool_calls=6,
        max_followup_model_calls=3,
        on_event=events.append,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    repair_ev = next(e for e in events if e.get("type") == "action_repair")
    assert repair_ev["token_usage"]["total_tokens"] == 125

    init_ev = next(e for e in events if e.get("stage") == "initialize_state")
    assert "follow-up budget: up to 6 tool calls, 3 model calls" in init_ev["detail"]

    baseline_ev = next(e for e in events if e.get("stage") == "baseline_dossier")
    assert baseline_ev["baseline_tool_calls"] >= 1
    assert baseline_ev["baseline_evidence_count"] == len(baseline_ev["evidence"])

    # Verify _LiveInvestigationEventAdapter persists action_repair tokens & baseline counts into steps_json
    fake_db = MagicMock()
    fake_row = SimpleNamespace(
        id="inv-cleanup-ar",
        steps_json=[],
        tool_events_json=[],
        evidence_json=[],
        guardrail_json=None,
        error_message=None,
        metrics_json=None,
        updated_at=None,
        langsmith_trace_id=None,
    )
    adapter = _LiveInvestigationEventAdapter(
        db=fake_db,
        row=fake_row,
        initial_steps=[],
        started_monotonic=0.0,
        resolved_workflow="agentic",
        llm_settings=_settings(),
        max_total_tokens=30_000,
        extra_secrets=(),
    )
    for ev in events:
        adapter(ev)

    ar_steps = [s for s in fake_row.steps_json if s.get("stage") == "action_repair"]
    assert len(ar_steps) == 1
    assert ar_steps[0]["token_usage"]["total_tokens"] == 125
    step_tok_sum = sum(int((s.get("token_usage") or {}).get("total_tokens") or 0) for s in fake_row.steps_json)
    assert step_tok_sum == report.metrics.total_tokens
    bd_step = next(s for s in fake_row.steps_json if s.get("stage") == "baseline_dossier")
    assert bd_step["baseline_tool_calls"] == baseline_ev["baseline_tool_calls"]
    assert bd_step["baseline_evidence_count"] == baseline_ev["baseline_evidence_count"]


def test_initiating_trigger_not_identified_downgrades_and_strips_temporal_markers():
    log_ev = EvidenceRecord(
        evidence_id="ev-slow-pay",
        source_type="log",
        source="shopeasy",
        timestamp=datetime(2026, 12, 21, 15, 45, 23, tzinfo=timezone.utc),
        summary="payment authorization slow",
        content=json.dumps({
            "message": "payment authorization slow",
            "downstream": "local_mock_payment",
            "duration_ms": 1517.56,
            "result": "success",
        }),
        metadata={"severity": "warn", "downstream": "local_mock_payment", "duration_ms": 1517.56},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-036-reg",
        workflow_name="single_call_llm_investigation",
        incident=IncidentInput(
            incident_id="inc-036-reg",
            source="shopeasy",
            environment="demo",
            priority="P3",
            first_seen=datetime(2026, 12, 21, 15, 43, 50, tzinfo=timezone.utc),
            last_seen=datetime(2026, 12, 21, 15, 50, 20, tzinfo=timezone.utc),
        ),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.90,
            summary="Payment authorization slowdown observed DURING_BREACH with local_mock_payment.",
            root_cause="local_mock_payment slowdown caused elevated latency DURING_BREACH.",
            observed_facts=[
                "[ev-slow-pay] payment authorization slow at 15:45:23, DURING_BREACH.",
                "[ev-slow-pay] earlier normal baseline check, BEFORE_BREACH.",
            ],
            uncertainties=["The initiating trigger for the payment authorization slowdown is not identified in the retrieved telemetry."],
            supporting_evidence_ids=["ev-slow-pay"],
            recommended_remediation=["Inspect local_mock_payment latency."],
        ),
        retrieved_evidence=[log_ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=1, tool_calls=6),
    )
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert report.confidence <= 0.65
    assert "causal_certainty_downgraded" in report.guardrail_decision.tags
    joined = " ".join([report.summary, report.root_cause or "", *report.observed_facts])
    assert "DURING_BREACH" not in joined
    assert "BEFORE_BREACH" not in joined


def test_current_rule_state_is_not_tagged_during_breach():
    onset = datetime(2026, 12, 21, 15, 43, 50, tzinfo=timezone.utc)
    alert_rec = EvidenceRecord(
        evidence_id="ev-rule-now",
        source_type="alert",
        source="shopeasy",
        timestamp=datetime(2026, 12, 21, 22, 30, 20, tzinfo=timezone.utc),
        summary="ShopEasy payment processing latency elevated",
        content=json.dumps({"state": "normal", "last_evaluation": "2026-12-21T22:30:20Z"}),
        metadata={"observation_kind": "current_rule_state", "alert_state": "normal"},
    )
    formatted = format_evidence_for_prompt([alert_rec], breach_start=onset)
    assert "current_rule_state" in formatted
    assert "DURING_BREACH" not in formatted


def test_get_traces_input_normalizes_zero_min_duration_ms_to_none():
    parsed = GetTracesInput(
        service="shopeasy",
        time_range={"start": "2026-12-21T21:49:50Z", "end": "2026-12-21T21:55:30Z"},
        min_duration_ms=0,
    )
    assert parsed.min_duration_ms is None
    parsed_pos = GetTracesInput(
        service="shopeasy",
        time_range={"start": "2026-12-21T21:49:50Z", "end": "2026-12-21T21:55:30Z"},
        min_duration_ms=500,
    )
    assert parsed_pos.min_duration_ms == 500
