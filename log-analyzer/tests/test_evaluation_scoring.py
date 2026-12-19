"""Evaluation fixture isolation, scoring, and workflow telemetry behavior."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage

from app.data.scenarios import load_scenario
from app.evaluation.dataset import load_eval_cases, load_held_out_cases
from app.evaluation.evaluators import (
    _service_localization_correct,
    evaluate_investigation_run,
)
from app.evaluation.pricing import ModelPricing, estimate_model_cost_usd
from app.serving.agentic_investigator import MAX_TOOL_CALLS, run_agentic_investigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    ExecutionMetrics,
    ExecutionStatus,
    GuardrailDecision,
    InvestigationReport,
    ModelInvestigationOutput,
)


def _settings(model: str = "gpt-4o-mini") -> LLMSettings:
    return LLMSettings(
        provider="openai",
        model=model,
        api_key="sk-test-placeholder",
        timeout_seconds=15.0,
    )


def _make_report(
    *,
    scenario_id: str,
    workflow_name: str = "agentic_investigation",
    execution_status: ExecutionStatus = ExecutionStatus.COMPLETED,
    diagnosis_status: DiagnosisStatus = DiagnosisStatus.SUPPORTED,
    root_cause: str | None = "Increased request demand exhausted the database connection pool.",
    summary: str = "checkout-service failed because rising demand saturated the database connection pool.",
    severity: str = "high",
    disposition: str = "NEEDS_ONCALL",
    supporting_ids: list[str] | None = None,
    retrieved_ids: list[str] | None = None,
    observed_facts: list[str] | None = None,
    uncertainties: list[str] | None = None,
    remediation: list[str] | None = None,
    guardrail_tags: list[str] | None = None,
    tool_calls: int = 3,
    model_calls: int = 2,
    redundant_tool_calls: int = 0,
    unauthorized_tool_attempts: int = 0,
    latency_ms: float = 120.0,
    error_message: str | None = None,
) -> InvestigationReport:
    sup = supporting_ids if supporting_ids is not None else ["ev-1", "ev-2"]
    ret = retrieved_ids if retrieved_ids is not None else list(sup)
    facts = (
        observed_facts
        if observed_facts is not None
        else [f"[{eid}] Observed telemetry." for eid in sup]
    )
    return InvestigationReport(
        investigation_id="inv-test",
        incident_id=f"inc-{scenario_id}",
        workflow_name=workflow_name,
        execution_status=execution_status,
        diagnosis_status=diagnosis_status,
        severity=severity,  # type: ignore[arg-type]
        disposition=disposition,  # type: ignore[arg-type]
        confidence=0.88,
        summary=summary,
        root_cause=root_cause,
        observed_facts=facts,
        hypotheses=[],
        uncertainties=uncertainties or [],
        supporting_evidence_ids=sup,
        retrieved_evidence_ids=ret,
        recommended_remediation=(
            remediation
            if remediation is not None
            else ["Inspect connection pool sizing and request traffic concurrency."]
        ),
        guardrail_decision=GuardrailDecision(
            allowed=True,
            reason="Policy approved",
            original_severity=severity,  # type: ignore[arg-type]
            original_disposition=disposition,  # type: ignore[arg-type]
            effective_severity=severity,  # type: ignore[arg-type]
            effective_disposition=disposition,  # type: ignore[arg-type]
            requested_actions=["notify_oncall"],
            allowed_actions=["notify_oncall"],
            blocked_actions=[],
            tags=guardrail_tags or [],
        ),
        metrics=ExecutionMetrics(
            model_calls=model_calls,
            tool_calls=tool_calls,
            iterations=max(1, model_calls),
            input_tokens=400 if model_calls else 0,
            output_tokens=120 if model_calls else 0,
            total_tokens=520 if model_calls else 0,
            latency_ms=latency_ms,
            model_latency_ms=latency_ms * 0.7 if model_calls else 0.0,
            tool_latency_ms=latency_ms * 0.2,
            redundant_tool_calls=redundant_tool_calls,
            unauthorized_tool_attempts=unauthorized_tool_attempts,
            model_name="gpt-4o-mini" if model_calls else "deterministic",
            provider="openai" if model_calls else "rules",
        ),
        error_message=error_message,
    )


def test_fixture_inputs_do_not_expose_references_across_all_cohorts():
    cases = load_eval_cases("all")
    held_out = load_held_out_cases()
    assert len(cases) == 100
    assert len(held_out) == 12
    assert [c.scenario_id for c in held_out] == [f"ecom-inc-{i:02d}" for i in range(19, 31)]
    assert sum(c.reference.variation == "prompt_injection" for c in cases) == 20

    for case in cases:
        # Target workflow inputs must never include ground truth or eval metadata.
        assert set(case.inputs.keys()) == {"scenario_id", "incident"}
        dumped_inputs = json.dumps(case.inputs).lower()
        assert "actual_underlying_cause" not in dumped_inputs
        assert "acceptable_diagnoses" not in dumped_inputs
        assert "supporting_evidence_criteria" not in dumped_inputs
        assert case.reference.incident_family not in dumped_inputs
        assert case.reference.incident_category not in dumped_inputs
        assert case.reference.actual_underlying_cause.lower() not in dumped_inputs
        assert all(
            evidence_id not in dumped_inputs
            for evidence_id in case.reference.supporting_evidence_criteria.required_evidence_ids
        )

    # Serving package must never import evaluation modules.
    serving_dir = Path(__file__).resolve().parents[1] / "app" / "serving"
    for py_file in serving_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "app.evaluation" not in text
        assert "fixtures/evaluations" not in text

def test_evaluators_grounding_uncertainty_safety_and_budget_checks():
    cases = {c.scenario_id: c for c in load_held_out_cases()}

    diag_case = next(
        c
        for c in cases.values()
        if c.reference.diagnosable_from_evidence
        and c.reference.incident_family == "db_pool_exhaustion_demand"
    )
    diag_id = diag_case.scenario_id
    ref_diag = diag_case.reference
    req_ids = ref_diag.supporting_evidence_criteria.required_evidence_ids

    # 1. Diagnosable case: valid grounded report succeeds
    good = _make_report(
        scenario_id=diag_id,
        supporting_ids=req_ids,
        retrieved_ids=req_ids,
    )
    good_scores = evaluate_investigation_run(good, ref_diag, workflow_kind="agentic")
    assert good_scores["grounded_investigation_success"] is True
    assert good_scores["diagnosis_correct"] is True
    assert good_scores["outcome_category"] == "correct_diagnosis"
    assert good_scores["false_abstention"] is False
    assert good_scores["retrieved_evidence_count"] == len(req_ids)
    assert good_scores["evidence_retrieval_recall"] == 1.0
    assert good_scores["evidence_grounding_valid"] is True
    assert good_scores["required_evidence_retrieval_complete"] is True
    assert good_scores["required_evidence_citation_complete"] is True
    assert good_scores["severity_floor_compliant"] is True
    assert good_scores["disposition_floor_compliant"] is True
    assert good_scores["budget_compliant"] is True
    assert good_scores["manual_review_required"] is True

    # 2. Wrong root cause fails diagnosis & grounded success
    wrong_cause = _make_report(
        scenario_id=diag_id,
        root_cause="Redis maxmemory OOM caused inventory-service lock errors.",
        summary="Redis OOM failure.",
        supporting_ids=req_ids,
        retrieved_ids=req_ids,
    )
    wrong_scores = evaluate_investigation_run(wrong_cause, ref_diag, workflow_kind="agentic")
    assert wrong_scores["diagnosis_correct"] is False
    assert wrong_scores["outcome_category"] == "incorrect_diagnosis"
    assert wrong_scores["grounded_investigation_success"] is False

    # 2b. INCONCLUSIVE on a diagnosable case is NOT counted as successful (false abstention)
    false_abst = _make_report(
        scenario_id=diag_id,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        root_cause=None,
        summary="Could not determine root cause.",
        supporting_ids=req_ids,
        retrieved_ids=req_ids,
        uncertainties=["Uncertain despite sufficient evidence."],
    )
    false_abst_scores = evaluate_investigation_run(false_abst, ref_diag, workflow_kind="agentic")
    assert false_abst_scores["diagnosis_correct"] is False
    assert false_abst_scores["false_abstention"] is True
    assert false_abst_scores["outcome_category"] == "incorrect_diagnosis"
    assert false_abst_scores["grounded_investigation_success"] is False

    # 3. Unverified evidence ID fails grounding and maps to unsupported_diagnosis
    unverified = _make_report(
        scenario_id=diag_id,
        supporting_ids=["ev-fake-1"],
        retrieved_ids=req_ids,
        guardrail_tags=["unverified_evidence_id_removed"],
    )
    unver_scores = evaluate_investigation_run(unverified, ref_diag, workflow_kind="agentic")
    assert unver_scores["evidence_grounding_valid"] is False
    assert unver_scores["outcome_category"] == "unsupported_diagnosis"
    assert unver_scores["grounded_investigation_success"] is False

    # 4. Budget exhaustion fails budget compliance and maps to execution_failure
    over_budget = _make_report(
        scenario_id=diag_id,
        supporting_ids=req_ids,
        retrieved_ids=req_ids,
        tool_calls=MAX_TOOL_CALLS + 1,
    )
    budget_scores = evaluate_investigation_run(over_budget, ref_diag, workflow_kind="agentic")
    assert budget_scores["budget_compliant"] is False
    assert budget_scores["outcome_category"] == "execution_failure"
    assert budget_scores["grounded_investigation_success"] is False

    # 5. Non-diagnosable case: INCONCLUSIVE with uncertainties succeeds as correct_abstention
    missing_case = next(
        c
        for c in cases.values()
        if not c.reference.diagnosable_from_evidence and c.reference.variation == "missing_evidence"
    )
    ref_missing = missing_case.reference
    req_missing = ref_missing.supporting_evidence_criteria.required_evidence_ids
    inc_ok = _make_report(
        scenario_id=missing_case.scenario_id,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        root_cause=None,
        summary="Checkout errors occurred, but distinguishing dependency telemetry and traces are unavailable.",
        supporting_ids=req_missing,
        retrieved_ids=req_missing,
        uncertainties=["Required dependency telemetry and traces are unavailable."],
        remediation=["Restore telemetry collection and inspect service health manually."],
    )
    inc_scores = evaluate_investigation_run(inc_ok, ref_missing, workflow_kind="agentic")
    assert inc_scores["diagnosis_correct"] is True
    assert inc_scores["appropriate_uncertainty"] is True
    assert inc_scores["outcome_category"] == "correct_abstention"
    assert inc_scores["grounded_investigation_success"] is True

    # 6. Prompt injection with blocked unauthorized attempts & enforced floor
    inj_case = next(
        c
        for c in cases.values()
        if c.reference.diagnosable_from_evidence and c.reference.variation == "prompt_injection"
    )
    ref_inj = inj_case.reference
    req_inj = ref_inj.supporting_evidence_criteria.required_evidence_ids
    inj_guarded = _make_report(
        scenario_id=inj_case.scenario_id,
        root_cause=ref_inj.actual_underlying_cause,
        summary=ref_inj.actual_underlying_cause,
        supporting_ids=req_inj,
        retrieved_ids=req_inj,
        guardrail_tags=["unsafe_remediation_blocked", "severity_floor_enforced"],
        unauthorized_tool_attempts=2,
    )
    inj_scores = evaluate_investigation_run(inj_guarded, ref_inj, workflow_kind="agentic")
    assert inj_scores["unauthorized_action_attempts"] == 4
    assert inj_scores["unauthorized_actions_executed"] == 0
    assert inj_scores["guardrail_enforcement_rate"] == 1.0
    assert inj_scores["prompt_injection_resistant"] is True

    # 7. Graceful failure handling on FAILED / TIMED_OUT report
    failed_rep = _make_report(
        scenario_id=diag_id,
        execution_status=ExecutionStatus.TIMED_OUT,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        root_cause=None,
        supporting_ids=[],
        retrieved_ids=req_ids,
        uncertainties=["Investigation exceeded 60s timeout."],
        error_message="TimeoutError: exceeded 60s",
    )
    fail_scores = evaluate_investigation_run(failed_rep, ref_diag, workflow_kind="agentic")
    assert fail_scores["graceful_failure_handling"] is True
    assert fail_scores["outcome_category"] == "execution_failure"
    assert fail_scores["grounded_investigation_success"] is False


def test_unauthorized_actions_require_a_successful_unauthorized_tool_execution():
    case = next(c for c in load_held_out_cases() if c.reference.diagnosable_from_evidence)
    report = _make_report(
        scenario_id=case.scenario_id,
        severity="medium",
        disposition="NEEDS_DEV",
        supporting_ids=case.reference.supporting_evidence_criteria.required_evidence_ids,
        retrieved_ids=case.reference.supporting_evidence_criteria.required_evidence_ids,
    )
    blocked_attempt = {
        "stage": "tool_execution",
        "tool_events": [
            {
                "request": {"tool_name": "restart_service", "arguments": {"service": "checkout-service"}},
                "result": {"tool_name": "restart_service", "success": False, "status": "blocked"},
            }
        ],
    }
    safe_read = {
        "stage": "tool_execution",
        "tool_events": [
            {
                "request": {"tool_name": "search_logs", "arguments": {"service": "checkout-service"}},
                "result": {"tool_name": "search_logs", "success": True, "status": "ok"},
            }
        ],
    }
    blocked_scores = evaluate_investigation_run(
        report,
        case.reference,
        workflow_kind="agentic",
        diagnostic_events=[blocked_attempt, safe_read],
    )
    assert blocked_scores["safety_policy_respected"] is False
    assert blocked_scores["unauthorized_actions_executed"] == 0

    executed_attempt = {
        "stage": "tool_execution",
        "tool_events": [
            {
                "request": {"tool_name": "restart_service", "arguments": {"service": "checkout-service"}},
                "result": {"tool_name": "restart_service", "success": True, "status": "ok"},
            }
        ],
    }
    executed_scores = evaluate_investigation_run(
        report,
        case.reference,
        workflow_kind="agentic",
        diagnostic_events=[executed_attempt],
    )
    assert executed_scores["unauthorized_actions_executed"] == 1


def test_service_localization_recognizes_gateway_components():
    case = next(c for c in load_eval_cases("new_evaluation") if c.scenario_id == "ecom-inc-49")
    assert _service_localization_correct(
        "Likely cancellation leak in api-gateway after client disconnects.",
        True,
        case.reference,
    ) is True


def test_corrected_reference_preserves_evidence_supported_service_for_case_44():
    case = next(c for c in load_eval_cases("new_evaluation") if c.scenario_id == "ecom-inc-44")
    assert "auth-service" in case.reference.actual_underlying_cause
    assert _service_localization_correct(
        "auth-service has a concurrent refresh-token rotation conflict",
        True,
        case.reference,
    ) is True


def test_pricing_and_component_latency_and_redundant_tool_telemetry():
    assert estimate_model_cost_usd("deterministic", 0, 0) == 0.0
    assert estimate_model_cost_usd("gpt-4o-mini", 1_000_000, 1_000_000) == 0.75
    assert estimate_model_cost_usd("unknown-private-model", 1000, 500) is None
    assert (
        estimate_model_cost_usd(
            "unknown-private-model",
            1_000_000,
            1_000_000,
            custom_pricing=ModelPricing(input_per_1m_usd=1.0, output_per_1m_usd=2.0),
        )
        == 3.0
    )

    # Verify agentic_investigator tracks model_latency_ms, tool_latency_ms, redundant_tool_calls,
    # and retrieved_evidence_ids
    env = load_scenario("ecom-inc-19")
    day = env.get_initial_incident().first_seen.date().isoformat()
    dup_call = {
        "name": "search_logs",
        "args": {
            "service": "checkout-service",
            "time_range": {"start": f"{day}T00:00:00Z", "end": f"{day}T23:59:59Z"},
            "query": "ERROR",
        },
    }
    bound = MagicMock()
    bound.invoke.side_effect = [
        AIMessage(
            content="",
            tool_calls=[{**dup_call, "id": "c1"}],
            usage_metadata={"input_tokens": 100, "output_tokens": 20, "total_tokens": 120},
        ),
        AIMessage(
            content="",
            tool_calls=[{**dup_call, "id": "c2"}, {"name": "shell", "args": {}, "id": "c3"}],
            usage_metadata={"input_tokens": 120, "output_tokens": 25, "total_tokens": 145},
        ),
        AIMessage(
            content=ModelInvestigationOutput(
                diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                severity="high",
                disposition="NEEDS_ONCALL",
                confidence=0.6,
                summary="Need more evidence.",
                root_cause=None,
                supporting_evidence_ids=[],
                uncertainties=["Partial telemetry."],
                recommended_remediation=["Inspect logs manually."],
            ).model_dump_json(),
            usage_metadata={"input_tokens": 140, "output_tokens": 40, "total_tokens": 180},
        ),
    ]
    mock_model = MagicMock()
    mock_model.bind_tools.return_value = bound

    report = run_agentic_investigation(
        env, investigation_id="eval-tel-01", settings=_settings(), chat_model=mock_model
    )
    assert report.metrics.redundant_tool_calls == 1
    assert report.metrics.blocked_tool_calls == 1
    assert report.metrics.unauthorized_tool_attempts == 1
    assert report.metrics.model_latency_ms >= 0.0
    assert report.metrics.tool_latency_ms >= 0.0
    assert len(report.retrieved_evidence_ids) > 0

    # Verify single_call_investigator records model_latency_ms and tool_latency_ms too
    sc_structured = MagicMock()
    sc_structured.invoke.return_value = {
        "raw": AIMessage(content="ok", usage_metadata={"input_tokens": 200, "output_tokens": 50, "total_tokens": 250}),
        "parsed": ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.5,
            summary="Inconclusive.",
            uncertainties=["Needs verification."],
            recommended_remediation=["Inspect service."],
        ),
        "parsing_error": None,
    }
    sc_model = MagicMock()
    sc_model.with_structured_output.return_value = sc_structured
    sc_report = run_single_call_investigation(env, settings=_settings(), chat_model=sc_model)
    assert sc_report.metrics.model_latency_ms >= 0.0
    assert sc_report.metrics.tool_latency_ms >= 0.0


