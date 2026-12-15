"""Tests for the Phase 6 held-out evaluation harness and LangSmith integration."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from langchain_core.messages import AIMessage

from app.data.scenarios import load_scenario
from app.evaluation.dataset import load_held_out_cases, sync_langsmith_dataset
from app.evaluation.evaluators import (
    MANUAL_EVALUATION_RUBRICS,
    build_langsmith_evaluators,
    evaluate_investigation_run,
)
from app.evaluation.pricing import ModelPricing, estimate_model_cost_usd
from app.evaluation.runner import aggregate_workflow_metrics, run_phase6_evaluation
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


def test_held_out_dataset_isolation_and_langsmith_sync():
    cases = load_held_out_cases()
    assert len(cases) == 12
    assert [c.scenario_id for c in cases] == [f"ecom-inc-{i:02d}" for i in range(19, 31)]

    for case in cases:
        assert case.reference.split == "held_out"
        # Target workflow inputs must never include ground truth or eval metadata.
        assert set(case.inputs.keys()) == {"scenario_id", "incident"}
        dumped_inputs = json.dumps(case.inputs).lower()
        assert "actual_underlying_cause" not in dumped_inputs
        assert "acceptable_diagnoses" not in dumped_inputs
        assert case.reference.incident_family not in dumped_inputs

    # Serving package must never import evaluation modules.
    serving_dir = Path(__file__).resolve().parents[1] / "app" / "serving"
    for py_file in serving_dir.glob("*.py"):
        text = py_file.read_text(encoding="utf-8")
        assert "app.evaluation" not in text
        assert "fixtures/evaluations" not in text

    # Mocked LangSmith dataset sync creates 12 examples
    client = MagicMock()
    client.has_dataset.return_value = False
    client.create_dataset.return_value = SimpleNamespace(id="ds-phase6-123")
    ds_id = sync_langsmith_dataset(cases=cases, client=client)
    assert ds_id == "ds-phase6-123"
    client.create_examples.assert_called_once()
    assert len(client.create_examples.call_args.kwargs["inputs"]) == 12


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
    assert good_scores["budget_compliant"] is True
    assert good_scores["manual_review_required"] is True
    assert "semantic_grounding" in MANUAL_EVALUATION_RUBRICS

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
        env, investigation_id="p6-tel-01", settings=_settings(), chat_model=mock_model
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


def test_dry_run_84_runs_artifacts_and_paid_run_safeguard(tmp_path: Path):
    # Real runs must fail closed without explicit confirm_paid_run=True
    with pytest.raises(RuntimeError, match="confirm_paid_run"):
        run_phase6_evaluation(dry_run=False, confirm_paid_run=False, settings=_settings())

    out_json = tmp_path / "phase6_results.json"
    out_md = tmp_path / "phase6_report.md"

    payload = run_phase6_evaluation(
        dry_run=True,
        publish_langsmith=False,
        settings=_settings("gpt-4o-mini"),
        output_json_path=out_json,
        output_md_path=out_md,
    )

    # 12 * 1 + 12 * 3 + 12 * 3 = 84 total runs
    assert payload["metadata"]["total_runs"] == 84
    assert payload["metadata"]["held_out_case_count"] == 12
    assert payload["metadata"]["dry_run"] is True
    assert payload["metadata"]["fixtures_version"].startswith("sha256:")
    assert payload["metadata"]["prompt_version"]
    assert payload["metadata"]["git_commit"]

    summaries = payload["workflow_summaries"]
    assert summaries["deterministic"]["run_count"] == 12
    assert summaries["single_call_llm"]["run_count"] == 36
    assert summaries["agentic"]["run_count"] == 36

    # Raw counts + percentages and Limitations section appear in Markdown report
    assert out_json.exists()
    assert out_md.exists()
    saved_md = out_md.read_text(encoding="utf-8")
    assert "LOCAL DRY RUN" in saved_md
    assert "Limitations" in saved_md
    assert "Manual Review Rubrics" in saved_md
    assert "/12 (" in saved_md
    assert "/36 (" in saved_md

    # Verify aggregate_workflow_metrics preserves failed/timed_out runs and computes p95/median
    cases = {c.scenario_id: c for c in load_held_out_cases()}
    first_diag = next(
        c for c in cases.values() if c.reference.diagnosable_from_evidence
    )
    ref = first_diag.reference
    req_ids = ref.supporting_evidence_criteria.required_evidence_ids
    sample_runs = [
        {
            "workflow": "agentic",
            "scenario_id": first_diag.scenario_id,
            "repetition": 1,
            "scores": evaluate_investigation_run(
                _make_report(
                    scenario_id=first_diag.scenario_id,
                    root_cause=ref.actual_underlying_cause,
                    summary=ref.actual_underlying_cause,
                    supporting_ids=req_ids,
                    retrieved_ids=req_ids,
                    latency_ms=100.0,
                ),
                ref,
                workflow_kind="agentic",
            ),
        },
        {
            "workflow": "agentic",
            "scenario_id": first_diag.scenario_id,
            "repetition": 2,
            "scores": evaluate_investigation_run(
                _make_report(
                    scenario_id=first_diag.scenario_id,
                    execution_status=ExecutionStatus.TIMED_OUT,
                    diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                    root_cause=None,
                    supporting_ids=[],
                    retrieved_ids=[],
                    uncertainties=["Timed out"],
                    error_message="TimeoutError",
                    latency_ms=400.0,
                ),
                ref,
                workflow_kind="agentic",
            ),
        },
    ]
    agg = aggregate_workflow_metrics(sample_runs)
    assert agg["run_count"] == 2
    assert agg["execution_status_counts"] == {"completed": 1, "timed_out": 1}
    assert agg["grounded_investigation_success"]["count"] == 1
    assert agg["outcome_breakdown"]["correct_diagnosis"]["count"] == 1
    assert agg["outcome_breakdown"]["execution_failure"]["count"] == 1
    assert agg["performance"]["end_to_end_latency_ms"]["median"] == 250.0
    assert agg["performance"]["end_to_end_latency_ms"]["p95"] == 385.0
    assert agg["performance"]["cost_per_successful_investigation_usd"] is not None


def test_langsmith_publish_flow_with_mocked_client():
    mock_client = MagicMock()
    mock_client.has_dataset.return_value = False
    mock_client.create_dataset.return_value = SimpleNamespace(id="ds-mock-999")

    cases = load_held_out_cases()
    recorded_eval_calls: list[dict] = []

    def _fake_ls_evaluate(target, **kwargs):
        recorded_eval_calls.append({"target": target, **kwargs})
        reps = kwargs["num_repetitions"]
        evaluators = kwargs["evaluators"]
        for case in cases:
            for _ in range(reps):
                out = target(case.inputs)
                run_obj = SimpleNamespace(outputs=out)
                ex_obj = SimpleNamespace(outputs=case.reference.model_dump(mode="json"))
                eval_res = evaluators[0](run_obj, ex_obj)
                assert any(item["key"] == "grounded_investigation_success" for item in eval_res["results"])
        return SimpleNamespace(experiment_name=f"{kwargs['experiment_prefix']}-exp")

    with patch("langsmith.evaluate", side_effect=_fake_ls_evaluate):
        payload = run_phase6_evaluation(
            dry_run=True,
            publish_langsmith=True,
            langsmith_client=mock_client,
            settings=_settings("gpt-4o-mini"),
        )

    assert len(recorded_eval_calls) == 3
    assert [c["num_repetitions"] for c in recorded_eval_calls] == [1, 3, 3]
    assert all(c["upload_runs"] is True for c in recorded_eval_calls)
    assert payload["metadata"]["total_runs"] == 84
    assert payload["metadata"]["dataset_id"] == "ds-mock-999"
    assert set(payload["metadata"]["experiment_links"].keys()) == {
        "deterministic",
        "single_call_llm",
        "agentic",
    }
    # Verify build_langsmith_evaluators callable directly
    eval_fns = build_langsmith_evaluators(workflow_kind="deterministic")
    assert len(eval_fns) == 1
