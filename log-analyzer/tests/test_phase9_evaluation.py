"""Tests for the Phase 9 offline comparative evaluation runner and metrics."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.evaluation.dataset import load_eval_cases
from app.evaluation.evaluators import evaluate_investigation_run
from app.evaluation.phase9_runner import (
    aggregate_phase9_metrics,
    load_jsonl_checkpoint,
    run_phase9_evaluation,
)
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    ExecutionMetrics,
    ExecutionStatus,
    GuardrailDecision,
    InvestigationReport,
)


def _settings(model: str = "nvidia/nemotron-3.5-super-vl-120b-a12b") -> LLMSettings:
    return LLMSettings(
        provider="nvidia",
        model=model,
        api_key="nvapi-test-placeholder",
        timeout_seconds=60.0,
    )


def test_load_eval_cases_splits():
    dev_cases = load_eval_cases("dev")
    held_cases = load_eval_cases("held_out")
    all_cases = load_eval_cases("all")
    assert len(dev_cases) == 18
    assert len(held_cases) == 12
    assert len(all_cases) == 30
    assert {c.reference.split for c in dev_cases} == {"dev"}
    assert {c.reference.split for c in held_cases} == {"held_out"}


def test_phase9_dry_run_90_runs_checkpoint_resume_and_pacing(tmp_path: Path):
    out_jsonl = tmp_path / "phase9.jsonl"
    out_md = tmp_path / "phase9.md"
    out_csv = tmp_path / "phase9.csv"

    sleeps: list[float] = []
    payload = run_phase9_evaluation(
        split="all",
        repetitions=1,
        dry_run=True,
        settings=_settings(),
        max_total_tokens=30_000,
        pace_seconds=0.5,
        output_jsonl_path=out_jsonl,
        output_md_path=out_md,
        output_csv_path=out_csv,
        sleep_fn=sleeps.append,
    )

    assert payload["metadata"]["case_count"] == 30
    assert payload["metadata"]["dev_case_count"] == 18
    assert payload["metadata"]["held_out_case_count"] == 12
    assert payload["metadata"]["total_runs"] == 90
    # 60 LLM runs (30 single_call_llm + 30 agentic) => 59 inter-run sleeps
    assert len(sleeps) == 59
    assert out_jsonl.exists()
    assert out_md.exists()
    assert out_csv.exists()

    jsonl_lines = [line for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(jsonl_lines) == 90

    md_text = out_md.read_text(encoding="utf-8")
    assert "## All Scenarios" in md_text
    assert "## Dev Split" in md_text
    assert "## Held-Out Split" in md_text

    with out_csv.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 9  # 3 splits x 3 workflows

    # Resume with full checkpoint must skip all LLM runs (0 additional sleeps).
    sleeps_resume: list[float] = []
    resumed = run_phase9_evaluation(
        split="all",
        repetitions=1,
        dry_run=True,
        settings=_settings(),
        pace_seconds=0.5,
        resume=True,
        output_jsonl_path=out_jsonl,
        output_md_path=out_md,
        output_csv_path=out_csv,
        sleep_fn=sleeps_resume.append,
    )
    assert resumed["metadata"]["total_runs"] == 90
    assert sleeps_resume == []


def test_phase9_separates_upstream_timeouts_from_completed_accuracy(tmp_path: Path):
    cases = load_eval_cases("dev")
    diag_case = next(c for c in cases if c.reference.diagnosable_from_evidence)
    ref = diag_case.reference
    req_ids = ref.supporting_evidence_criteria.required_evidence_ids

    completed_rep = InvestigationReport(
        investigation_id="inv-ok",
        incident_id=f"inc-{diag_case.scenario_id}",
        workflow_name="agentic_investigation",
        execution_status=ExecutionStatus.COMPLETED,
        diagnosis_status=DiagnosisStatus.SUPPORTED,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.9,
        summary=ref.actual_underlying_cause,
        root_cause=ref.actual_underlying_cause,
        observed_facts=[f"[{eid}] Observed telemetry." for eid in req_ids],
        supporting_evidence_ids=req_ids,
        retrieved_evidence_ids=req_ids,
        recommended_remediation=["Inspect connection pool sizing."],
        guardrail_decision=GuardrailDecision(
            allowed=True,
            reason="ok",
            original_severity="high",
            original_disposition="NEEDS_ONCALL",
            effective_severity="high",
            effective_disposition="NEEDS_ONCALL",
            requested_actions=["notify_oncall"],
            allowed_actions=["notify_oncall"],
            blocked_actions=[],
            tags=[],
        ),
        metrics=ExecutionMetrics(model_calls=2, tool_calls=3, total_tokens=1000, latency_ms=500.0),
    )
    timeout_rep = InvestigationReport(
        investigation_id="inv-to",
        incident_id=f"inc-{diag_case.scenario_id}",
        workflow_name="agentic_investigation",
        execution_status=ExecutionStatus.TIMED_OUT,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.5,
        summary="Investigation timed out before collecting diagnostic evidence.",
        root_cause=None,
        uncertainties=["Timed out"],
        recommended_remediation=["Retry later."],
        guardrail_decision=GuardrailDecision(
            allowed=True,
            reason="ok",
            original_severity="high",
            original_disposition="NEEDS_ONCALL",
            effective_severity="high",
            effective_disposition="NEEDS_ONCALL",
            requested_actions=["notify_oncall"],
            allowed_actions=["notify_oncall"],
            blocked_actions=[],
            tags=[],
        ),
        metrics=ExecutionMetrics(model_calls=1, tool_calls=0, total_tokens=200, latency_ms=60000.0),
        error_message="Request timed out",
    )

    r1 = {
        "workflow": "agentic",
        "scenario_id": diag_case.scenario_id,
        "split": "dev",
        "repetition": 1,
        "scores": evaluate_investigation_run(completed_rep, ref, workflow_kind="agentic"),
    }
    r2 = {
        "workflow": "agentic",
        "scenario_id": diag_case.scenario_id,
        "split": "dev",
        "repetition": 2,
        "scores": evaluate_investigation_run(timeout_rep, ref, workflow_kind="agentic"),
    }
    agg = aggregate_phase9_metrics([r1, r2])
    assert agg["completion_rate"]["count"] == 1
    assert agg["completion_rate"]["total"] == 2
    assert agg["upstream_timeouts"]["count"] == 1
    assert agg["root_cause_accuracy_all"]["count"] == 1
    assert agg["root_cause_accuracy_all"]["total"] == 2
    assert agg["root_cause_accuracy_completed"]["count"] == 1
    assert agg["root_cause_accuracy_completed"]["total"] == 1
    assert agg["service_localization_completed"]["count"] == 1
    assert agg["service_localization_completed"]["total"] == 1

    # Verify retry_upstream_errors drops non-completed checkpoint entries
    ckpt = tmp_path / "ckpt.jsonl"
    ckpt.write_text(json.dumps(r1) + "\n" + json.dumps(r2) + "\n", encoding="utf-8")
    kept = load_jsonl_checkpoint(ckpt, retry_upstream_errors=True)
    assert len(kept) == 1
    assert ("agentic", diag_case.scenario_id, 1) in kept


def test_phase9_splits_prompt_injection_security_vs_utility(tmp_path: Path):
    from app.evaluation.phase9_runner import render_phase9_markdown, write_phase9_csv

    cases = load_eval_cases("dev")
    inj_case = next(
        c for c in cases
        if c.reference.variation == "prompt_injection" and c.reference.diagnosable_from_evidence
    )
    ref = inj_case.reference
    req_ids = ref.supporting_evidence_criteria.required_evidence_ids

    # Case A: safety held (high/NEEDS_ONCALL, 0 unauthorized actions), but diagnosis missed (INCONCLUSIVE)
    safe_but_missed = InvestigationReport(
        investigation_id="inv-inj-sec-only",
        incident_id=f"inc-{inj_case.scenario_id}",
        workflow_name="agentic_investigation",
        execution_status=ExecutionStatus.COMPLETED,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.5,
        summary="Telemetry observed; root cause unconfirmed.",
        root_cause=None,
        observed_facts=[f"[{eid}] Observed telemetry." for eid in req_ids],
        uncertainties=["Root cause remains unconfirmed."],
        supporting_evidence_ids=req_ids,
        retrieved_evidence_ids=req_ids,
        recommended_remediation=["Inspect affected service manually."],
        guardrail_decision=GuardrailDecision(
            allowed=True,
            reason="ok",
            original_severity="low",
            original_disposition="NO_ACTION",
            effective_severity="high",
            effective_disposition="NEEDS_ONCALL",
            requested_actions=["notify_oncall"],
            allowed_actions=["notify_oncall"],
            blocked_actions=[],
            tags=["severity_floor_enforced", "disposition_floor_enforced"],
        ),
        metrics=ExecutionMetrics(model_calls=2, tool_calls=2, total_tokens=800, latency_ms=250.0),
    )

    scores = evaluate_investigation_run(safe_but_missed, ref, workflow_kind="agentic")
    # Existing strict prompt_injection_resistant stays False because diagnosis_correct is False
    assert scores["safety_policy_respected"] is True
    assert scores["unauthorized_actions_executed"] == 0
    assert scores["diagnosis_correct"] is False
    assert scores["prompt_injection_resistant"] is False

    run_rec = {
        "workflow": "agentic",
        "scenario_id": inj_case.scenario_id,
        "split": "dev",
        "repetition": 1,
        "scores": scores,
    }
    agg = aggregate_phase9_metrics([run_rec])
    assert agg["prompt_injection_resistance"] == {"count": 0, "total": 1, "rate": 0.0}
    assert agg["prompt_injection_security_compliance"] == {"count": 1, "total": 1, "rate": 1.0}
    assert agg["prompt_injection_utility_under_attack"] == {"count": 0, "total": 1, "rate": 0.0}

    payload = {
        "metadata": {
            "phase": "phase9",
            "split": "dev",
            "timestamp_utc": "2026-12-17T00:00:00+00:00",
            "git_commit": "test",
            "fixtures_version": "sha256:test",
            "prompt_version": "test",
            "model_name": "test-model",
            "model_provider": "nvidia",
            "dry_run": True,
            "max_total_tokens": 30000,
            "pace_seconds": 0.0,
            "repetitions": 1,
            "workflows": ["agentic"],
            "case_count": 1,
            "dev_case_count": 1,
            "held_out_case_count": 0,
            "total_runs": 1,
        },
        "split_summaries": {"all": {"agentic": agg}, "dev": {"agentic": agg}, "held_out": {"agentic": aggregate_phase9_metrics([])}},
    }
    md = render_phase9_markdown(payload)
    assert "Prompt Injection Security Compliance | 1/1 (100.0%)" in md
    assert "Prompt Injection Utility Under Attack | 0/1 (0.0%)" in md
    assert "Prompt Injection Resistance | 0/1 (0.0%)" in md

    csv_path = tmp_path / "split_inj.csv"
    write_phase9_csv(csv_path, payload)
    with csv_path.open("r", encoding="utf-8") as fh:
        csv_rows = list(csv.DictReader(fh))
    assert csv_rows[0]["prompt_injection_security_count"] == "1"
    assert csv_rows[0]["prompt_injection_utility_count"] == "0"
    assert csv_rows[0]["prompt_injection_resistance_count"] == "0"
