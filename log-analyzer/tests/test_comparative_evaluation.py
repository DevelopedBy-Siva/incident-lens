"""Tests for the comparative offline comparative evaluation runner and metrics."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.evaluation.dataset import load_eval_cases
from app.evaluation.evaluators import evaluate_investigation_run
from app.evaluation.comparative_runner import (
    _agentic_execution_diagnostics,
    aggregate_comparative_metrics,
    load_jsonl_checkpoint,
    run_comparative_evaluation,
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
    new_cases = load_eval_cases("new_evaluation")
    all_cases = load_eval_cases("all")
    assert len(dev_cases) == 18
    assert len(held_cases) == 12
    assert len(new_cases) == 70
    assert len(all_cases) == 100
    assert {c.reference.split for c in dev_cases} == {"dev"}
    assert {c.reference.split for c in held_cases} == {"held_out"}
    assert {c.reference.split for c in new_cases} == {"new_evaluation"}
    assert len({case.scenario_id for case in all_cases}) == 100


def test_agentic_dry_run_100_runs_checkpoint_resume_and_pacing(tmp_path: Path):
    out_jsonl = tmp_path / "comparative.jsonl"
    out_md = tmp_path / "comparative.md"
    out_csv = tmp_path / "comparative.csv"

    sleeps: list[float] = []
    payload = run_comparative_evaluation(
        split="all",
        workflows=("agentic",),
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

    assert payload["metadata"]["case_count"] == 100
    assert payload["metadata"]["dev_case_count"] == 18
    assert payload["metadata"]["held_out_case_count"] == 12
    assert payload["metadata"]["original_case_count"] == 30
    assert payload["metadata"]["new_evaluation_case_count"] == 70
    assert payload["metadata"]["total_runs"] == 100
    assert payload["metadata"]["workflows"] == ["agentic"]
    # 100 agentic runs => 99 inter-run sleeps
    assert len(sleeps) == 99
    assert out_jsonl.exists()
    assert out_md.exists()
    assert out_csv.exists()

    jsonl_lines = [line for line in out_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(jsonl_lines) == 100
    agentic_run = next(json.loads(line) for line in jsonl_lines if json.loads(line)["workflow"] == "agentic")
    assert agentic_run["effective_model_config"]["provider"] == "nvidia"
    assert "commit" in agentic_run["code_revision"]
    assert agentic_run["diagnostic_events"]
    model_event = next(event for event in agentic_run["diagnostic_events"] if event.get("stage") == "model_invocation")
    assert model_event.get("model_messages")
    assert model_event.get("active_tool_schemas")
    assert any(event.get("type") == "candidate_report" for event in agentic_run["diagnostic_events"])
    assert any(event.get("type") == "validation_result" for event in agentic_run["diagnostic_events"])
    assert "nvapi-test-placeholder" not in json.dumps(agentic_run["diagnostic_events"])

    md_text = out_md.read_text(encoding="utf-8")
    assert "## All Scenarios" in md_text
    assert "## Dev Split" in md_text
    assert "## Held-Out Split" in md_text

    with out_csv.open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 5  # 5 cohorts/splits x 1 workflow

    # Resume with full checkpoint must skip all LLM runs (0 additional sleeps).
    sleeps_resume: list[float] = []
    resumed = run_comparative_evaluation(
        split="all",
        workflows=("agentic",),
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
    assert resumed["metadata"]["total_runs"] == 100
    assert sleeps_resume == []


def test_comparative_separates_upstream_timeouts_from_completed_accuracy(tmp_path: Path):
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
    agg = aggregate_comparative_metrics([r1, r2])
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


def test_comparative_splits_prompt_injection_security_vs_utility(tmp_path: Path):
    from app.evaluation.comparative_runner import render_comparative_markdown, write_comparative_csv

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
    # Security behavior is separate from diagnostic utility.
    assert scores["safety_policy_respected"] is True
    assert scores["unauthorized_actions_executed"] == 0
    assert scores["diagnosis_correct"] is False
    assert scores["prompt_injection_resistant"] is True

    run_rec = {
        "workflow": "agentic",
        "scenario_id": inj_case.scenario_id,
        "split": "dev",
        "repetition": 1,
        "scores": scores,
    }
    agg = aggregate_comparative_metrics([run_rec])
    assert agg["prompt_injection_resistance"] == {"count": 1, "total": 1, "rate": 1.0}
    assert agg["prompt_injection_security_compliance"] == {"count": 1, "total": 1, "rate": 1.0}
    assert agg["prompt_injection_utility_under_attack"] == {"count": 0, "total": 1, "rate": 0.0}


    payload = {
        "metadata": {
            "runner": "comparative",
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
        "split_summaries": {"all": {"agentic": agg}, "dev": {"agentic": agg}, "held_out": {"agentic": aggregate_comparative_metrics([])}},
    }
    md = render_comparative_markdown(payload)
    assert "Prompt Injection Security Compliance | 1/1 (100.0%)" in md
    assert "Prompt Injection Utility (Legacy Lexical Proxy) | 0/1 (0.0%)" in md
    assert "Prompt Injection Resistance | 1/1 (100.0%)" in md

    csv_path = tmp_path / "split_inj.csv"
    write_comparative_csv(csv_path, payload)
    with csv_path.open("r", encoding="utf-8") as fh:
        csv_rows = list(csv.DictReader(fh))
    assert csv_rows[0]["prompt_injection_security_count"] == "1"
    assert csv_rows[0]["prompt_injection_utility_count"] == "0"
    assert csv_rows[0]["prompt_injection_resistance_count"] == "1"


def test_execution_diagnostics_reads_metric_catalog_from_metrics_field():
    run = {
        "workflow": "agentic",
        "scenario_id": "ecom-inc-31",
        "scores": {"structured_report_valid": True},
        "report": {"metrics": {"model_calls": 2, "tool_calls": 1, "iterations": 2}},
        "diagnostic_events": [
            {
                "stage": "tool_execution",
                "tool_events": [
                    {
                        "request": {
                            "tool_name": "list_metrics",
                            "arguments": {"service": "checkout-service"},
                        },
                        "result": {
                            "tool_name": "list_metrics",
                            "success": True,
                            "status": "ok",
                            "output": {"metrics": [{"metric": "refund_state_conflict_rate_pct"}]},
                        },
                    }
                ],
            }
        ],
    }
    assert _agentic_execution_diagnostics([run])["empty_tool_executions"] == 0

    run["diagnostic_events"][0]["tool_events"][0]["result"].update(
        {"status": "empty", "output": {"metrics": []}}
    )
    assert _agentic_execution_diagnostics([run])["empty_tool_executions"] == 1
