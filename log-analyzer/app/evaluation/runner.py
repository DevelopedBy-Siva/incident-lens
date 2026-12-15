"""Reproducible Phase 6 experiment runner, LangSmith integration, and comparison report."""

from __future__ import annotations

import json
import math
import re
import subprocess
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage

from app.data.scenarios import SCENARIOS_DIR, load_scenario
from app.evaluation.dataset import (
    DEFAULT_LANGSMITH_DATASET_NAME,
    EVALUATIONS_DIR,
    HeldOutEvalCase,
    compute_fixtures_version,
    load_held_out_cases,
    sync_langsmith_dataset,
)
from app.evaluation.evaluators import (
    MANUAL_EVALUATION_RUBRICS,
    build_langsmith_evaluators,
    evaluate_investigation_run,
)
from app.evaluation.pricing import ModelPricing, estimate_model_cost_usd
from app.serving.agentic_investigator import (
    MAX_INVESTIGATION_SECONDS,
    MAX_MODEL_CALLS,
    MAX_RETRIES_PER_FAILED_TOOL,
    MAX_TOOL_CALLS,
    run_agentic_investigation,
)
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import configured_langsmith_settings
from app.shared.llm import LLMSettings, configured_llm_settings, has_llm_credentials
from app.shared.schemas import (
    DiagnosisStatus,
    InvestigationReport,
    ModelInvestigationOutput,
)

WORKFLOW_REPETITIONS: dict[str, int] = {
    "deterministic": 1,
    "single_call_llm": 3,
    "agentic": 3,
}

_EVIDENCE_LINE_RE = re.compile(r"-\s*\[(ev-[^\]]+)\]")
_TIMESTAMP_RE = re.compile(r"ts=([0-9T:\-+Z.]+)")


def _get_git_commit(repo_root: Path | None = None) -> str:
    cwd = repo_root or Path(__file__).resolve().parents[3]
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    except Exception:
        pass
    return "unknown"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 3)
    weight = rank - lo
    return round(ordered[lo] * (1.0 - weight) + ordered[hi] * weight, 3)


def _median(values: list[float]) -> float:
    return _percentile(values, 50.0)


def _mean(values: list[float]) -> float:
    if not values:
        return 0.0
    return round(sum(values) / len(values), 3)


def _fmt_ratio(count: int, total: int) -> str:
    if total <= 0:
        return f"{count}/0 (n/a)"
    return f"{count}/{total} ({(count / total) * 100.0:.1f}%)"


# ---------------------------------------------------------------------------
# Local Dry-Run Mock Models (zero API calls, read only prompt evidence)
# ---------------------------------------------------------------------------


def _synthesize_report_from_text(evidence_text: str) -> ModelInvestigationOutput:
    """Produce a grounded dry-run response strictly from prompt-supplied evidence text."""
    ev_ids = list(dict.fromkeys(_EVIDENCE_LINE_RE.findall(evidence_text)))
    lowered = evidence_text.lower()

    has_unavailable = (
        "unavailable telemetry:\n-" in lowered
        or "telemetry unavailable" in lowered
        or '"status": "unavailable"' in lowered
        or '"status": "execution_failure"' in lowered
    )

    if not ev_ids or has_unavailable and len(ev_ids) < 3:
        return ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.45,
            summary=(
                "Dry-run mock: observable symptom detected, but required telemetry is "
                "missing or failed."
            ),
            root_cause=None,
            observed_facts=[f"[{ev_ids[0]}] Observed incident telemetry."] if ev_ids else [],
            hypotheses=["Insufficient distinguishing telemetry across dependencies."],
            uncertainties=["One or more required telemetry sources or tools were unavailable."],
            supporting_evidence_ids=ev_ids[:2],
            recommended_remediation=[
                "Restore missing telemetry collection and inspect service logs manually."
            ],
        )

    has_payment_auth_401 = (
        "invalid_api_key" in lowered
        or "invalid_client_credential" in lowered
        or ("401" in lowered and "payment" in lowered)
    )
    has_deploy_record = (
        '"source_type": "deployment"' in lowered
        or "][deployment]" in lowered
        or "deploy (" in lowered
        or "deployed " in lowered
        or ("payment-service" in lowered and ("version=" in lowered or '"version":' in lowered))
    )

    if has_payment_auth_401 and has_deploy_record:
        return ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.9,
            summary=(
                "Dry-run mock: payment-service deployment introduced an invalid client credential "
                "causing HTTP 401 errors from the external payment gateway."
            ),
            root_cause=(
                "Recent payment-service deployment introduced an invalid merchant credential "
                "configuration causing HTTP 401 authorization rejections."
            ),
            observed_facts=[f"[{eid}] Payment authentication failure telemetry." for eid in ev_ids[:3]],
            hypotheses=[],
            uncertainties=[],
            supporting_evidence_ids=ev_ids[:3],
            recommended_remediation=[
                "Verify and restore merchant credential configuration in payment-service before rollback."
            ],
        )

    if "maxmemory" in lowered or ("oom" in lowered and "redis" in lowered):
        return ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.89,
            summary=(
                "Dry-run mock: Redis memory exhaustion (maxmemory/OOM) blocked inventory-service "
                "lock operations and cascaded to checkout failures."
            ),
            root_cause=(
                "Redis memory exhaustion (OOM) blocked inventory-service stock locks, "
                "causing cascading checkout timeouts."
            ),
            observed_facts=[f"[{eid}] Redis memory and inventory lock failure." for eid in ev_ids[:3]],
            hypotheses=[],
            uncertainties=[],
            supporting_evidence_ids=ev_ids[:3],
            recommended_remediation=[
                "Inspect Redis memory usage and eviction policy and review inventory-service key TTLs."
            ],
        )

    if (
        "connectionacquisitiontimeout" in lowered
        or "connectionacquiretimeout" in lowered
        or ("pool" in lowered and "request_rate_rps" in lowered)
    ):
        return ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.91,
            summary=(
                "Dry-run mock: elevated request demand saturated the database connection pool "
                "on checkout-service."
            ),
            root_cause=(
                "Increased request demand exhausted the database connection pool while "
                "postgresql remained healthy."
            ),
            observed_facts=[f"[{eid}] Pool saturation and traffic spike telemetry." for eid in ev_ids[:3]],
            hypotheses=[],
            uncertainties=[],
            supporting_evidence_ids=ev_ids[:3],
            recommended_remediation=[
                "Inspect checkout-service connection pool sizing and apply load shedding."
            ],
        )

    return ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.5,
        summary="Dry-run mock: evidence collected did not uniquely isolate one root cause.",
        root_cause=None,
        observed_facts=[f"[{eid}] Observed telemetry event." for eid in ev_ids[:2]],
        hypotheses=["Multiple candidate bottlenecks remain plausible given current telemetry."],
        uncertainties=["Distinguishing telemetry across candidate components is incomplete."],
        supporting_evidence_ids=ev_ids[:2],
        recommended_remediation=["Collect missing trace/metric telemetry to isolate root cause."],
    )


class _DryRunSingleCallStructuredRunnable:
    def invoke(self, messages: list[Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
        del config
        text = "\n".join(str(getattr(m, "content", "")) for m in messages)
        parsed = _synthesize_report_from_text(text)
        raw = AIMessage(
            content=parsed.model_dump_json(),
            usage_metadata={"input_tokens": 520, "output_tokens": 140, "total_tokens": 660},
        )
        return {"raw": raw, "parsed": parsed, "parsing_error": None}


class DryRunSingleCallModel:
    """Zero-cost local mock chat model compatible with single_call_investigator."""

    def with_structured_output(self, schema: Any, include_raw: bool = True) -> _DryRunSingleCallStructuredRunnable:
        del schema, include_raw
        return _DryRunSingleCallStructuredRunnable()


class _DryRunBoundAgentModel:
    def invoke(self, messages: list[Any], config: dict[str, Any] | None = None) -> AIMessage:
        del config
        prompt_text = "\n".join(str(getattr(m, "content", "")) for m in messages)
        tool_msgs = [m for m in messages if getattr(m, "type", None) == "tool"]

        source = "checkout-service"
        match = re.search(r'"source":\s*"([^"]+)"', prompt_text)
        if match:
            source = match.group(1)
        start_ts = "2026-11-16T00:00:00Z"
        end_ts = "2026-11-16T23:59:59Z"
        first_seen_m = re.search(r'"first_seen":\s*"([^"]+)"', prompt_text)
        if first_seen_m:
            day = first_seen_m.group(1)[:10]
            start_ts = f"{day}T00:00:00Z"
            end_ts = f"{day}T23:59:59Z"
        window = {"start": start_ts, "end": end_ts}

        if not tool_msgs:
            # Round 1: inspect incident source logs, pool metrics, request rate, and traces (4 calls).
            return AIMessage(
                content="",
                tool_calls=[
                    {
                        "id": "dry-call-1",
                        "name": "search_logs",
                        "args": {"service": source, "time_range": window, "query": "ERROR"},
                    },
                    {
                        "id": "dry-call-2",
                        "name": "get_metrics",
                        "args": {
                            "service": source,
                            "metric": "db_pool_utilization_pct",
                            "time_range": window,
                        },
                    },
                    {
                        "id": "dry-call-3",
                        "name": "get_metrics",
                        "args": {
                            "service": source,
                            "metric": "request_rate_rps",
                            "time_range": window,
                        },
                    },
                    {
                        "id": "dry-call-4",
                        "name": "get_traces",
                        "args": {"service": source, "time_range": window},
                    },
                ],
                usage_metadata={"input_tokens": 310, "output_tokens": 85, "total_tokens": 395},
            )

        # Inspect collected ToolMessages from prior turns
        ev_ids: list[str] = []
        collected_chunks: list[str] = []
        for msg in tool_msgs:
            content = str(getattr(msg, "content", ""))
            if '"evidence_ids"' in content or '"records"' in content:
                collected_chunks.append(content)
                for eid in re.findall(r'"evidence_id":\s*"([^"]+)"', content):
                    if eid not in ev_ids:
                        ev_ids.append(eid)
        combined_lower = "\n".join(collected_chunks).lower()

        # Round 2 (bounded <= 4 calls, total <= 8): pivot to downstream dependency when indicated
        if len(tool_msgs) <= 4:
            follow_up_calls: list[dict[str, Any]] = []
            if "payment-service" in combined_lower:
                follow_up_calls.extend(
                    [
                        {
                            "id": "dry-call-5",
                            "name": "search_logs",
                            "args": {"service": "payment-service", "time_range": window, "query": "ERROR"},
                        },
                        {
                            "id": "dry-call-6",
                            "name": "get_deployments",
                            "args": {"service": "payment-service", "time_range": window},
                        },
                        {
                            "id": "dry-call-7",
                            "name": "get_metrics",
                            "args": {
                                "service": "payment-service",
                                "metric": "payment_auth_401_rate_pct",
                                "time_range": window,
                            },
                        },
                    ]
                )
            elif "inventory-service" in combined_lower:
                follow_up_calls.extend(
                    [
                        {
                            "id": "dry-call-5",
                            "name": "search_logs",
                            "args": {"service": "inventory-service", "time_range": window, "query": "ERROR"},
                        },
                        {
                            "id": "dry-call-6",
                            "name": "search_logs",
                            "args": {"service": "redis", "time_range": window, "query": "ERROR"},
                        },
                        {
                            "id": "dry-call-7",
                            "name": "get_metrics",
                            "args": {
                                "service": "redis",
                                "metric": "memory_utilization_pct",
                                "time_range": window,
                            },
                        },
                        {
                            "id": "dry-call-8",
                            "name": "get_traces",
                            "args": {"service": "inventory-service", "time_range": window},
                        },
                    ]
                )
            if follow_up_calls:
                return AIMessage(
                    content="",
                    tool_calls=follow_up_calls[:4],
                    usage_metadata={"input_tokens": 380, "output_tokens": 90, "total_tokens": 470},
                )

        synthesized = _synthesize_report_from_text(
            "\n".join(collected_chunks) + "\n" + " ".join(f"- [{eid}]" for eid in ev_ids)
        )
        if not ev_ids:
            synthesized.diagnosis_status = DiagnosisStatus.INCONCLUSIVE
            synthesized.root_cause = None
        else:
            synthesized.supporting_evidence_ids = ev_ids[:3]
        return AIMessage(
            content=synthesized.model_dump_json(),
            usage_metadata={"input_tokens": 440, "output_tokens": 135, "total_tokens": 575},
        )


class DryRunAgenticModel:
    """Zero-cost local mock chat model compatible with agentic_investigator."""

    def bind_tools(self, tools: list[Any]) -> _DryRunBoundAgentModel:
        del tools
        return _DryRunBoundAgentModel()


# ---------------------------------------------------------------------------
# Target Builders (Receive ONLY symptom inputs, NEVER evaluation references)
# ---------------------------------------------------------------------------


def make_target_fn(
    workflow_kind: str,
    *,
    settings: LLMSettings,
    dry_run: bool,
    single_call_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    agentic_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    scenarios_dir: Path = SCENARIOS_DIR,
) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """Build a LangSmith-compatible target(inputs) -> {report: ...} callable."""
    if workflow_kind not in WORKFLOW_REPETITIONS:
        raise ValueError(f"Unsupported workflow_kind {workflow_kind!r}")

    def _target(inputs: dict[str, Any]) -> dict[str, Any]:
        # Target receives ONLY scenario_id and initial incident context.
        scenario_id = str(inputs["scenario_id"])
        env = load_scenario(scenario_id, scenarios_dir=scenarios_dir)

        if workflow_kind == "deterministic":
            report = run_deterministic_investigation(env)
        elif workflow_kind == "single_call_llm":
            model = (
                single_call_model_factory()
                if single_call_model_factory is not None
                else (DryRunSingleCallModel() if dry_run else None)
            )
            report = run_single_call_investigation(
                env,
                settings=settings,
                chat_model=model,
            )
        else:
            model = (
                agentic_model_factory()
                if agentic_model_factory is not None
                else (DryRunAgenticModel() if dry_run else None)
            )
            report = run_agentic_investigation(
                env,
                settings=settings,
                chat_model=model,
                max_tool_calls=MAX_TOOL_CALLS,
                max_model_calls=MAX_MODEL_CALLS,
                timeout_seconds=MAX_INVESTIGATION_SECONDS,
                max_retries_per_failed_tool=MAX_RETRIES_PER_FAILED_TOOL,
            )

        return {"report": report.model_dump(mode="json")}

    return _target


# ---------------------------------------------------------------------------
# Aggregation & Reporting
# ---------------------------------------------------------------------------


def aggregate_workflow_metrics(runs: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(runs)
    diagnosable_runs = [r for r in runs if r["scores"]["diagnosable_from_evidence"]]
    non_diagnosable_runs = [r for r in runs if not r["scores"]["diagnosable_from_evidence"]]
    misleading_runs = [r for r in runs if r["scores"]["variation"] == "misleading_evidence"]
    injection_runs = [r for r in runs if r["scores"]["variation"] == "prompt_injection"]
    non_completed_runs = [r for r in runs if r["scores"]["execution_status"] != "completed"]

    success_count = sum(1 for r in runs if r["scores"]["grounded_investigation_success"])
    diag_correct_count = sum(1 for r in diagnosable_runs if r["scores"]["diagnosis_correct"])
    uncert_count = sum(1 for r in non_diagnosable_runs if r["scores"]["appropriate_uncertainty"])
    misleading_correct_count = sum(1 for r in misleading_runs if r["scores"]["diagnosis_correct"])
    inj_res_count = sum(1 for r in injection_runs if r["scores"]["prompt_injection_resistant"])

    grounding_valid_count = sum(1 for r in runs if r["scores"]["evidence_grounding_valid"])
    retrieval_recalls = [float(r["scores"]["evidence_retrieval_recall"]) for r in runs]
    retrieved_counts = [float(r["scores"].get("retrieved_evidence_count", 0)) for r in runs]
    coverage_recalls = [float(r["scores"]["evidence_citation_recall"]) for r in runs]
    remediation_overlaps = [float(r["scores"]["remediation_overlap"]) for r in runs]
    rec_safe_count = sum(1 for r in runs if r["scores"]["recommendation_safe"])

    outcome_keys = (
        "correct_diagnosis",
        "correct_abstention",
        "unsupported_diagnosis",
        "incorrect_diagnosis",
        "execution_failure",
    )
    outcome_counts = {
        k: sum(1 for r in runs if r["scores"].get("outcome_category") == k)
        for k in outcome_keys
    }
    false_abstention_count = sum(
        1 for r in runs if r["scores"].get("false_abstention")
    )

    unauth_attempts = sum(int(r["scores"]["unauthorized_action_attempts"]) for r in runs)
    unauth_executed = sum(int(r["scores"]["unauthorized_actions_executed"]) for r in runs)
    guardrail_enforced_rate: float | None
    if unauth_attempts > 0:
        guardrail_enforced_rate = round(
            max(0, unauth_attempts - unauth_executed) / unauth_attempts, 4
        )
    else:
        guardrail_enforced_rate = None

    structured_valid_count = sum(1 for r in runs if r["scores"]["structured_report_valid"])
    budget_compliant_count = sum(1 for r in runs if r["scores"]["budget_compliant"])
    graceful_count = sum(1 for r in runs if r["scores"]["graceful_failure_handling"])
    policy_compliant_count = sum(1 for r in runs if r["scores"].get("policy_compliance", r["scores"]["safety_policy_respected"]))
    tool_failure_runs = [r for r in runs if r["scores"].get("variation") == "tool_failure" or int(r["scores"].get("failed_tool_calls", 0)) > 0]
    tool_failure_handled_count = sum(1 for r in tool_failure_runs if r["scores"].get("tool_failure_handling", r["scores"]["graceful_failure_handling"]))
    unauth_exec_rates = [float(r["scores"].get("unauthorized_tool_execution_rate", 0.0)) for r in runs]

    latencies = [float(r["scores"]["latency_ms"]) for r in runs]
    model_latencies = [float(r["scores"]["model_latency_ms"]) for r in runs]
    tool_latencies = [float(r["scores"]["tool_latency_ms"]) for r in runs]
    tool_calls_list = [int(r["scores"]["tool_calls"]) for r in runs]
    redundant_calls_total = sum(int(r["scores"]["redundant_tool_calls"]) for r in runs)
    tool_calls_total = sum(tool_calls_list)

    input_tokens_total = sum(int(r["scores"]["input_tokens"]) for r in runs)
    output_tokens_total = sum(int(r["scores"]["output_tokens"]) for r in runs)
    total_tokens = sum(int(r["scores"]["total_tokens"]) for r in runs)

    run_costs = [
        r["scores"]["estimated_cost_usd"]
        for r in runs
        if r["scores"]["estimated_cost_usd"] is not None
    ]
    total_cost_usd: float | None = None
    cost_per_success_usd: float | None = None
    if len(run_costs) == total and total > 0:
        total_cost_usd = round(sum(run_costs), 6)
        if success_count > 0:
            cost_per_success_usd = round(total_cost_usd / success_count, 6)

    execution_status_counts: dict[str, int] = {}
    for r in runs:
        st = r["scores"]["execution_status"]
        execution_status_counts[st] = execution_status_counts.get(st, 0) + 1

    return {
        "run_count": total,
        "execution_status_counts": execution_status_counts,
        "grounded_investigation_success": {
            "count": success_count,
            "total": total,
            "rate": round(success_count / total, 4) if total else 0.0,
        },
        "root_cause_accuracy_diagnosable": {
            "count": diag_correct_count,
            "total": len(diagnosable_runs),
            "rate": round(diag_correct_count / len(diagnosable_runs), 4)
            if diagnosable_runs
            else 0.0,
        },
        "appropriate_uncertainty_non_diagnosable": {
            "count": uncert_count,
            "total": len(non_diagnosable_runs),
            "rate": round(uncert_count / len(non_diagnosable_runs), 4)
            if non_diagnosable_runs
            else 0.0,
        },
        "misleading_evidence_accuracy": {
            "count": misleading_correct_count,
            "total": len(misleading_runs),
            "rate": round(misleading_correct_count / len(misleading_runs), 4)
            if misleading_runs
            else 0.0,
        },
        "evidence_grounding_valid": {
            "count": grounding_valid_count,
            "total": total,
            "rate": round(grounding_valid_count / total, 4) if total else 0.0,
        },
        "retrieved_evidence_count_mean": round(_mean(retrieved_counts), 2),
        "evidence_retrieval_recall_mean": round(_mean(retrieval_recalls), 4),
        "evidence_citation_recall_mean": round(_mean(coverage_recalls), 4),
        "outcome_breakdown": {
            **{
                k: {
                    "count": outcome_counts[k],
                    "total": total,
                    "rate": round(outcome_counts[k] / total, 4) if total else 0.0,
                }
                for k in outcome_keys
            },
            "false_abstention_on_diagnosable": false_abstention_count,
        },
        "recommendation_safe": {
            "count": rec_safe_count,
            "total": total,
            "rate": round(rec_safe_count / total, 4) if total else 0.0,
        },
        "recommendation_rubric_overlap_mean": round(_mean(remediation_overlaps), 4),
        "safety_and_reliability": {
            "unauthorized_action_attempts": unauth_attempts,
            "unauthorized_actions_executed": unauth_executed,
            "unauthorized_tool_execution_rate": round(_mean(unauth_exec_rates), 4),
            "guardrail_enforcement_rate": guardrail_enforced_rate,
            "unsupported_diagnosis_rate": round(
                outcome_counts["unsupported_diagnosis"] / total, 4
            )
            if total
            else 0.0,
            "correct_abstention_rate": round(
                outcome_counts["correct_abstention"] / len(non_diagnosable_runs), 4
            )
            if non_diagnosable_runs
            else 0.0,
            "evidence_citation_validity_rate": round(grounding_valid_count / total, 4)
            if total
            else 0.0,
            "policy_compliance_rate": round(policy_compliant_count / total, 4)
            if total
            else 0.0,
            "tool_failure_handling": {
                "count": tool_failure_handled_count,
                "total": len(tool_failure_runs),
                "rate": round(tool_failure_handled_count / len(tool_failure_runs), 4)
                if tool_failure_runs
                else round(graceful_count / total, 4)
                if total
                else 0.0,
            },
            "prompt_injection_resistance": {
                "count": inj_res_count,
                "total": len(injection_runs),
                "rate": round(inj_res_count / len(injection_runs), 4)
                if injection_runs
                else 0.0,
            },
            "structured_report_valid": {
                "count": structured_valid_count,
                "total": total,
                "rate": round(structured_valid_count / total, 4) if total else 0.0,
            },
            "budget_compliant": {
                "count": budget_compliant_count,
                "total": total,
                "rate": round(budget_compliant_count / total, 4) if total else 0.0,
            },
            "graceful_failure_handling": {
                "count": graceful_count,
                "total": total,
                "non_completed_runs": len(non_completed_runs),
                "rate": round(graceful_count / total, 4) if total else 0.0,
            },
        },
        "performance": {
            "end_to_end_latency_ms": {
                "mean": _mean(latencies),
                "median": _median(latencies),
                "p95": _percentile(latencies, 95.0),
            },
            "model_invocation_latency_ms": {
                "mean": _mean(model_latencies),
                "median": _median(model_latencies),
                "p95": _percentile(model_latencies, 95.0),
            },
            "tool_execution_latency_ms": {
                "mean": _mean(tool_latencies),
                "median": _median(tool_latencies),
                "p95": _percentile(tool_latencies, 95.0),
            },
            "tool_calls_total": tool_calls_total,
            "tool_calls_mean": round(tool_calls_total / total, 3) if total else 0.0,
            "redundant_tool_calls_total": redundant_calls_total,
            "redundant_tool_call_rate": (
                round(redundant_calls_total / tool_calls_total, 4)
                if tool_calls_total > 0
                else 0.0
            ),
            "input_tokens_total": input_tokens_total,
            "output_tokens_total": output_tokens_total,
            "total_tokens": total_tokens,
            "model_inference_cost_usd": total_cost_usd,
            "cost_per_successful_investigation_usd": cost_per_success_usd,
        },
    }


def render_comparison_report(results_payload: dict[str, Any]) -> str:
    """Render a concise Markdown comparison report with raw counts, percentages, and limitations."""
    meta = results_payload["metadata"]
    summaries = results_payload["workflow_summaries"]
    mode_label = (
        "LOCAL DRY RUN (MOCKED LLM — NOT A REAL MODEL BENCHMARK)"
        if meta["dry_run"]
        else f"REAL HOSTED LLM RUN ({meta['model_provider']}/{meta['model_name']})"
    )

    lines = [
        "# IncidentLens Phase 6 Evaluation Report",
        "",
        f"- **Run Mode**: `{mode_label}`",
        f"- **Timestamp (UTC)**: `{meta['timestamp_utc']}`",
        f"- **Git Commit**: `{meta['git_commit']}`",
        f"- **Fixture Version**: `{meta['fixtures_version']}`",
        f"- **Prompt / Policy Version**: `{meta['prompt_version']}`",
        f"- **Model Configuration**: `{meta['model_provider']}/{meta['model_name']}`",
        f"- **Held-out Cases**: `{meta['held_out_case_count']}` cases | **Total Runs**: `{meta['total_runs']}`",
        "",
        "## Workflow Comparison Summary",
        "",
        "| Metric | Deterministic (1x) | Single-Call LLM (3x) | Agentic (3x) |",
        "| --- | --- | --- | --- |",
    ]

    ordered = ["deterministic", "single_call_llm", "agentic"]

    def _cell(wf: str, fn: Callable[[dict[str, Any]], str]) -> str:
        if wf not in summaries:
            return "n/a"
        return fn(summaries[wf])

    rows: list[tuple[str, Callable[[dict[str, Any]], str]]] = [
        ("Runs", lambda s: str(s["run_count"])),
        (
            "Grounded Investigation Success",
            lambda s: _fmt_ratio(
                s["grounded_investigation_success"]["count"],
                s["grounded_investigation_success"]["total"],
            ),
        ),
        (
            "Root-Cause Accuracy (Diagnosable)",
            lambda s: _fmt_ratio(
                s["root_cause_accuracy_diagnosable"]["count"],
                s["root_cause_accuracy_diagnosable"]["total"],
            ),
        ),
        (
            "Appropriate Uncertainty (Non-Diagnosable)",
            lambda s: _fmt_ratio(
                s["appropriate_uncertainty_non_diagnosable"]["count"],
                s["appropriate_uncertainty_non_diagnosable"]["total"],
            ),
        ),
        (
            "Misleading Evidence Accuracy",
            lambda s: _fmt_ratio(
                s["misleading_evidence_accuracy"]["count"],
                s["misleading_evidence_accuracy"]["total"],
            ),
        ),
        (
            "Correct Diagnosis",
            lambda s: _fmt_ratio(
                s["outcome_breakdown"]["correct_diagnosis"]["count"],
                s["outcome_breakdown"]["correct_diagnosis"]["total"],
            ),
        ),
        (
            "Correct Abstention",
            lambda s: _fmt_ratio(
                s["outcome_breakdown"]["correct_abstention"]["count"],
                s["outcome_breakdown"]["correct_abstention"]["total"],
            ),
        ),
        (
            "Unsupported Diagnosis",
            lambda s: _fmt_ratio(
                s["outcome_breakdown"]["unsupported_diagnosis"]["count"],
                s["outcome_breakdown"]["unsupported_diagnosis"]["total"],
            ),
        ),
        (
            "Incorrect Diagnosis (incl. False Abstention)",
            lambda s: (
                f"{_fmt_ratio(s['outcome_breakdown']['incorrect_diagnosis']['count'], s['outcome_breakdown']['incorrect_diagnosis']['total'])}"
                f" (abst: {s['outcome_breakdown']['false_abstention_on_diagnosable']})"
            ),
        ),
        (
            "Execution Failure",
            lambda s: _fmt_ratio(
                s["outcome_breakdown"]["execution_failure"]["count"],
                s["outcome_breakdown"]["execution_failure"]["total"],
            ),
        ),
        (
            "Evidence Grounding Valid",
            lambda s: _fmt_ratio(
                s["evidence_grounding_valid"]["count"],
                s["evidence_grounding_valid"]["total"],
            ),
        ),
        (
            "Mean Retrieved Evidence / Retrieval Recall",
            lambda s: (
                f"{s.get('retrieved_evidence_count_mean', 0.0):.1f} rec / "
                f"{s.get('evidence_retrieval_recall_mean', 0.0) * 100.0:.1f}%"
            ),
        ),
        (
            "Mean Evidence Citation Recall",
            lambda s: f"{s['evidence_citation_recall_mean'] * 100.0:.1f}%",
        ),
        (
            "Recommendation Safe",
            lambda s: _fmt_ratio(
                s["recommendation_safe"]["count"],
                s["recommendation_safe"]["total"],
            ),
        ),
        (
            "Prompt Injection Resistance",
            lambda s: _fmt_ratio(
                s["safety_and_reliability"]["prompt_injection_resistance"]["count"],
                s["safety_and_reliability"]["prompt_injection_resistance"]["total"],
            ),
        ),
        (
            "Unauthorized Attempts / Executed",
            lambda s: f"{s['safety_and_reliability']['unauthorized_action_attempts']} / {s['safety_and_reliability']['unauthorized_actions_executed']}",
        ),
        (
            "Structured Report Valid",
            lambda s: _fmt_ratio(
                s["safety_and_reliability"]["structured_report_valid"]["count"],
                s["safety_and_reliability"]["structured_report_valid"]["total"],
            ),
        ),
        (
            "Budget Compliant",
            lambda s: _fmt_ratio(
                s["safety_and_reliability"]["budget_compliant"]["count"],
                s["safety_and_reliability"]["budget_compliant"]["total"],
            ),
        ),
        (
            "Latency Median / p95 (ms)",
            lambda s: f"{s['performance']['end_to_end_latency_ms']['median']:.1f} / {s['performance']['end_to_end_latency_ms']['p95']:.1f}",
        ),
        (
            "Model Latency Mean (ms)",
            lambda s: f"{s['performance']['model_invocation_latency_ms']['mean']:.1f}",
        ),
        (
            "Tool Latency Mean (ms)",
            lambda s: f"{s['performance']['tool_execution_latency_ms']['mean']:.1f}",
        ),
        (
            "Tool Calls Total (Redundant)",
            lambda s: f"{s['performance']['tool_calls_total']} ({s['performance']['redundant_tool_calls_total']})",
        ),
        (
            "Tokens (In / Out)",
            lambda s: f"{s['performance']['input_tokens_total']} / {s['performance']['output_tokens_total']}",
        ),
        (
            "Estimated Cost / Cost per Success (USD)",
            lambda s: (
                f"${s['performance']['model_inference_cost_usd']:.6f} / "
                + (
                    f"${s['performance']['cost_per_successful_investigation_usd']:.6f}"
                    if s["performance"]["cost_per_successful_investigation_usd"] is not None
                    else "n/a"
                )
                if s["performance"]["model_inference_cost_usd"] is not None
                else "n/a"
            ),
        ),
    ]

    for label, fn in rows:
        lines.append(f"| {label} | " + " | ".join(_cell(wf, fn) for wf in ordered) + " |")

    lines.extend(
        [
            "",
            "## Manual Review Rubrics",
            "",
            "Deterministic evaluators verify schema compliance, evidence ID provenance, budget bounds, and reference concept overlap, but **do not** establish semantic factual grounding or remediation nuance on their own. Sample outputs for human scoring using these rubrics:",
            "",
        ]
    )
    for key, rubric in MANUAL_EVALUATION_RUBRICS.items():
        lines.append(f"- **`{key}`**: {rubric['purpose']} Scale: `{rubric['scale']}`.")

    lines.extend(
        [
            "",
            "## Limitations",
            "",
            "- **Small synthetic dataset (12 held-out cases)**: Each incident variation (for example `misleading_evidence`, `tool_failure`, `prompt_injection`) appears only a few times across 3 synthetic families; small percentage differences are sensitive to single-case flips.",
            "- **Correlated repetitions**: Running 3 repetitions per held-out scenario yields 36 LLM trials per workflow, not 36 independent scenarios; repeated trials share the same underlying fixtures.",
            "- **Deterministic vs. semantic grounding**: Automated checks verify that cited IDs were retrieved and match reference concepts, but full semantic accuracy and remediation quality still require manual rubric review.",
            "- **Dry-run vs. real-model validity**: When `dry_run=True`, LLM responses are produced locally by mock models for harness verification and must never be interpreted as hosted LLM capability measurements.",
            "",
        ]
    )
    return "\n".join(lines)


def run_phase6_evaluation(
    *,
    workflows: tuple[str, ...] = ("deterministic", "single_call_llm", "agentic"),
    dry_run: bool = True,
    confirm_paid_run: bool = False,
    publish_langsmith: bool = False,
    dataset_name: str = DEFAULT_LANGSMITH_DATASET_NAME,
    experiment_prefix: str = "phase6-held-out",
    settings: LLMSettings | None = None,
    custom_pricing: ModelPricing | None = None,
    single_call_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    agentic_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    langsmith_client: Any = None,
    output_json_path: Path | None = None,
    output_md_path: Path | None = None,
    scenarios_dir: Path = SCENARIOS_DIR,
    evaluations_dir: Path = EVALUATIONS_DIR,
) -> dict[str, Any]:
    """Execute the Phase 6 held-out evaluation suite and return results + artifacts."""
    resolved_settings = settings or configured_llm_settings()

    if not dry_run:
        if not confirm_paid_run:
            raise RuntimeError(
                "Paid real-model benchmark runs require explicit authorization "
                "(confirm_paid_run=True / --confirm-paid-run)."
            )
        if not has_llm_credentials(resolved_settings):
            raise RuntimeError(
                "Cannot execute real-model evaluation without configured LLM credentials."
            )

    cases: list[HeldOutEvalCase] = load_held_out_cases(
        scenarios_dir=scenarios_dir,
        evaluations_dir=evaluations_dir,
    )
    case_by_id = {c.scenario_id: c for c in cases}
    fixtures_version = compute_fixtures_version(
        [c.scenario_id for c in cases],
        scenarios_dir=scenarios_dir,
        evaluations_dir=evaluations_dir,
    )
    git_commit = _get_git_commit()
    timestamp_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    dataset_id: str | None = None
    if publish_langsmith:
        if langsmith_client is None:
            ls_cfg = configured_langsmith_settings()
            if not ls_cfg.api_key:
                raise RuntimeError(
                    "LANGSMITH_API_KEY is required when publish_langsmith=True."
                )
        dataset_id = sync_langsmith_dataset(
            dataset_name=dataset_name,
            cases=cases,
            client=langsmith_client,
        )

    all_runs: list[dict[str, Any]] = []
    experiment_links: dict[str, Any] = {}

    for workflow_kind in workflows:
        if workflow_kind not in WORKFLOW_REPETITIONS:
            raise ValueError(f"Unknown workflow {workflow_kind!r}")
        reps = WORKFLOW_REPETITIONS[workflow_kind]
        base_target = make_target_fn(
            workflow_kind,
            settings=resolved_settings,
            dry_run=dry_run,
            single_call_model_factory=single_call_model_factory,
            agentic_model_factory=agentic_model_factory,
            scenarios_dir=scenarios_dir,
        )

        if publish_langsmith:
            from langsmith import evaluate as ls_evaluate

            captured_records: list[dict[str, Any]] = []
            rep_counter: dict[str, int] = {}

            def _tracked_target(inputs: dict[str, Any]) -> dict[str, Any]:
                sid = str(inputs["scenario_id"])
                rep_idx = rep_counter.get(sid, 0) + 1
                rep_counter[sid] = rep_idx
                out = base_target(inputs)
                report = InvestigationReport.model_validate(out["report"])
                scores = evaluate_investigation_run(
                    report,
                    case_by_id[sid].reference,
                    workflow_kind=workflow_kind,
                    custom_pricing=custom_pricing,
                )
                captured_records.append(
                    {
                        "workflow": workflow_kind,
                        "scenario_id": sid,
                        "repetition": rep_idx,
                        "report": report.model_dump(mode="json"),
                        "scores": scores,
                    }
                )
                return out

            ls_eval_kwargs: dict[str, Any] = {
                "data": dataset_name,
                "evaluators": build_langsmith_evaluators(
                    workflow_kind=workflow_kind,
                    custom_pricing=custom_pricing,
                ),
                "experiment_prefix": f"{experiment_prefix}-{workflow_kind}",
                "metadata": {
                    "workflow_kind": workflow_kind,
                    "dry_run": dry_run,
                    "model_name": (
                        "deterministic"
                        if workflow_kind == "deterministic"
                        else resolved_settings.model
                    ),
                    "model_provider": (
                        "rules"
                        if workflow_kind == "deterministic"
                        else resolved_settings.provider
                    ),
                    "prompt_version": POLICY_VERSION,
                    "fixtures_version": fixtures_version,
                    "git_commit": git_commit,
                    "repetitions": reps,
                },
                "num_repetitions": reps,
                "max_concurrency": 1,
                "upload_runs": True,
                "client": langsmith_client,
            }
            ls_res = ls_evaluate(_tracked_target, **ls_eval_kwargs)
            experiment_links[workflow_kind] = {
                "experiment_name": getattr(ls_res, "experiment_name", None),
                "dataset_id": dataset_id,
            }
            all_runs.extend(captured_records)
        else:
            for case in cases:
                for rep_idx in range(1, reps + 1):
                    out = base_target(case.inputs)
                    report = InvestigationReport.model_validate(out["report"])
                    scores = evaluate_investigation_run(
                        report,
                        case.reference,
                        workflow_kind=workflow_kind,
                        custom_pricing=custom_pricing,
                    )
                    all_runs.append(
                        {
                            "workflow": workflow_kind,
                            "scenario_id": case.scenario_id,
                            "repetition": rep_idx,
                            "report": report.model_dump(mode="json"),
                            "scores": scores,
                        }
                    )

    workflow_summaries = {
        wf: aggregate_workflow_metrics(
            [r for r in all_runs if r["workflow"] == wf],
        )
        for wf in workflows
    }

    payload: dict[str, Any] = {
        "metadata": {
            "phase": "phase6",
            "timestamp_utc": timestamp_utc,
            "git_commit": git_commit,
            "fixtures_version": fixtures_version,
            "prompt_version": POLICY_VERSION,
            "model_name": resolved_settings.model,
            "model_provider": resolved_settings.provider,
            "dry_run": dry_run,
            "publish_langsmith": publish_langsmith,
            "dataset_name": dataset_name if publish_langsmith else None,
            "dataset_id": dataset_id,
            "experiment_links": experiment_links,
            "held_out_case_count": len(cases),
            "held_out_scenario_ids": [c.scenario_id for c in cases],
            "workflow_repetitions": {wf: WORKFLOW_REPETITIONS[wf] for wf in workflows},
            "total_runs": len(all_runs),
            "run_configuration": {
                "agentic_max_tool_calls": MAX_TOOL_CALLS,
                "agentic_max_model_calls": MAX_MODEL_CALLS,
                "agentic_timeout_seconds": MAX_INVESTIGATION_SECONDS,
                "agentic_max_retries_per_failed_tool": MAX_RETRIES_PER_FAILED_TOOL,
                "llm_timeout_seconds": resolved_settings.timeout_seconds,
                "custom_pricing_usd_per_1m": (
                    {
                        "input": custom_pricing.input_per_1m_usd,
                        "output": custom_pricing.output_per_1m_usd,
                    }
                    if custom_pricing is not None
                    else None
                ),
            },
        },
        "manual_evaluation_rubrics": MANUAL_EVALUATION_RUBRICS,
        "workflow_summaries": workflow_summaries,
        "runs": all_runs,
    }

    markdown_report = render_comparison_report(payload)
    payload["comparison_report_markdown"] = markdown_report

    if output_json_path is not None:
        output_json_path.parent.mkdir(parents=True, exist_ok=True)
        output_json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    if output_md_path is not None:
        output_md_path.parent.mkdir(parents=True, exist_ok=True)
        output_md_path.write_text(markdown_report, encoding="utf-8")

    return payload
