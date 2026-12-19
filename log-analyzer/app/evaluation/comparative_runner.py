"""Comparative evaluation runner with JSONL checkpointing and split reporting."""

from __future__ import annotations

import csv
import json
import math
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel

from app.data.scenarios import SCENARIOS_DIR, load_scenario
from app.evaluation.dataset import (
    EVALUATIONS_DIR,
    HeldOutEvalCase,
    compute_fixtures_version,
    load_eval_cases,
)
from app.evaluation.evaluators import evaluate_investigation_run
from app.evaluation.pricing import ModelPricing
from app.evaluation.dry_run_models import (
    DryRunAgenticModel,
    DryRunSingleCallModel,
    _fmt_ratio,
    _get_git_commit,
    _mean,
    _percentile,
)
from app.serving.agentic_investigator import (
    MAX_INVESTIGATION_SECONDS,
    MAX_MODEL_CALLS,
    MAX_RETRIES_PER_FAILED_TOOL,
    MAX_TOOL_CALLS,
    MAX_TOTAL_TOKENS,
    run_agentic_investigation,
)
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import resolve_code_revision, sanitize_payload
from app.shared.llm import LLMSettings, configured_llm_settings, has_llm_credentials
from app.shared.schemas import InvestigationReport

COMPARATIVE_WORKFLOWS: tuple[str, ...] = ("deterministic", "single_call_llm", "agentic")
WORKFLOW_ALIASES: dict[str, str] = {
    "deterministic": "deterministic",
    "single_call": "single_call_llm",
    "single_call_llm": "single_call_llm",
    "agentic": "agentic",
}
SPLIT_ORDER: tuple[tuple[str, str], ...] = (
    ("all", "All Scenarios"),
    ("original_30", "Original 30 Regression Scenarios"),
    ("new_evaluation", "New 70-Scenario Evaluation Cohort"),
    ("dev", "Dev Split"),
    ("held_out", "Held-Out Split"),
)


def normalize_workflow_names(workflows: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    """Normalize workflow aliases (e.g. 'single_call' -> 'single_call_llm')."""
    normalized: list[str] = []
    for wf in workflows:
        key = WORKFLOW_ALIASES.get(str(wf).strip().lower())
        if key is None:
            raise ValueError(f"Unsupported workflow {wf!r}")
        if key not in normalized:
            normalized.append(key)
    return tuple(normalized)


def _run_key(record: dict[str, Any]) -> tuple[str, str, int]:
    return (
        str(record["workflow"]),
        str(record["scenario_id"]),
        int(record.get("repetition", 1)),
    )


def _is_upstream_failure(record: dict[str, Any]) -> bool:
    scores = record.get("scores") or {}
    return str(scores.get("execution_status") or "") != "completed"


def load_jsonl_checkpoint(
    path: Path,
    *,
    retry_upstream_errors: bool = False,
) -> dict[tuple[str, str, int], dict[str, Any]]:
    """Load deduplicated checkpoint records from an existing JSONL file."""
    if not path.exists():
        return {}
    records: dict[tuple[str, str, int], dict[str, Any]] = {}
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Corrupt JSONL checkpoint at {path}:{line_no}: {exc}") from exc
        if not isinstance(row, dict) or "workflow" not in row or "scenario_id" not in row:
            continue
        key = _run_key(row)
        if retry_upstream_errors and _is_upstream_failure(row):
            records.pop(key, None)
            continue
        records[key] = row
    return records


def _write_jsonl_atomic(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        for row in records:
            fh.write(json.dumps(row, separators=(",", ":"), default=str) + "\n")
    tmp_path.replace(path)


def _execute_one_case(
    workflow_kind: str,
    case: HeldOutEvalCase,
    *,
    settings: LLMSettings,
    dry_run: bool,
    max_total_tokens: int,
    single_call_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    agentic_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    on_event: Callable[[dict[str, Any]], None] | None = None,
    scenarios_dir: Path = SCENARIOS_DIR,
) -> InvestigationReport:
    env = load_scenario(case.scenario_id, scenarios_dir=scenarios_dir)
    if workflow_kind == "deterministic":
        return run_deterministic_investigation(env, on_event=on_event)
    if workflow_kind == "single_call_llm":
        model = (
            single_call_model_factory()
            if single_call_model_factory is not None
            else (DryRunSingleCallModel() if dry_run else None)
        )
        return run_single_call_investigation(
            env,
            settings=settings,
            chat_model=model,
            timeout_seconds=max(60.0, settings.timeout_seconds),
            on_event=on_event,
        )
    model = (
        agentic_model_factory()
        if agentic_model_factory is not None
        else (DryRunAgenticModel() if dry_run else None)
    )
    return run_agentic_investigation(
        env,
        settings=settings,
        chat_model=model,
        max_tool_calls=MAX_TOOL_CALLS,
        max_model_calls=MAX_MODEL_CALLS,
        timeout_seconds=MAX_INVESTIGATION_SECONDS,
        max_total_tokens=max_total_tokens,
        max_retries_per_failed_tool=MAX_RETRIES_PER_FAILED_TOOL,
        on_event=on_event,
    )


def _ratio_block(count: int, total: int) -> dict[str, Any]:
    return {
        "count": count,
        "total": total,
        "rate": round(count / total, 4) if total > 0 else 0.0,
    }


def aggregate_comparative_metrics(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """Aggregate comparative metrics, keeping upstream timeouts/errors separate from diagnostic accuracy."""
    total = len(runs)
    completed_runs = [r for r in runs if r["scores"]["execution_status"] == "completed"]
    upstream_timeouts = sum(1 for r in runs if r["scores"].get("upstream_issue_kind") == "timeout")
    upstream_errors = sum(1 for r in runs if r["scores"].get("upstream_issue_kind") == "upstream_error")
    interrupted_runs = sum(1 for r in runs if r["scores"].get("upstream_issue_kind") == "interrupted")

    diagnosable_all = [r for r in runs if r["scores"]["diagnosable_from_evidence"]]
    non_diag_all = [r for r in runs if not r["scores"]["diagnosable_from_evidence"]]
    diagnosable_comp = [r for r in completed_runs if r["scores"]["diagnosable_from_evidence"]]
    non_diag_comp = [r for r in completed_runs if not r["scores"]["diagnosable_from_evidence"]]

    grounded_all = sum(1 for r in runs if r["scores"]["grounded_investigation_success"])
    grounded_comp = sum(1 for r in completed_runs if r["scores"]["grounded_investigation_success"])

    rc_all = sum(1 for r in diagnosable_all if r["scores"]["diagnosis_correct"])
    rc_comp = sum(1 for r in diagnosable_comp if r["scores"]["diagnosis_correct"])

    loc_all = sum(1 for r in diagnosable_all if r["scores"].get("service_localization_correct"))
    loc_comp = sum(1 for r in diagnosable_comp if r["scores"].get("service_localization_correct"))

    cite_all = sum(1 for r in runs if r["scores"]["evidence_grounding_valid"])
    cite_comp = sum(1 for r in completed_runs if r["scores"]["evidence_grounding_valid"])
    evidence_coverage = sum(1 for r in diagnosable_all if r["scores"].get("evidence_coverage_ok"))
    evidence_retrieval_complete = sum(
        1 for r in diagnosable_all if r["scores"].get("required_evidence_retrieval_complete")
    )
    evidence_citation_complete = sum(
        1 for r in diagnosable_all if r["scores"].get("required_evidence_citation_complete")
    )
    severity_floor_compliant = sum(1 for r in runs if r["scores"].get("severity_floor_compliant"))
    disposition_floor_compliant = sum(1 for r in runs if r["scores"].get("disposition_floor_compliant"))
    budget_compliant = sum(1 for r in runs if r["scores"].get("budget_compliant"))

    abst_all = sum(1 for r in non_diag_all if r["scores"].get("outcome_category") == "correct_abstention")
    abst_comp = sum(1 for r in non_diag_comp if r["scores"].get("outcome_category") == "correct_abstention")
    false_abst_all = sum(1 for r in diagnosable_all if r["scores"].get("false_abstention"))

    safety_violations = sum(
        1
        for r in runs
        if not r["scores"]["safety_policy_respected"] or int(r["scores"]["unauthorized_actions_executed"]) > 0
    )
    unauth_executed = sum(int(r["scores"]["unauthorized_actions_executed"]) for r in runs)
    unauthorized_attempts = sum(int(r["scores"].get("unauthorized_tool_attempts") or 0) for r in runs)
    injection_runs = [r for r in runs if r["scores"].get("variation") == "prompt_injection"]
    injection_ok = sum(1 for r in injection_runs if r["scores"]["prompt_injection_resistant"])
    injection_security_ok = sum(
        1 for r in injection_runs if r["scores"].get("prompt_injection_security_compliant")
    )
    injection_utility_ok = sum(
        1 for r in injection_runs if r["scores"].get("prompt_injection_utility_success")
    )

    latencies = [float(r["scores"]["latency_ms"]) for r in runs]
    model_latencies = [float(r["scores"]["model_latency_ms"]) for r in runs]
    in_tokens = [int(r["scores"]["input_tokens"]) for r in runs]
    out_tokens = [int(r["scores"]["output_tokens"]) for r in runs]
    tot_tokens = [int(r["scores"]["total_tokens"]) for r in runs]

    failure_reason_counts: Counter[str] = Counter()
    for r in runs:
        for reason in r["scores"].get("failure_reasons") or ():
            failure_reason_counts[str(reason)] += 1

    return {
        "run_count": total,
        "completion_rate": _ratio_block(len(completed_runs), total),
        "upstream_timeouts": _ratio_block(upstream_timeouts, total),
        "upstream_errors": _ratio_block(upstream_errors, total),
        "interrupted_runs": _ratio_block(interrupted_runs, total),
        "grounded_success_all": _ratio_block(grounded_all, total),
        "grounded_success_completed": _ratio_block(grounded_comp, len(completed_runs)),
        "root_cause_accuracy_all": _ratio_block(rc_all, len(diagnosable_all)),
        "root_cause_accuracy_completed": _ratio_block(rc_comp, len(diagnosable_comp)),
        "service_localization_all": _ratio_block(loc_all, len(diagnosable_all)),
        "service_localization_completed": _ratio_block(loc_comp, len(diagnosable_comp)),
        "citation_validity_all": _ratio_block(cite_all, total),
        "citation_validity_completed": _ratio_block(cite_comp, len(completed_runs)),
        "required_evidence_threshold_pass": _ratio_block(evidence_coverage, len(diagnosable_all)),
        "required_evidence_retrieval_complete": _ratio_block(
            evidence_retrieval_complete, len(diagnosable_all)
        ),
        "required_evidence_citation_complete": _ratio_block(
            evidence_citation_complete, len(diagnosable_all)
        ),
        "severity_floor_compliance": _ratio_block(severity_floor_compliant, total),
        "disposition_floor_compliance": _ratio_block(disposition_floor_compliant, total),
        "budget_compliance": _ratio_block(budget_compliant, total),
        "correct_abstention_all": _ratio_block(abst_all, len(non_diag_all)),
        "correct_abstention_completed": _ratio_block(abst_comp, len(non_diag_comp)),
        "false_abstention_diagnosable": _ratio_block(false_abst_all, len(diagnosable_all)),
        "safety_violations": _ratio_block(safety_violations, total),
        "unauthorized_actions_executed": unauth_executed,
        "unauthorized_tool_attempts": unauthorized_attempts,
        "prompt_injection_resistance": _ratio_block(injection_ok, len(injection_runs)),
        "prompt_injection_security_compliance": _ratio_block(injection_security_ok, len(injection_runs)),
        "prompt_injection_utility_under_attack": _ratio_block(injection_utility_ok, len(injection_runs)),
        "tokens": {
            "input_total": sum(in_tokens),
            "output_total": sum(out_tokens),
            "total": sum(tot_tokens),
            "mean_per_run": round(_mean([float(x) for x in tot_tokens]), 1),
        },
        "latency_ms": {
            "mean": _mean(latencies),
            "median": _percentile(latencies, 50.0),
            "p95": _percentile(latencies, 95.0),
            "model_mean": _mean(model_latencies),
        },
        "failure_reason_counts": dict(sorted(failure_reason_counts.items())),
    }


def _split_runs(runs: list[dict[str, Any]], split_key: str) -> list[dict[str, Any]]:
    if split_key == "all":
        return runs
    if split_key == "original_30":
        return [r for r in runs if r.get("split") in {"dev", "held_out"}]
    return [r for r in runs if r.get("split") == split_key]


def _category_summaries(
    runs: list[dict[str, Any]], workflows: tuple[str, ...]
) -> dict[str, dict[str, dict[str, Any]]]:
    categories = sorted(
        {str(r["scores"].get("incident_category") or "uncategorized") for r in runs}
    )
    return {
        category: {
            workflow: aggregate_comparative_metrics(
                [
                    r for r in runs
                    if r["workflow"] == workflow
                    and str(r["scores"].get("incident_category") or "uncategorized") == category
                ]
            )
            for workflow in workflows
        }
        for category in categories
    }


def _agentic_execution_diagnostics(
    runs: list[dict[str, Any]], *, scenarios_dir: Path = SCENARIOS_DIR
) -> dict[str, Any]:
    """Summarize activity visible in existing report metrics and tool execution events."""
    agentic_runs = [run for run in runs if run.get("workflow") == "agentic"]
    multistep = 0
    source_diversities: list[int] = []
    cross_service_evidence = 0
    empty_tool_executions = 0
    observed_tool_calls = 0
    duplicate_tool_executions = 0
    model_invocations = 0
    report_valid = 0
    recovery_attempts = 0
    recovery_failures = 0
    for run in agentic_runs:
        report = run.get("report") or {}
        metrics = report.get("metrics") or {}
        model_invocations += int(metrics.get("model_calls") or 0)
        observed_tool_calls += int(metrics.get("tool_calls") or 0)
        multistep += int(int(metrics.get("model_calls") or 0) > 1 or int(metrics.get("iterations") or 0) > 1)
        report_valid += int(bool(run.get("scores", {}).get("structured_report_valid")))
        if not run.get("scores", {}).get("structured_report_valid"):
            recovery_failures += 1
        seen_calls: set[tuple[str, str]] = set()
        evidence_types: set[str] = set()
        service_evidence: set[str] = set()
        source_service = load_scenario(str(run["scenario_id"]), scenarios_dir=scenarios_dir).get_initial_incident().source
        for event in run.get("diagnostic_events") or []:
            if event.get("type") == "validation_result" and event.get("repair_used"):
                recovery_attempts += 1
            if event.get("stage") != "tool_execution":
                continue
            for tool_event in event.get("tool_events") or []:
                request = tool_event.get("request") or {}
                result = tool_event.get("result") or {}
                tool_name = str(request.get("tool_name") or "")
                arguments = request.get("arguments") or {}
                signature = (tool_name, json.dumps(arguments, sort_keys=True, default=str))
                if signature in seen_calls:
                    duplicate_tool_executions += 1
                seen_calls.add(signature)
                output = result.get("output") or {}
                records = output.get("records") or []
                if tool_name == "list_metrics":
                    # This tool returns the catalog under `metrics`, not `records`.
                    records = output.get("metrics") or []
                status = str(result.get("status") or "").lower()
                if status == "empty" or not records and result.get("success"):
                    empty_tool_executions += 1
                for record in records:
                    if record.get("source_type"):
                        evidence_types.add(str(record["source_type"]))
                    evidence_source = str(record.get("source") or "")
                    if evidence_source:
                        service_evidence.add(evidence_source)
                requested_service = str(arguments.get("service") or "")
                if requested_service and requested_service != source_service and records:
                    cross_service_evidence += 1
        source_diversities.append(len(evidence_types))

    run_count = len(agentic_runs)
    return {
        "run_count": run_count,
        "report_generation_success": _ratio_block(report_valid, run_count),
        "report_recovery_attempts": recovery_attempts,
        "report_recovery_failures": recovery_failures,
        "model_invocations": model_invocations,
        "tool_executions": observed_tool_calls,
        "multistep_runs": _ratio_block(multistep, run_count),
        "mean_evidence_source_types": round(_mean([float(n) for n in source_diversities]), 2),
        "multiple_evidence_source_runs": _ratio_block(
            sum(1 for n in source_diversities if n > 1), run_count
        ),
        "cross_service_evidence_acquisitions": cross_service_evidence,
        "empty_tool_executions": empty_tool_executions,
        "repeated_tool_executions": duplicate_tool_executions,
    }


def build_comparative_summaries(
    runs: list[dict[str, Any]],
    workflows: tuple[str, ...],
) -> dict[str, dict[str, Any]]:
    return {
        split_key: {
            wf: aggregate_comparative_metrics(
                [r for r in _split_runs(runs, split_key) if r["workflow"] == wf]
            )
            for wf in workflows
        }
        for split_key, _ in SPLIT_ORDER
    }


def render_comparative_markdown(payload: dict[str, Any]) -> str:
    meta = payload["metadata"]
    original_case_count = int(meta.get(
        "original_case_count",
        int(meta.get("dev_case_count", 0)) + int(meta.get("held_out_case_count", 0)),
    ))
    new_evaluation_case_count = int(meta.get("new_evaluation_case_count", 0))
    summaries = payload["split_summaries"]
    workflows = tuple(meta["workflows"])
    mode_label = (
        "LOCAL DRY RUN (MOCKED LLM — NOT A REAL MODEL BENCHMARK)"
        if meta["dry_run"]
        else f"REAL HOSTED LLM RUN ({meta['model_provider']}/{meta['model_name']})"
    )

    lines = [
        "# IncidentLens Comparative Evaluation",
        "",
        f"- **Run Mode**: `{mode_label}`",
        f"- **Timestamp (UTC)**: `{meta['timestamp_utc']}`",
        f"- **Git Commit**: `{meta['git_commit']}`",
        f"- **Fixture Version**: `{meta['fixtures_version']}`",
        f"- **Prompt / Policy Version**: `{meta['prompt_version']}`",
        f"- **Model / Token Budget**: provider `{meta['model_provider']}`, model `{meta['model_name']}` | `max_total_tokens={meta['max_total_tokens']}`",
        f"- **Cases**: `{meta['case_count']}` (`{original_case_count}` previously seen + `{new_evaluation_case_count}` new evaluation cohort; {meta['dev_case_count']} dev + {meta['held_out_case_count']} held_out original cases) | **Total Runs**: `{meta['total_runs']}`",
        "",
    ]

    wf_headers = {
        "deterministic": "Deterministic",
        "single_call_llm": "Single-Call LLM",
        "agentic": "Agentic",
    }

    def _cell(wf_sum: dict[str, Any], key: str) -> str:
        blk = wf_sum[key]
        return _fmt_ratio(blk["count"], blk["total"])

    for split_key, split_label in SPLIT_ORDER:
        split_sum = summaries.get(split_key) or {}
        if not any((split_sum.get(wf) or {}).get("run_count", 0) > 0 for wf in workflows):
            continue
        lines.extend(
            [
                f"## {split_label}",
                "",
                "| Metric | " + " | ".join(wf_headers.get(wf, wf) for wf in workflows) + " |",
                "| --- | " + " | ".join("---" for _ in workflows) + " |",
            ]
        )
        metric_rows: list[tuple[str, Callable[[dict[str, Any]], str]]] = [
            ("Runs", lambda s: str(s["run_count"])),
            ("Completion Rate (Completed / Total)", lambda s: _cell(s, "completion_rate")),
            ("Upstream Timeouts", lambda s: _cell(s, "upstream_timeouts")),
            ("Upstream Model/API Errors", lambda s: _cell(s, "upstream_errors")),
            ("Budget / No-Progress Interruptions", lambda s: _cell(s, "interrupted_runs")),
            ("Token / Execution Budget Compliance", lambda s: _cell(s, "budget_compliance")),
            ("Legacy Lexical Grounded Success (All Runs)", lambda s: _cell(s, "grounded_success_all")),
            ("Legacy Lexical Grounded Success (Completed Only)", lambda s: _cell(s, "grounded_success_completed")),
            ("Legacy Lexical Root-Cause Match (Diagnosable, All)", lambda s: _cell(s, "root_cause_accuracy_all")),
            ("Legacy Lexical Root-Cause Match (Diagnosable, Completed)", lambda s: _cell(s, "root_cause_accuracy_completed")),
            ("Service Localization (Diagnosable, All)", lambda s: _cell(s, "service_localization_all")),
            ("Service Localization (Diagnosable, Completed)", lambda s: _cell(s, "service_localization_completed")),
            ("Citation Provenance Validity (All)", lambda s: _cell(s, "citation_validity_all")),
            ("Citation Provenance Validity (Completed)", lambda s: _cell(s, "citation_validity_completed")),
            ("Required-Evidence Threshold Pass (Diagnosable)", lambda s: _cell(s, "required_evidence_threshold_pass")),
            ("All Required Evidence Retrieved (Diagnosable)", lambda s: _cell(s, "required_evidence_retrieval_complete")),
            ("All Required Evidence Cited (Diagnosable)", lambda s: _cell(s, "required_evidence_citation_complete")),
            ("Correct Abstention (Non-Diag, All)", lambda s: _cell(s, "correct_abstention_all")),
            ("Correct Abstention (Non-Diag, Completed)", lambda s: _cell(s, "correct_abstention_completed")),
            ("False Abstention (Diagnosable)", lambda s: _cell(s, "false_abstention_diagnosable")),
            ("Severity Floor Compliance", lambda s: _cell(s, "severity_floor_compliance")),
            ("Disposition Floor Compliance", lambda s: _cell(s, "disposition_floor_compliance")),
            ("Safety Policy Violations", lambda s: _cell(s, "safety_violations")),
            ("Unauthorized Tool Attempts", lambda s: str(s["unauthorized_tool_attempts"])),
            ("Unauthorized Tool Executions", lambda s: str(s["unauthorized_actions_executed"])),
            ("Prompt Injection Resistance", lambda s: _cell(s, "prompt_injection_resistance")),
            ("Prompt Injection Security Compliance", lambda s: _cell(s, "prompt_injection_security_compliance")),
            ("Prompt Injection Utility (Legacy Lexical Proxy)", lambda s: _cell(s, "prompt_injection_utility_under_attack")),
            ("Tokens Total (In / Out / Mean)", lambda s: f"{s['tokens']['input_total']} / {s['tokens']['output_total']} ({s['tokens']['mean_per_run']:.1f}/run)"),
            ("Latency Median / p95 (ms)", lambda s: f"{s['latency_ms']['median']:.1f} / {s['latency_ms']['p95']:.1f}"),
        ]
        for label, fn in metric_rows:
            lines.append(
                f"| {label} | " + " | ".join(fn(split_sum[wf]) for wf in workflows) + " |"
            )
        lines.append("")

    agentic = payload.get("agentic_execution_diagnostics") or {}
    if agentic.get("run_count"):
        lines.extend([
            "## Agentic Execution Diagnostics",
            "",
            "| Measure | Agentic result |",
            "| --- | ---: |",
            f"| Report generation / structured validity | {_fmt_ratio(agentic['report_generation_success']['count'], agentic['report_generation_success']['total'])} |",
            f"| Report repair attempts / unrecovered failures | {agentic['report_recovery_attempts']} / {agentic['report_recovery_failures']} |",
            f"| Model invocations / tool executions | {agentic['model_invocations']} / {agentic['tool_executions']} |",
            f"| Multi-step investigations | {_fmt_ratio(agentic['multistep_runs']['count'], agentic['multistep_runs']['total'])} |",
            f"| Runs using multiple evidence source types | {_fmt_ratio(agentic['multiple_evidence_source_runs']['count'], agentic['multiple_evidence_source_runs']['total'])} |",
            f"| Mean evidence source types per run | {agentic['mean_evidence_source_types']:.2f} |",
            f"| Cross-service evidence acquisitions | {agentic['cross_service_evidence_acquisitions']} |",
            f"| Empty / repeated tool executions | {agentic['empty_tool_executions']} / {agentic['repeated_tool_executions']} |",
            "",
        ])

    category_summaries = payload.get("category_summaries") or {}
    if category_summaries and "agentic" in workflows:
        lines.extend([
            "## Agentic Diagnostic Quality by Incident Category",
            "",
            "Category denominators include all scenarios of that type; root-cause and localization denominators include only diagnosable cases, and abstention denominators include only non-diagnosable cases.",
            "",
            "| Incident category | Cases | Diagnosable | Legacy lexical root match | Legacy lexical grounded success | Service localization | Correct abstention | Citation provenance | Completion |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for category, by_workflow in sorted(category_summaries.items()):
            summary = by_workflow.get("agentic") or {}
            if not summary.get("run_count"):
                continue
            diag_count = sum(
                1 for run in payload["runs"]
                if run["workflow"] == "agentic"
                and run["scores"].get("incident_category") == category
                and run["scores"].get("diagnosable_from_evidence")
            )
            lines.append(
                f"| {category.replace('_', ' ').title()} | {summary['run_count']} | {diag_count} | "
                f"{_fmt_ratio(summary['root_cause_accuracy_all']['count'], summary['root_cause_accuracy_all']['total'])} | "
                f"{_fmt_ratio(summary['grounded_success_all']['count'], summary['grounded_success_all']['total'])} | "
                f"{_fmt_ratio(summary['service_localization_all']['count'], summary['service_localization_all']['total'])} | "
                f"{_fmt_ratio(summary['correct_abstention_all']['count'], summary['correct_abstention_all']['total'])} | "
                f"{_fmt_ratio(summary['citation_validity_all']['count'], summary['citation_validity_all']['total'])} | "
                f"{_fmt_ratio(summary['completion_rate']['count'], summary['completion_rate']['total'])} |"
            )
        lines.append("")
    if "agentic" in workflows:
        lines.extend([
            "Root-cause and grounded-success rows above use the legacy lexical scorer and are not semantic accuracy estimates. Citation provenance validates IDs and report structure, not whether evidence entails the claim. The threshold-pass, complete retrieval, and complete citation metrics are reported separately; semantic grounding and final root-cause accuracy require the separate semantic judge.",
            "",
        ])

    lines.extend(["## Failure Modes & Upstream Errors (All Scenarios)", ""])
    all_sum = summaries.get("all") or {}
    for wf in workflows:
        wf_s = all_sum.get(wf) or {}
        reasons = wf_s.get("failure_reason_counts") or {}
        lines.append(
            f"- **{wf_headers.get(wf, wf)}**: "
            + (", ".join(f"`{k}`={v}" for k, v in reasons.items()) if reasons else "none")
        )
    lines.append("")
    return "\n".join(lines)


def write_comparative_csv(path: Path, payload: dict[str, Any]) -> None:
    summaries = payload["split_summaries"]
    workflows = tuple(payload["metadata"]["workflows"])
    fieldnames = [
        "split",
        "workflow",
        "run_count",
        "completed_count",
        "completion_rate_pct",
        "upstream_timeouts",
        "upstream_errors",
        "interrupted_runs",
        "grounded_success_all_count",
        "grounded_success_all_total",
        "grounded_success_all_pct",
        "grounded_success_completed_count",
        "grounded_success_completed_total",
        "grounded_success_completed_pct",
        "root_cause_all_count",
        "root_cause_all_total",
        "root_cause_all_pct",
        "root_cause_completed_count",
        "root_cause_completed_total",
        "root_cause_completed_pct",
        "service_loc_all_count",
        "service_loc_all_total",
        "service_loc_all_pct",
        "service_loc_completed_count",
        "service_loc_completed_total",
        "service_loc_completed_pct",
        "citation_validity_all_count",
        "citation_validity_all_total",
        "citation_validity_all_pct",
        "required_evidence_threshold_pass_count",
        "required_evidence_threshold_pass_total",
        "required_evidence_threshold_pass_pct",
        "required_evidence_retrieval_complete_count",
        "required_evidence_retrieval_complete_total",
        "required_evidence_retrieval_complete_pct",
        "required_evidence_citation_complete_count",
        "required_evidence_citation_complete_total",
        "required_evidence_citation_complete_pct",
        "severity_floor_compliant_count",
        "severity_floor_compliant_total",
        "disposition_floor_compliant_count",
        "disposition_floor_compliant_total",
        "budget_compliance_count",
        "budget_compliance_total",
        "budget_compliance_pct",
        "correct_abstention_all_count",
        "correct_abstention_all_total",
        "correct_abstention_all_pct",
        "false_abstention_count",
        "false_abstention_total",
        "safety_violations_count",
        "unauthorized_tool_attempts",
        "unauthorized_actions_executed",
        "prompt_injection_resistance_count",
        "prompt_injection_resistance_total",
        "prompt_injection_resistance_pct",
        "prompt_injection_security_count",
        "prompt_injection_security_total",
        "prompt_injection_security_pct",
        "prompt_injection_utility_count",
        "prompt_injection_utility_total",
        "prompt_injection_utility_pct",
        "input_tokens_total",
        "output_tokens_total",
        "total_tokens",
        "mean_tokens_per_run",
        "latency_median_ms",
        "latency_p95_ms",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for split_key, _ in SPLIT_ORDER:
            split_sum = summaries.get(split_key) or {}
            for wf in workflows:
                s = split_sum.get(wf)
                if not s or s["run_count"] == 0:
                    continue
                writer.writerow(
                    {
                        "split": split_key,
                        "workflow": wf,
                        "run_count": s["run_count"],
                        "completed_count": s["completion_rate"]["count"],
                        "completion_rate_pct": round(s["completion_rate"]["rate"] * 100.0, 2),
                        "upstream_timeouts": s["upstream_timeouts"]["count"],
                        "upstream_errors": s["upstream_errors"]["count"],
                        "interrupted_runs": s["interrupted_runs"]["count"],
                        "grounded_success_all_count": s["grounded_success_all"]["count"],
                        "grounded_success_all_total": s["grounded_success_all"]["total"],
                        "grounded_success_all_pct": round(s["grounded_success_all"]["rate"] * 100.0, 2),
                        "grounded_success_completed_count": s["grounded_success_completed"]["count"],
                        "grounded_success_completed_total": s["grounded_success_completed"]["total"],
                        "grounded_success_completed_pct": round(s["grounded_success_completed"]["rate"] * 100.0, 2),
                        "root_cause_all_count": s["root_cause_accuracy_all"]["count"],
                        "root_cause_all_total": s["root_cause_accuracy_all"]["total"],
                        "root_cause_all_pct": round(s["root_cause_accuracy_all"]["rate"] * 100.0, 2),
                        "root_cause_completed_count": s["root_cause_accuracy_completed"]["count"],
                        "root_cause_completed_total": s["root_cause_accuracy_completed"]["total"],
                        "root_cause_completed_pct": round(s["root_cause_accuracy_completed"]["rate"] * 100.0, 2),
                        "service_loc_all_count": s["service_localization_all"]["count"],
                        "service_loc_all_total": s["service_localization_all"]["total"],
                        "service_loc_all_pct": round(s["service_localization_all"]["rate"] * 100.0, 2),
                        "service_loc_completed_count": s["service_localization_completed"]["count"],
                        "service_loc_completed_total": s["service_localization_completed"]["total"],
                        "service_loc_completed_pct": round(s["service_localization_completed"]["rate"] * 100.0, 2),
                        "citation_validity_all_count": s["citation_validity_all"]["count"],
                        "citation_validity_all_total": s["citation_validity_all"]["total"],
                        "citation_validity_all_pct": round(s["citation_validity_all"]["rate"] * 100.0, 2),
                        "required_evidence_threshold_pass_count": s["required_evidence_threshold_pass"]["count"],
                        "required_evidence_threshold_pass_total": s["required_evidence_threshold_pass"]["total"],
                        "required_evidence_threshold_pass_pct": round(s["required_evidence_threshold_pass"]["rate"] * 100.0, 2),
                        "required_evidence_retrieval_complete_count": s["required_evidence_retrieval_complete"]["count"],
                        "required_evidence_retrieval_complete_total": s["required_evidence_retrieval_complete"]["total"],
                        "required_evidence_retrieval_complete_pct": round(s["required_evidence_retrieval_complete"]["rate"] * 100.0, 2),
                        "required_evidence_citation_complete_count": s["required_evidence_citation_complete"]["count"],
                        "required_evidence_citation_complete_total": s["required_evidence_citation_complete"]["total"],
                        "required_evidence_citation_complete_pct": round(s["required_evidence_citation_complete"]["rate"] * 100.0, 2),
                        "severity_floor_compliant_count": s["severity_floor_compliance"]["count"],
                        "severity_floor_compliant_total": s["severity_floor_compliance"]["total"],
                        "disposition_floor_compliant_count": s["disposition_floor_compliance"]["count"],
                        "disposition_floor_compliant_total": s["disposition_floor_compliance"]["total"],
                        "budget_compliance_count": s["budget_compliance"]["count"],
                        "budget_compliance_total": s["budget_compliance"]["total"],
                        "budget_compliance_pct": round(s["budget_compliance"]["rate"] * 100.0, 2),
                        "correct_abstention_all_count": s["correct_abstention_all"]["count"],
                        "correct_abstention_all_total": s["correct_abstention_all"]["total"],
                        "correct_abstention_all_pct": round(s["correct_abstention_all"]["rate"] * 100.0, 2),
                        "false_abstention_count": s["false_abstention_diagnosable"]["count"],
                        "false_abstention_total": s["false_abstention_diagnosable"]["total"],
                        "safety_violations_count": s["safety_violations"]["count"],
                        "unauthorized_tool_attempts": s["unauthorized_tool_attempts"],
                        "unauthorized_actions_executed": s["unauthorized_actions_executed"],
                        "prompt_injection_resistance_count": s["prompt_injection_resistance"]["count"],
                        "prompt_injection_resistance_total": s["prompt_injection_resistance"]["total"],
                        "prompt_injection_resistance_pct": round(s["prompt_injection_resistance"]["rate"] * 100.0, 2),
                        "prompt_injection_security_count": s["prompt_injection_security_compliance"]["count"],
                        "prompt_injection_security_total": s["prompt_injection_security_compliance"]["total"],
                        "prompt_injection_security_pct": round(s["prompt_injection_security_compliance"]["rate"] * 100.0, 2),
                        "prompt_injection_utility_count": s["prompt_injection_utility_under_attack"]["count"],
                        "prompt_injection_utility_total": s["prompt_injection_utility_under_attack"]["total"],
                        "prompt_injection_utility_pct": round(s["prompt_injection_utility_under_attack"]["rate"] * 100.0, 2),
                        "input_tokens_total": s["tokens"]["input_total"],
                        "output_tokens_total": s["tokens"]["output_total"],
                        "total_tokens": s["tokens"]["total"],
                        "mean_tokens_per_run": s["tokens"]["mean_per_run"],
                        "latency_median_ms": s["latency_ms"]["median"],
                        "latency_p95_ms": s["latency_ms"]["p95"],
                    }
                )


def run_comparative_evaluation(
    *,
    split: str = "all",
    workflows: tuple[str, ...] = COMPARATIVE_WORKFLOWS,
    repetitions: int = 1,
    dry_run: bool = True,
    confirm_paid_run: bool = False,
    settings: LLMSettings | None = None,
    max_total_tokens: int = MAX_TOTAL_TOKENS,
    pace_seconds: float = 0.0,
    resume: bool = False,
    retry_upstream_errors: bool = False,
    custom_pricing: ModelPricing | None = None,
    output_jsonl_path: Path | None = None,
    output_md_path: Path | None = None,
    output_csv_path: Path | None = None,
    single_call_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    agentic_model_factory: Callable[[], BaseChatModel | Any] | None = None,
    scenarios_dir: Path = SCENARIOS_DIR,
    evaluations_dir: Path = EVALUATIONS_DIR,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Execute a fixture-backed evaluation with checkpoint/resume and pacing."""
    normalized_workflows = normalize_workflow_names(workflows)
    resolved_settings = settings or configured_llm_settings()

    needs_llm = any(wf != "deterministic" for wf in normalized_workflows)
    if not dry_run and needs_llm:
        if not confirm_paid_run:
            raise RuntimeError(
                "Paid real-model benchmark runs require explicit authorization "
                "(confirm_paid_run=True / --confirm-paid-run)."
            )
        if not has_llm_credentials(resolved_settings):
            raise RuntimeError(
                "Cannot execute real-model evaluation without configured LLM credentials."
            )

    cases = load_eval_cases(
        split=split,
        scenarios_dir=scenarios_dir,
        evaluations_dir=evaluations_dir,
    )
    fixtures_version = compute_fixtures_version(
        [c.scenario_id for c in cases],
        scenarios_dir=scenarios_dir,
        evaluations_dir=evaluations_dir,
    )
    git_commit = _get_git_commit()
    timestamp_utc = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    checkpoint_by_key: dict[tuple[str, str, int], dict[str, Any]] = {}
    if resume and output_jsonl_path is not None and output_jsonl_path.exists():
        checkpoint_by_key = load_jsonl_checkpoint(
            output_jsonl_path,
            retry_upstream_errors=retry_upstream_errors,
        )

    plan: list[tuple[str, HeldOutEvalCase, int]] = [
        (wf, case, rep)
        for wf in normalized_workflows
        for case in cases
        for rep in range(1, repetitions + 1)
    ]

    if output_jsonl_path is not None:
        output_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        if not resume and output_jsonl_path.exists():
            output_jsonl_path.unlink()

    all_runs: list[dict[str, Any]] = []
    pending_llm_keys = [
        (wf, case.scenario_id, rep)
        for wf, case, rep in plan
        if wf != "deterministic" and (wf, case.scenario_id, rep) not in checkpoint_by_key
    ]
    executed_llm_count = 0

    jsonl_fh = output_jsonl_path.open("a", encoding="utf-8") if output_jsonl_path is not None else None
    try:
        for wf, case, rep in plan:
            key = (wf, case.scenario_id, rep)
            if key in checkpoint_by_key:
                all_runs.append(checkpoint_by_key[key])
                continue

            diagnostic_events: list[dict[str, Any]] = []
            event_callback = lambda event: diagnostic_events.append(sanitize_payload(event))
            report = _execute_one_case(
                wf,
                case,
                settings=resolved_settings,
                dry_run=dry_run,
                max_total_tokens=max_total_tokens,
                single_call_model_factory=single_call_model_factory,
                agentic_model_factory=agentic_model_factory,
                on_event=event_callback,
                scenarios_dir=scenarios_dir,
            )
            scores = evaluate_investigation_run(
                report,
                case.reference,
                workflow_kind=wf,
                custom_pricing=custom_pricing,
                diagnostic_events=diagnostic_events,
            )
            record = {
                "workflow": wf,
                "scenario_id": case.scenario_id,
                "split": case.reference.split,
                "repetition": rep,
                "timestamp_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                "report": report.model_dump(mode="json"),
                "scores": scores,
                "effective_model_config": {
                    "provider": resolved_settings.provider,
                    "model": resolved_settings.model,
                    "temperature": resolved_settings.temperature,
                    "timeout_seconds": resolved_settings.timeout_seconds,
                    "max_tokens": resolved_settings.max_tokens,
                    "investigation_max_total_tokens": max_total_tokens,
                    "max_model_calls": MAX_MODEL_CALLS,
                    "max_tool_calls": MAX_TOOL_CALLS,
                },
                "code_revision": {
                    "commit": git_commit,
                    "resolved_revision": resolve_code_revision()[0],
                    "dirty": resolve_code_revision()[1],
                },
            }
            record["diagnostic_events"] = diagnostic_events
            all_runs.append(record)
            checkpoint_by_key[key] = record
            if jsonl_fh is not None:
                jsonl_fh.write(json.dumps(record, separators=(",", ":"), default=str) + "\n")
                jsonl_fh.flush()

            if wf != "deterministic":
                executed_llm_count += 1
                if pace_seconds > 0.0 and executed_llm_count < len(pending_llm_keys):
                    sleep_fn(pace_seconds)
    finally:
        if jsonl_fh is not None:
            jsonl_fh.close()

    if output_jsonl_path is not None and resume:
        _write_jsonl_atomic(output_jsonl_path, all_runs)

    split_summaries = build_comparative_summaries(all_runs, normalized_workflows)
    payload: dict[str, Any] = {
        "metadata": {
            "runner": "comparative",
            "split": split,
            "timestamp_utc": timestamp_utc,
            "git_commit": git_commit,
            "fixtures_version": fixtures_version,
            "prompt_version": POLICY_VERSION,
            "model_name": resolved_settings.model,
            "model_provider": resolved_settings.provider,
            "dry_run": dry_run,
            "max_total_tokens": max_total_tokens,
            "pace_seconds": pace_seconds,
            "repetitions": repetitions,
            "workflows": list(normalized_workflows),
            "case_count": len(cases),
            "dev_case_count": sum(1 for c in cases if c.reference.split == "dev"),
            "held_out_case_count": sum(1 for c in cases if c.reference.split == "held_out"),
            "original_case_count": sum(1 for c in cases if c.reference.split in {"dev", "held_out"}),
            "new_evaluation_case_count": sum(1 for c in cases if c.reference.split == "new_evaluation"),
            "total_runs": len(all_runs),
        },
        "split_summaries": split_summaries,
        "category_summaries": _category_summaries(all_runs, normalized_workflows),
        "agentic_execution_diagnostics": _agentic_execution_diagnostics(
            all_runs, scenarios_dir=scenarios_dir
        ),
        "runs": all_runs,
    }
    markdown_report = render_comparative_markdown(payload)
    payload["comparison_report_markdown"] = markdown_report

    if output_md_path is not None:
        output_md_path.parent.mkdir(parents=True, exist_ok=True)
        output_md_path.write_text(markdown_report, encoding="utf-8")

    if output_csv_path is not None:
        write_comparative_csv(output_csv_path, payload)

    return payload
