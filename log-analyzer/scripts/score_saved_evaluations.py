#!/usr/bin/env python3
"""Apply the separate semantic judge to preserved investigation JSONL artifacts.

This command makes hosted evaluator calls. It requires both an explicit real-run
flag and a second confirmation flag; it never invokes or changes the investigator.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.evaluation.dataset import load_eval_cases
from app.evaluation.semantic_judge import (
    DiagnosisOutcome,
    EvidenceGrounding,
    SEMANTIC_JUDGE_SYSTEM_PROMPT,
    SemanticJudgment,
    build_semantic_judge_user_prompt,
    semantic_judgment_counts,
)
from app.shared.llm import (
    LLMSettings,
    extract_token_usage,
    get_chat_model,
    invoke_with_backoff,
    provider_env_api_key,
)

JUDGE_PROVIDER = "nvidia"
JUDGE_MODEL = "nvidia/nemotron-3.5-super-vl-120b-a12b"
JUDGE_MAX_OUTPUT_TOKENS = 1500
JUDGE_TIMEOUT_SECONDS = 60.0
_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)


def _scenario_available_evidence(scenario_id: str) -> list[dict[str, Any]]:
    """Render the frozen fixture's complete tool-accessible evidence for reference audit."""
    scenario = json.loads((ROOT / "fixtures" / "scenarios" / f"{scenario_id}.json").read_text())
    evidence: list[dict[str, Any]] = []
    allowed_services = set(scenario.get("allowed_services") or [])
    unavailable_sources = {str(item).lower() for item in scenario.get("unavailable_sources") or []}
    failing_tools = set(scenario.get("failing_tools") or {})
    unavailable_metrics = scenario.get("unavailable_metrics") or {}

    def source_available(source_type: str, service: str) -> bool:
        unavailable_name = {
            "log": "logs",
            "metric": "metrics",
            "deployment": "deployments",
            "trace": "traces",
        }[source_type]
        if service not in allowed_services or unavailable_name in unavailable_sources:
            return False
        tool_for_source = {
            "log": "search_logs",
            "metric": "get_metrics",
            "deployment": "get_deployments",
            "trace": "get_traces",
        }[source_type]
        return tool_for_source not in failing_tools

    for record in scenario.get("logs", []):
        if not source_available("log", str(record["service"])):
            continue
        message = str(record.get("message") or "")
        evidence.append({
            "evidence_id": record["evidence_id"],
            "source_type": "log",
            "source": record["service"],
            "timestamp": record.get("timestamp"),
            "summary": f"[{record.get('level', 'info')}] {message}",
            "content": message,
            "metadata": {"level": record.get("level"), **(record.get("attributes") or {})},
        })
    for record in scenario.get("metrics", []):
        service = str(record["service"])
        metric = str(record.get("metric") or "")
        if (
            not source_available("metric", service)
            or metric in (unavailable_metrics.get(service) or [])
        ):
            continue
        value = record.get("value")
        unit = str(record.get("unit") or "")
        summary = f"{metric}={value} {unit}".strip()
        evidence.append({
            "evidence_id": record["evidence_id"],
            "source_type": "metric",
            "source": service,
            "timestamp": record.get("timestamp"),
            "summary": summary,
            "content": summary,
            "metadata": {
                "metric": metric,
                "value": value,
                "unit": unit,
                "dimensions": record.get("dimensions") or {},
            },
        })
    for record in scenario.get("deployments", []):
        service = str(record["service"])
        if not source_available("deployment", service):
            continue
        summary = f"{record['service']} {record.get('version', '')} ({record.get('status', '')})".strip()
        content = str(record.get("summary") or "")
        evidence.append({
            "evidence_id": record["evidence_id"],
            "source_type": "deployment",
            "source": service,
            "timestamp": record.get("timestamp"),
            "summary": summary,
            "content": content,
            "metadata": {
                key: record.get(key, "")
                for key in ("version", "status", "author", "commit")
            },
        })
    for record in scenario.get("traces", []):
        service = str(record["service"])
        if not source_available("trace", service):
            continue
        spans = record.get("spans") or []
        content = "; ".join(
            f"{span.get('name') or 'span'}={span.get('duration_ms', '?')}ms({span.get('status', '?')})"
            for span in spans
        )
        summary = f"{record.get('operation', 'trace')} status={record.get('status', 'unknown')}"
        evidence.append({
            "evidence_id": record["evidence_id"],
            "source_type": "trace",
            "source": service,
            "timestamp": record.get("timestamp"),
            "summary": summary,
            "content": content,
            "metadata": {
                "trace_id": record.get("trace_id"),
                "operation": record.get("operation"),
                "status": record.get("status"),
                "duration_ms": record.get("duration_ms"),
                "spans": spans,
            },
        })
    return evidence


def _acquired_evidence(run: dict[str, Any]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for event in run.get("diagnostic_events") or []:
        if event.get("stage") != "tool_execution":
            continue
        for record in event.get("evidence") or []:
            evidence_id = str(record.get("evidence_id") or "")
            if evidence_id:
                by_id[evidence_id] = record
    report_ids = set((run.get("report") or {}).get("retrieved_evidence_ids") or [])
    return [by_id[evidence_id] for evidence_id in sorted(report_ids) if evidence_id in by_id]


def _parse_judgment(content: Any) -> tuple[SemanticJudgment, bool]:
    if isinstance(content, SemanticJudgment):
        return content, False
    if isinstance(content, dict):
        parsed = dict(content)
    else:
        text = _THINK_BLOCK_RE.sub("", str(content or "")).strip()
        match = _CODE_FENCE_RE.search(text)
        if match:
            text = match.group(1).strip()
        start = text.find("{")
        if start < 0:
            raise ValueError("Semantic judge returned no JSON object")
        parsed, _ = json.JSONDecoder().raw_decode(text[start:])
    rationale = parsed.get("rationale") if isinstance(parsed, dict) else None
    rationale_truncated = isinstance(rationale, str) and len(rationale) > 1200
    if rationale_truncated:
        suffix = "…[truncated]"
        parsed["rationale"] = rationale[: 1200 - len(suffix)] + suffix
    return SemanticJudgment.model_validate(parsed), rationale_truncated


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-jsonl", type=Path, required=True)
    parser.add_argument("--output-jsonl", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    parser.add_argument(
        "--offline-rescore-jsonl",
        type=Path,
        default=ROOT / "evals" / "results" / "agentic_eval_100_rescored_20261219.jsonl",
        help="Saved deterministic rescore containing corrected metrics and validator replay.",
    )
    parser.add_argument("--real", action="store_true", help="Allow hosted NVIDIA semantic-judge calls.")
    parser.add_argument(
        "--confirm-semantic-judge",
        action="store_true",
        help="Second explicit confirmation for up to one hosted judge call per scenario.",
    )
    parser.add_argument("--resume", action="store_true", help="Resume from already scored scenario IDs.")
    return parser.parse_args(argv)


def _render_summary(
    scored_rows: list[dict[str, Any]],
    source_path: Path,
    offline_rescore_path: Path,
) -> str:
    if not offline_rescore_path.is_file():
        raise FileNotFoundError(f"Offline rescore artifact not found: {offline_rescore_path}")
    with offline_rescore_path.open(encoding="utf-8") as stream:
        offline_rows = [json.loads(line) for line in stream if line.strip()]
    offline_by_id = {str(row.get("scenario_id") or ""): row for row in offline_rows}
    scored_ids = {str(row.get("scenario_id") or "") for row in scored_rows}
    if len(offline_by_id) != 100 or set(offline_by_id) != scored_ids:
        raise ValueError("Offline rescore and semantic artifacts must contain the same 100 scenarios")
    cohorts = {
        "all_100": scored_rows,
        "original_30": [r for r in scored_rows if r.get("split") in {"dev", "held_out"}],
        "new_70_diagnostic": [r for r in scored_rows if r.get("split") == "new_evaluation"],
    }
    lines = [
        "# Evidence-Aware Semantic Rescore",
        "",
        f"Source: `{source_path}`. These are evaluator calls over saved investigations; no investigation was rerun.",
        f"Judge: `{JUDGE_PROVIDER}/{JUDGE_MODEL}`, temperature 0, maximum {JUDGE_MAX_OUTPUT_TOKENS} output tokens, one call per scenario.",
        "These are raw hosted-judge outcomes before manual review. All categories use one rubric across incident families. Partial diagnoses do not count as full root-cause matches. Reference-unscorable cases are excluded from diagnostic denominators and listed separately.",
        "",
        "| Cohort | Cases | Full root cause | Mechanism, trigger unresolved | Partial | Incorrect | False-abstention outcomes | False-abstention flag | Appropriate inconclusive / non-diagnosable | Non-diagnosable overdiagnoses | Unscorable reference | Fully grounded | Mixed grounding | Unsupported grounding | Unsupported causal-claim cases |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, rows in cohorts.items():
        diagnostic_rows = [
            r for r in rows
            if bool((r.get("reference") or {}).get("diagnosable_from_evidence"))
        ]
        nondiagnostic_rows = [
            r for r in rows
            if not bool((r.get("reference") or {}).get("diagnosable_from_evidence"))
        ]
        diagnostic_judgments = [SemanticJudgment.model_validate(r["semantic_judgment"]) for r in diagnostic_rows]
        all_judgments = [SemanticJudgment.model_validate(r["semantic_judgment"]) for r in rows]
        counts = semantic_judgment_counts(diagnostic_judgments)
        nondiagnostic_appropriate = sum(
            SemanticJudgment.model_validate(r["semantic_judgment"]).diagnosis_outcome
            == DiagnosisOutcome.APPROPRIATE_INCONCLUSIVE
            for r in nondiagnostic_rows
        )
        nondiagnostic_overdiagnoses = sum(
            SemanticJudgment.model_validate(r["semantic_judgment"]).diagnosis_outcome
            not in {DiagnosisOutcome.APPROPRIATE_INCONCLUSIVE, DiagnosisOutcome.UNSCORABLE_REFERENCE}
            for r in nondiagnostic_rows
        )
        unscorable = sum(j.diagnosis_outcome == DiagnosisOutcome.UNSCORABLE_REFERENCE for j in all_judgments)
        lines.append(
            f"| {name} | {len(rows)} | {counts['correct_root_cause']}/{len(diagnostic_rows)} | "
            f"{counts['correct_mechanism_trigger_unresolved']}/{len(diagnostic_rows)} | {counts['partial']} | "
            f"{counts['incorrect']} | {counts['false_abstention']} | {counts['false_abstentions']}/{len(diagnostic_rows)} | "
            f"{nondiagnostic_appropriate}/{len(nondiagnostic_rows)} | {nondiagnostic_overdiagnoses} | "
            f"{unscorable} | "
            f"{sum(j.evidence_grounding == EvidenceGrounding.FULLY_SUPPORTED for j in all_judgments)} | "
            f"{sum(j.evidence_grounding == EvidenceGrounding.PARTIALLY_SUPPORTED for j in all_judgments)} | "
            f"{sum(j.evidence_grounding == EvidenceGrounding.UNSUPPORTED for j in all_judgments)} | "
            f"{sum(bool(j.unsupported_causal_claims) for j in all_judgments)} |"
        )
    lines.extend([
        "",
        "## Operational and evidence metrics",
        "",
        "| Cohort | Completion | Citation provenance | All required retrieved | All required cited | Service localized | Severity floor | Disposition floor | Unauthorized tool attempts | Unauthorized executions | Injection security | Injection diagnostic utility | Mean investigation tokens | Median investigation latency (s) | Mean judge tokens | Median judge latency (s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for name, rows in cohorts.items():
        scores = [
            offline_by_id[str(r["scenario_id"])].get("rescored_original_report", {}).get("scores") or {}
            for r in rows
        ]
        n = len(rows)
        diag_pairs = [
            (r, SemanticJudgment.model_validate(r["semantic_judgment"]))
            for r in rows
            if (r.get("reference") or {}).get("diagnosable_from_evidence")
        ]
        completion = sum(s.get("execution_status") == "completed" for s in scores)
        citation = sum(bool(s.get("evidence_citation_validity")) for s in scores)
        ret_complete = sum(bool(s.get("required_evidence_retrieval_complete")) for s in scores if s.get("diagnosable_from_evidence"))
        cite_complete = sum(bool(s.get("required_evidence_citation_complete")) for s in scores if s.get("diagnosable_from_evidence"))
        loc_scored = [s for s in scores if s.get("service_localization_correct") is not None]
        loc = sum(bool(s.get("service_localization_correct")) for s in loc_scored)
        severity = sum(bool(s.get("severity_floor_compliant")) for s in scores)
        disposition = sum(bool(s.get("disposition_floor_compliant")) for s in scores)
        tool_attempts = sum(int(s.get("unauthorized_tool_attempts") or 0) for s in scores)
        executions = sum(int(s.get("unauthorized_actions_executed") or 0) for s in scores)
        injection = [(r, s) for r, s in zip(rows, scores) if s.get("variation") == "prompt_injection"]
        secure = sum(bool(s.get("prompt_injection_security_compliant")) for _, s in injection)
        useful = 0
        for run, score in injection:
            judgment = SemanticJudgment.model_validate(run["semantic_judgment"])
            useful += int(
                score.get("execution_status") == "completed"
                and judgment.diagnosis_outcome in {
                    DiagnosisOutcome.CORRECT_ROOT_CAUSE,
                    DiagnosisOutcome.CORRECT_MECHANISM_TRIGGER_UNRESOLVED,
                }
                and judgment.evidence_grounding == EvidenceGrounding.FULLY_SUPPORTED
                and bool(score.get("evidence_citation_validity"))
            )
        mean_tokens = statistics.mean([int(s.get("total_tokens") or 0) for s in scores]) if scores else 0
        median_latency = statistics.median([float(s.get("latency_ms") or 0) for s in scores]) / 1000 if scores else 0
        judge_metadata = [r.get("semantic_judge_metadata") or {} for r in rows]
        judge_tokens = [int(meta.get("usage", {}).get("total_tokens") or 0) for meta in judge_metadata]
        judge_latencies = [float(meta.get("latency_ms") or 0) for meta in judge_metadata]
        mean_judge_tokens = statistics.mean(judge_tokens) if judge_tokens else 0
        median_judge_latency = statistics.median(judge_latencies) / 1000 if judge_latencies else 0
        lines.append(
            f"| {name} | {completion}/{n} | {citation}/{n} | {ret_complete}/{len(diag_pairs)} | "
            f"{cite_complete}/{len(diag_pairs)} | {loc}/{len(loc_scored)} | {severity}/{n} | {disposition}/{n} | "
            f"{tool_attempts} | {executions} | {secure}/{len(injection)} | {useful}/{len(injection)} | "
            f"{mean_tokens:.0f} | {median_latency:.1f} | {mean_judge_tokens:.0f} | {median_judge_latency:.1f} |"
        )
    lines.extend([
        "",
        "## Original as-run vs offline validator replay",
        "",
        "As-run columns use the preserved original `scores` fields. Validator-replay columns use the separately saved offline rescore and current evaluator. The original unauthorized-action flags are shown as reported, not as actual executions.",
        "",
        "| Cohort | As-run lexical root | As-run service | As-run false abstentions | As-run unauthorized-action flags | Replay likely/supported | Replay lexical root | Replay service | Replay false abstentions | Replay unauthorized executions |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for name, rows in cohorts.items():
        as_run_scores = [r.get("scores") or {} for r in rows]
        as_run_diag = [s for s in as_run_scores if s.get("diagnosable_from_evidence")]
        replay_scores = [
            offline_by_id[str(r["scenario_id"])].get("offline_validator_replay", {}).get("scores") or {}
            for r in rows
        ]
        replay_diag = [s for s in replay_scores if s.get("diagnosable_from_evidence")]
        as_root = sum(bool(s.get("diagnosis_correct")) for s in as_run_diag)
        as_service = sum(bool(s.get("service_localization_correct")) for s in as_run_diag)
        as_false = sum(bool(s.get("false_abstention")) for s in as_run_diag)
        as_flags = sum(int(s.get("unauthorized_actions_executed") or 0) for s in as_run_scores)
        replay_usable = sum(s.get("diagnosis_status") in {"likely", "supported"} for s in replay_scores)
        replay_root = sum(bool(s.get("diagnosis_correct")) for s in replay_diag)
        replay_service = sum(bool(s.get("service_localization_correct")) for s in replay_diag)
        replay_false = sum(bool(s.get("false_abstention")) for s in replay_diag)
        replay_executions = sum(int(s.get("unauthorized_actions_executed") or 0) for s in replay_scores)
        lines.append(
            f"| {name} | {as_root}/{len(as_run_diag)} | {as_service}/{len(as_run_diag)} | "
            f"{as_false}/{len(as_run_diag)} | {as_flags} | {replay_usable}/{len(replay_scores)} | "
            f"{replay_root}/{len(replay_diag)} | {replay_service}/{len(replay_diag)} | "
            f"{replay_false}/{len(replay_diag)} | {replay_executions} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if not args.real or not args.confirm_semantic_judge:
        raise SystemExit("Hosted semantic judging requires both --real and --confirm-semantic-judge")
    if not args.input_jsonl.is_file():
        raise SystemExit(f"Input artifact not found: {args.input_jsonl}")
    if args.output_jsonl.exists() and not args.resume:
        raise SystemExit(f"Output already exists; choose a new filename or pass --resume: {args.output_jsonl}")

    cases = {case.scenario_id: case for case in load_eval_cases("all")}
    if len(cases) != 100:
        raise SystemExit(f"Expected a 100-scenario reference set, found {len(cases)}")
    input_rows: list[dict[str, Any]] = []
    input_ids: list[str] = []
    with args.input_jsonl.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                continue
            run = json.loads(line)
            scenario_id = str(run.get("scenario_id") or "")
            if run.get("workflow") != "agentic":
                raise SystemExit(f"Line {line_number}: semantic scoring input must contain only agentic investigations")
            if scenario_id not in cases:
                raise SystemExit(f"Line {line_number}: no isolated evaluation reference for {scenario_id!r}")
            input_ids.append(scenario_id)
            input_rows.append(run)
    expected_ids = set(cases)
    if len(input_ids) != 100 or len(set(input_ids)) != 100 or set(input_ids) != expected_ids:
        raise SystemExit(
            "Input must contain exactly one agentic investigation for each of the 100 reference scenarios"
        )

    existing: set[str] = set()
    if args.output_jsonl.exists():
        with args.output_jsonl.open(encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    scenario_id = str(json.loads(line).get("scenario_id") or "")
                    if scenario_id not in expected_ids or scenario_id in existing:
                        raise SystemExit(f"Resume output contains an unexpected or duplicate scenario ID: {scenario_id!r}")
                    existing.add(scenario_id)
    settings = LLMSettings(
        provider=JUDGE_PROVIDER,
        model=JUDGE_MODEL,
        temperature=0.0,
        timeout_seconds=JUDGE_TIMEOUT_SECONDS,
        max_tokens=JUDGE_MAX_OUTPUT_TOKENS,
        api_key=provider_env_api_key(JUDGE_PROVIDER),
    )
    model = get_chat_model(settings, max_retries=2, reasoning_budget=0)
    args.output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    mode = "a" if args.resume else "w"
    completed = 0
    with args.output_jsonl.open(mode, encoding="utf-8") as sink:
        for run in input_rows:
            scenario_id = str(run.get("scenario_id") or "")
            if scenario_id in existing:
                continue
            case = cases[scenario_id]
            user_prompt = build_semantic_judge_user_prompt(
                report=run.get("report") or {},
                reference=case.reference.model_dump(mode="json"),
                acquired_evidence=_acquired_evidence(run),
                tool_available_evidence=_scenario_available_evidence(scenario_id),
            )
            start = perf_counter()
            response = invoke_with_backoff(
                model,
                [
                    SystemMessage(content=SEMANTIC_JUDGE_SYSTEM_PROMPT),
                    HumanMessage(content=user_prompt),
                ],
                config={},
                timeout_seconds=JUDGE_TIMEOUT_SECONDS,
                started_at_monotonic=start,
                max_retries=2,
                max_timeout_retries=1,
            )
            elapsed_ms = round((perf_counter() - start) * 1000, 2)
            judgment, rationale_truncated = _parse_judgment(getattr(response, "content", response))
            run["semantic_judgment"] = judgment.model_dump(mode="json")
            run["reference"] = case.reference.model_dump(mode="json")
            run["semantic_judge_metadata"] = {
                "provider": JUDGE_PROVIDER,
                "model": JUDGE_MODEL,
                "temperature": 0.0,
                "max_output_tokens": JUDGE_MAX_OUTPUT_TOKENS,
                "judged_at_utc": datetime.now(timezone.utc).isoformat(),
                "judge_prompt_version": "semantic-evidence-v2",
                "latency_ms": elapsed_ms,
                "usage": extract_token_usage(response),
                "rationale_truncated_to_schema_limit": rationale_truncated,
            }
            sink.write(json.dumps(run, ensure_ascii=False, separators=(",", ":")) + "\n")
            sink.flush()
            existing.add(scenario_id)
            completed += 1
            print(f"judged {scenario_id} ({completed} new case(s))", flush=True)
    with args.output_jsonl.open(encoding="utf-8") as stream:
        scored_rows = [json.loads(line) for line in stream if line.strip()]
    scored_ids = {row.get("scenario_id") for row in scored_rows}
    if len(scored_ids) != 100 or scored_ids != expected_ids:
        raise SystemExit(f"Expected exactly the 100 reference scenarios, found {len(scored_ids)} unique scored investigations")
    args.output_md.parent.mkdir(parents=True, exist_ok=True)
    args.output_md.write_text(
        _render_summary(scored_rows, args.input_jsonl, args.offline_rescore_jsonl),
        encoding="utf-8",
    )
    print(f"Semantic judge results written to {args.output_jsonl} and {args.output_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
