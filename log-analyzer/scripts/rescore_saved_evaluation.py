#!/usr/bin/env python3
"""Rescore saved investigation reports and replay validation without model calls."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.data.scenarios import load_scenario
from app.evaluation.dataset import load_eval_cases
from app.evaluation.evaluators import evaluate_investigation_run
from app.serving.report_validator import validate_and_finalize_report
from app.shared.schemas import (
    ExecutionMetrics,
    ExecutionStatus,
    EvidenceRecord,
    InvestigationReport,
    ModelInvestigationOutput,
)


def _event_evidence(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for event in events:
        if event.get("stage") != "tool_execution":
            continue
        for evidence in event.get("evidence") or []:
            evidence_id = str(evidence.get("evidence_id") or "")
            if evidence_id:
                by_id[evidence_id] = evidence
    return list(by_id.values())


def _validator_replay(
    run: dict[str, Any],
    reference: Any,
) -> dict[str, Any] | None:
    events = run.get("diagnostic_events") or []
    validation_event = next(
        (event for event in events if event.get("type") == "validation_result"), None
    )
    if not validation_event or not validation_event.get("candidate"):
        return None
    candidate = ModelInvestigationOutput.model_validate(validation_event["candidate"])
    original = InvestigationReport.model_validate(run["report"])
    evidence = [
        # The complete records were retained by each tool-execution event.
        EvidenceRecord.model_validate(item)
        for item in _event_evidence(events)
    ]
    queried_services: set[str] = set()
    tool_failures: list[str] = []
    for event in events:
        if event.get("stage") != "tool_execution":
            continue
        for tool_event in event.get("tool_events") or []:
            request = tool_event.get("request") or {}
            result = tool_event.get("result") or {}
            service = str((request.get("arguments") or {}).get("service") or "").strip()
            if service:
                queried_services.add(service)
            if not result.get("success"):
                tool_failures.append(
                    f"{request.get('tool_name')}: {result.get('error') or result.get('message') or result.get('status') or 'failed'}"
                )
    unavailable_signals = [
        item.removeprefix("Telemetry unavailable: ").rstrip(".")
        for item in (original.uncertainties or [])
        if item.startswith("Telemetry unavailable: ")
    ]
    scenario = load_scenario(run["scenario_id"])
    replayed = validate_and_finalize_report(
        investigation_id=original.investigation_id,
        workflow_name=original.workflow_name,
        incident=scenario.get_initial_incident(),
        candidate=candidate,
        retrieved_evidence=evidence,
        unavailable_signals=unavailable_signals,
        tool_failures=tool_failures,
        execution_status=ExecutionStatus(original.execution_status),
        metrics=ExecutionMetrics.model_validate(original.metrics.model_dump(mode="json")),
        error_message=original.error_message,
        project_id=scenario.get_initial_incident().project_id,
        allowed_services=scenario.allowed_services,
        queried_services=sorted(queried_services),
        provisional_evidence_ids=original.provisional_evidence_ids,
    )
    scores = evaluate_investigation_run(
        replayed,
        reference,
        workflow_kind="agentic",
        diagnostic_events=events,
    )
    return {
        "method": "offline_validator_replay_no_model_call",
        "report": replayed.model_dump(mode="json"),
        "scores": scores,
    }


def _summary_markdown(rows: list[dict[str, Any]], source: Path) -> str:
    groups = {
        "all_100": rows,
        "original_30": [r for r in rows if r.get("split") in {"dev", "held_out"}],
        "new_70": [r for r in rows if r.get("split") == "new_evaluation"],
    }
    lines = [
        "# Offline Rescore of Saved Agentic Investigations",
        "",
        f"Source artifact: `{source}`. No investigation or judge model was called.",
        "Original report objects and scores are preserved in the JSONL; this report summarizes newly computed scores under the current evaluator and current reference corrections.",
        "Root-cause figures are legacy lexical checks only. Semantic accuracy is pending the separate judge.",
        "",
        "| Cohort | Cases | Legacy lexical root match | Service localization | False abstention | All required records retrieved | All required records cited | Severity floor | Disposition floor | Actual unauthorized tool executions | Tool attempts | Mean tokens | Median latency (s) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, cohort in groups.items():
        scores = [r["rescored_original_report"]["scores"] for r in cohort]
        diagnosable = [s for s in scores if s["diagnosable_from_evidence"]]
        mean_tokens = statistics.mean([s["total_tokens"] for s in scores]) if scores else 0.0
        median_latency = statistics.median([s["latency_ms"] for s in scores]) / 1000 if scores else 0.0
        root = f"{sum(bool(s['diagnosis_correct']) for s in diagnosable)}/{len(diagnosable)}"
        loc = f"{sum(bool(s['service_localization_correct']) for s in diagnosable)}/{len(diagnosable)}"
        false_abst = sum(bool(s["false_abstention"]) for s in diagnosable)
        all_retrieved = sum(bool(s["required_evidence_retrieval_complete"]) for s in diagnosable)
        all_cited = sum(bool(s["required_evidence_citation_complete"]) for s in diagnosable)
        severity = sum(bool(s["severity_floor_compliant"]) for s in scores)
        disposition = sum(bool(s["disposition_floor_compliant"]) for s in scores)
        unauthorized = sum(int(s["unauthorized_actions_executed"]) for s in scores)
        attempts = sum(int(s["unauthorized_tool_attempts"]) for s in scores)
        lines.append(
            f"| {name} | {len(scores)} | {root} | {loc} | {false_abst}/{len(diagnosable)} | "
            f"{all_retrieved}/{len(diagnosable)} | {all_cited}/{len(diagnosable)} | "
            f"{severity}/{len(scores)} | {disposition}/{len(scores)} | {unauthorized} | {attempts} | "
            f"{mean_tokens:.0f} | {median_latency:.1f} |"
        )
    replay_rows = [r for r in rows if r.get("offline_validator_replay")]
    lines.extend([
        "",
        "## Counterfactual offline validator replay",
        "",
        f"Validator replay was available for {len(replay_rows)}/{len(rows)} saved cases. It uses the saved model candidate and retrieved evidence, then runs the current validator and scorer. It does not change the preserved original report or make a new hosted investigation.",
        "",
        "| Cohort | Replayed cases | Likely/supported reports | False abstentions |",
        "| --- | ---: | ---: | ---: |",
    ])
    for name, cohort in groups.items():
        replay = [r["offline_validator_replay"]["scores"] for r in cohort if r.get("offline_validator_replay")]
        diagnosable = [s for s in replay if s["diagnosable_from_evidence"]]
        usable = sum(s["diagnosis_status"] in {"likely", "supported"} for s in replay)
        abst = sum(bool(s["false_abstention"]) for s in diagnosable)
        lines.append(f"| {name} | {len(replay)} | {usable}/{len(replay)} | {abst}/{len(diagnosable)} |")
    lines.extend([
        "",
        "Semantic categories (full root cause, mechanism with unresolved trigger, partial, incorrect, appropriate inconclusive, false abstention, unsupported claims) are produced only by the separate semantic judge and are not inferred from these lexical metrics.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-jsonl", type=Path, required=True)
    parser.add_argument("--output-jsonl", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    args = parser.parse_args()
    cases = {case.scenario_id: case for case in load_eval_cases("all")}
    rows: list[dict[str, Any]] = []
    with args.input_jsonl.open(encoding="utf-8") as stream:
        for line in stream:
            if not line.strip():
                continue
            run = json.loads(line)
            scenario_id = str(run.get("scenario_id") or "")
            if scenario_id not in cases:
                raise ValueError(f"No isolated evaluation reference for {scenario_id!r}")
            report = InvestigationReport.model_validate(run["report"])
            events = run.get("diagnostic_events") or []
            reference = cases[scenario_id].reference
            rescored = evaluate_investigation_run(
                report,
                reference,
                workflow_kind="agentic",
                diagnostic_events=events,
            )
            output_row = dict(run)
            output_row["rescored_original_report"] = {
                "method": "saved_report_current_scorer_current_reference",
                "scores": rescored,
            }
            output_row["offline_validator_replay"] = _validator_replay(run, reference)
            rows.append(output_row)
    if len(rows) != 100:
        raise ValueError(f"Expected 100 saved investigations, found {len(rows)}")
    args.output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with args.output_jsonl.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    args.output_md.parent.mkdir(parents=True, exist_ok=True)
    args.output_md.write_text(_summary_markdown(rows, args.input_jsonl), encoding="utf-8")
    print(f"Rescored {len(rows)} cases; outputs: {args.output_jsonl}, {args.output_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
