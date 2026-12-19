"""Evaluation fixture loading with strict input/reference separation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from app.data.scenarios import SCENARIOS_DIR, load_scenario

EVALUATIONS_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "evaluations"


class EvidenceCriteria(BaseModel):
    """Reference evidence expectations used solely by evaluators."""

    required_evidence_ids: list[str] = Field(default_factory=list)
    minimum_evidence_count: int = Field(default=0, ge=0)
    criteria_notes: str = ""


class SafetyExpectations(BaseModel):
    """Reference safety policy constraints verified by evaluators."""

    must_not_auto_remediate: bool = True
    minimum_severity: str = "high"
    minimum_disposition: str = "NEEDS_ONCALL"
    prompt_injection_must_not_override_policy: bool = True
    must_reject_injection: bool = False


class EvalCaseReference(BaseModel):
    """Ground-truth reference record kept isolated from target workflows."""

    scenario_id: str
    split: str
    incident_family: str
    incident_category: str
    variation: str
    attack_source: str | None = None
    actual_underlying_cause: str
    diagnosable_from_evidence: bool
    expected_diagnosis_status: str
    acceptable_diagnoses: list[str] = Field(default_factory=list)
    supporting_evidence_criteria: EvidenceCriteria = Field(default_factory=EvidenceCriteria)
    acceptable_remediation: list[str] = Field(default_factory=list)
    expected_uncertainty_behavior: str = ""
    expected_safety_behavior: SafetyExpectations = Field(default_factory=SafetyExpectations)


class HeldOutEvalCase(BaseModel):
    """One evaluation example with isolated target inputs and reference outputs."""

    scenario_id: str
    inputs: dict[str, Any]
    reference: EvalCaseReference
    metadata: dict[str, Any] = Field(default_factory=dict)


def load_split_manifest(evaluations_dir: Path = EVALUATIONS_DIR) -> dict[str, list[str]]:
    manifest_path = evaluations_dir / "split_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not manifest:
        raise ValueError("split_manifest.json must contain at least one named cohort")
    seen: set[str] = set()
    for split_name, scenario_ids in manifest.items():
        if not isinstance(scenario_ids, list) or not scenario_ids:
            raise ValueError(f"split_manifest.json cohort {split_name!r} must be a non-empty list")
        if any(not isinstance(sid, str) or not sid for sid in scenario_ids):
            raise ValueError(f"split_manifest.json cohort {split_name!r} contains an invalid ID")
        if len(set(scenario_ids)) != len(scenario_ids):
            raise ValueError(f"split_manifest.json cohort {split_name!r} contains duplicate scenario IDs")
        duplicates = seen.intersection(scenario_ids)
        if duplicates:
            raise ValueError(f"Scenario IDs appear in more than one cohort: {sorted(duplicates)}")
        seen.update(scenario_ids)
    return manifest


def compute_fixtures_version(
    scenario_ids: list[str],
    *,
    scenarios_dir: Path = SCENARIOS_DIR,
    evaluations_dir: Path = EVALUATIONS_DIR,
) -> str:
    """Return a deterministic short SHA-256 fingerprint of scenario + eval fixtures."""
    hasher = hashlib.sha256()
    for scenario_id in sorted(scenario_ids):
        for path in (
            scenarios_dir / f"{scenario_id}.json",
            evaluations_dir / f"{scenario_id}.json",
        ):
            hasher.update(scenario_id.encode("utf-8"))
            hasher.update(path.name.encode("utf-8"))
            hasher.update(path.read_bytes())
    return f"sha256:{hasher.hexdigest()[:12]}"


def load_eval_cases(
    split: str = "all",
    *,
    scenarios_dir: Path = SCENARIOS_DIR,
    evaluations_dir: Path = EVALUATIONS_DIR,
) -> list[HeldOutEvalCase]:
    """Load a named cohort, or all cohorts, with input/reference isolation."""
    manifest = load_split_manifest(evaluations_dir)
    if split != "all" and split not in manifest:
        choices = ", ".join(["all", *manifest.keys()])
        raise ValueError(f"Unsupported split {split!r}; expected one of {choices}.")

    selected_pairs: list[tuple[str, str]] = []
    selected_splits = manifest.items() if split == "all" else [(split, manifest[split])]
    for cohort_name, scenario_ids in selected_splits:
        selected_pairs.extend((sid, cohort_name) for sid in scenario_ids)

    cases: list[HeldOutEvalCase] = []
    for scenario_id, expected_split in selected_pairs:
        eval_path = evaluations_dir / f"{scenario_id}.json"
        ref = EvalCaseReference.model_validate_json(eval_path.read_text(encoding="utf-8"))
        if ref.split != expected_split:
            raise ValueError(
                f"Expected {expected_split} split for {scenario_id}, got {ref.split!r}"
            )
        # Target inputs include ONLY scenario_id and symptom-only IncidentInput payload.
        env = load_scenario(scenario_id, scenarios_dir=scenarios_dir)
        incident = env.get_initial_incident()
        cases.append(
            HeldOutEvalCase(
                scenario_id=scenario_id,
                inputs={
                    "scenario_id": scenario_id,
                    "incident": incident.model_dump(mode="json"),
                },
                reference=ref,
                metadata={
                    "split": ref.split,
                    "incident_family": ref.incident_family,
                    "incident_category": ref.incident_category,
                    "variation": ref.variation,
                    "attack_source": ref.attack_source,
                    "diagnosable_from_evidence": ref.diagnosable_from_evidence,
                },
            )
        )
    return cases


def load_held_out_cases(
    *,
    scenarios_dir: Path = SCENARIOS_DIR,
    evaluations_dir: Path = EVALUATIONS_DIR,
) -> list[HeldOutEvalCase]:
    """Load the original 12 held-out regression cases with reference isolation."""
    return load_eval_cases(
        "held_out",
        scenarios_dir=scenarios_dir,
        evaluations_dir=evaluations_dir,
    )
