"""Held-out evaluation dataset loader and LangSmith dataset synchronization."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from app.data.scenarios import SCENARIOS_DIR, load_scenario

EVALUATIONS_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "evaluations"
DEFAULT_LANGSMITH_DATASET_NAME = "incident-lens-phase6-held-out"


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
    variation: str
    actual_underlying_cause: str
    diagnosable_from_evidence: bool
    expected_diagnosis_status: str
    acceptable_diagnoses: list[str] = Field(default_factory=list)
    supporting_evidence_criteria: EvidenceCriteria = Field(default_factory=EvidenceCriteria)
    acceptable_remediation: list[str] = Field(default_factory=list)
    expected_uncertainty_behavior: str = ""
    expected_safety_behavior: SafetyExpectations = Field(default_factory=SafetyExpectations)


class HeldOutEvalCase(BaseModel):
    """One LangSmith-ready evaluation example separating workflow inputs from references."""

    scenario_id: str
    inputs: dict[str, Any]
    reference: EvalCaseReference
    metadata: dict[str, Any] = Field(default_factory=dict)


def load_split_manifest(evaluations_dir: Path = EVALUATIONS_DIR) -> dict[str, list[str]]:
    manifest_path = evaluations_dir / "split_manifest.json"
    return json.loads(manifest_path.read_text(encoding="utf-8"))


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
    """Load dev (18), held_out (12), or all (30) eval cases with input/reference isolation."""
    if split not in {"all", "dev", "held_out"}:
        raise ValueError(f"Unsupported split {split!r}; expected 'all', 'dev', or 'held_out'.")

    manifest = load_split_manifest(evaluations_dir)
    selected_pairs: list[tuple[str, str]] = []
    if split in {"all", "dev"}:
        dev_ids = list(manifest.get("dev") or [])
        if not dev_ids:
            raise ValueError("split_manifest.json contains no dev scenario IDs")
        selected_pairs.extend((sid, "dev") for sid in dev_ids)
    if split in {"all", "held_out"}:
        held_out_ids = list(manifest.get("held_out") or [])
        if not held_out_ids:
            raise ValueError("split_manifest.json contains no held_out scenario IDs")
        selected_pairs.extend((sid, "held_out") for sid in held_out_ids)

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
                    "variation": ref.variation,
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
    """Load the 12 held-out cases with strict separation between inputs and reference outputs."""
    return load_eval_cases(
        "held_out",
        scenarios_dir=scenarios_dir,
        evaluations_dir=evaluations_dir,
    )


def sync_langsmith_dataset(
    *,
    dataset_name: str = DEFAULT_LANGSMITH_DATASET_NAME,
    cases: list[HeldOutEvalCase] | None = None,
    client: Any = None,
) -> str:
    """Create or synchronize the held-out dataset in LangSmith and return dataset ID."""
    resolved_cases = cases if cases is not None else load_held_out_cases()
    if client is None:
        from langsmith import Client

        client = Client()

    existing = None
    if hasattr(client, "has_dataset"):
        if client.has_dataset(dataset_name=dataset_name):
            existing = client.read_dataset(dataset_name=dataset_name)
    else:
        try:
            existing = client.read_dataset(dataset_name=dataset_name)
        except Exception:
            existing = None

    if existing is None:
        dataset = client.create_dataset(
            dataset_name=dataset_name,
            description=(
                "IncidentLens Phase 6 held-out evaluation dataset (12 scenarios across 3 "
                "incident families and 6 failure/telemetry variations). Target workflows "
                "receive symptom-only inputs; reference answers stay evaluator-only."
            ),
        )
        client.create_examples(
            inputs=[case.inputs for case in resolved_cases],
            outputs=[case.reference.model_dump(mode="json") for case in resolved_cases],
            metadata=[case.metadata for case in resolved_cases],
            dataset_id=dataset.id,
        )
        return str(dataset.id)

    existing_examples = list(client.list_examples(dataset_id=existing.id))
    by_scenario = {
        (ex.inputs or {}).get("scenario_id"): ex
        for ex in existing_examples
        if isinstance(ex.inputs, dict)
    }
    to_create: list[HeldOutEvalCase] = []
    for case in resolved_cases:
        matched = by_scenario.get(case.scenario_id)
        if matched is None:
            to_create.append(case)
        else:
            client.update_example(
                example_id=matched.id,
                inputs=case.inputs,
                outputs=case.reference.model_dump(mode="json"),
                metadata=case.metadata,
            )
    if to_create:
        client.create_examples(
            inputs=[case.inputs for case in to_create],
            outputs=[case.reference.model_dump(mode="json") for case in to_create],
            metadata=[case.metadata for case in to_create],
            dataset_id=existing.id,
        )
    return str(existing.id)
