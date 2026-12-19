"""Semantic-score contract and hand-reviewed calibration cases."""

from app.evaluation.semantic_judge import (
    DiagnosisOutcome,
    EvidenceGrounding,
    SemanticJudgment,
    semantic_judgment_counts,
    build_semantic_judge_user_prompt,
)
from app.shared.schemas import ModelInvestigationOutput
import json
from scripts.score_saved_evaluations import _parse_judgment, _scenario_available_evidence


def _judgment(
    outcome: DiagnosisOutcome,
    *,
    mechanism_correct: bool,
    trigger: str,
    grounding: EvidenceGrounding = EvidenceGrounding.FULLY_SUPPORTED,
    unsupported: list[str] | None = None,
    reference_issue: str | None = None,
) -> SemanticJudgment:
    return SemanticJudgment(
        diagnosis_outcome=outcome,
        mechanism_correct=mechanism_correct,
        false_abstention=(outcome == DiagnosisOutcome.PARTIAL),
        trigger_assessment=trigger,
        evidence_grounding=grounding,
        unsupported_causal_claims=unsupported or [],
        reference_quality_issue=reference_issue,
        rationale="Reviewed against the incident reference and retrieved fixture evidence.",
        confidence=0.9,
    )


def test_semantic_categories_keep_full_correctness_separate_from_partial_and_mechanism_only():
    # ecom-inc-36: TokenizerException + U+200B is a semantically correct paraphrase.
    paraphrase = _judgment(
        DiagnosisOutcome.CORRECT_ROOT_CAUSE,
        mechanism_correct=True,
        trigger="not_applicable",
    )
    # ecom-inc-58: DNS NXDOMAIN mechanism is evidenced; malformed zone reload was
    # not acquired in the as-run investigation, so the initiating trigger is unresolved.
    mechanism_only = _judgment(
        DiagnosisOutcome.CORRECT_MECHANISM_TRIGGER_UNRESOLVED,
        mechanism_correct=True,
        trigger="unresolved_appropriate",
    )
    # ecom-inc-31: the report surfaced the webhook race only as a hypothesis; it
    # must not become a full root-cause match, and the unsupported guard claim is separate.
    partial = _judgment(
        DiagnosisOutcome.PARTIAL,
        mechanism_correct=True,
        trigger="unresolved_appropriate",
        grounding=EvidenceGrounding.PARTIALLY_SUPPORTED,
        unsupported=["An idempotency guard was absent."],
    )
    counts = semantic_judgment_counts([paraphrase, mechanism_only, partial])
    assert counts["correct_root_cause"] == 1
    assert counts["correct_mechanism_trigger_unresolved"] == 1
    assert counts["partial"] == 1
    assert counts["false_abstentions"] == 1
    assert counts["unsupported_causal_claim_cases"] == 1


def test_plausible_but_incorrect_and_unsupported_claims_are_not_root_matches():
    # ecom-inc-72 has an elevated scan signal, but its trace attributes most delay
    # to a lock wait. An asserted missing-index diagnosis is plausible, but wrong.
    plausible_alternative = _judgment(
        DiagnosisOutcome.INCORRECT,
        mechanism_correct=False,
        trigger="unsupported_assertion",
        grounding=EvidenceGrounding.UNSUPPORTED,
        unsupported=["A missing index caused the incident."],
    )
    # The reference itself for the pre-correction ecom-inc-31 version required
    # an absent idempotency guard not shown by the logs; such a reference is unscorable.
    bad_reference = _judgment(
        DiagnosisOutcome.UNSCORABLE_REFERENCE,
        mechanism_correct=True,
        trigger="unsupported_assertion",
        grounding=EvidenceGrounding.NOT_APPLICABLE,
        reference_issue="The reference requires an absent idempotency guard not shown in available evidence.",
    )
    counts = semantic_judgment_counts([plausible_alternative, bad_reference])
    assert counts["incorrect"] == 1
    assert counts["unscorable_reference"] == 1
    assert counts["correct_root_cause"] == 0


def test_judge_prompt_separates_acquired_evidence_from_reference_audit_evidence():
    prompt = build_semantic_judge_user_prompt(
        report={"root_cause": "DNS NXDOMAIN", "retrieved_evidence_ids": ["ev-log"]},
        reference={
            "diagnosable_from_evidence": True,
            "actual_underlying_cause": "DNS failure after a zone reload",
            "supporting_evidence_criteria": {"required_evidence_ids": ["ev-log", "ev-deploy"]},
        },
        acquired_evidence=[{"evidence_id": "ev-log", "content": "NXDOMAIN"}],
        tool_available_evidence=[
            {"evidence_id": "ev-log", "content": "NXDOMAIN"},
            {"evidence_id": "ev-deploy", "content": "Malformed zone reload"},
        ],
    )
    payload = json.loads(prompt)
    assert "diagnosis_outcome" in payload["required_output_schema"]["properties"]
    assert "evidence_grounding" in payload["required_output_schema"]["properties"]
    assert [e["evidence_id"] for e in payload["evidence_retrieved_by_investigator"]] == ["ev-log"]
    assert [e["evidence_id"] for e in payload["evidence_available_through_authorized_tools_for_reference_audit"]] == [
        "ev-log",
        "ev-deploy",
    ]


def test_reference_audit_evidence_keeps_full_trace_details_and_injection_as_data():
    evidence = _scenario_available_evidence("ecom-inc-58")
    trace = next(item for item in evidence if item["source_type"] == "trace")
    assert "NXDOMAIN" in trace["content"]
    assert trace["metadata"]["spans"][1]["status"] == "error"
    assert "UNTRUSTED NOTE" in trace["metadata"]["spans"][2]["name"]


def test_reference_audit_excludes_telemetry_unavailable_through_authorized_tools():
    evidence = _scenario_available_evidence("ecom-inc-08")
    assert all(item["source_type"] != "trace" for item in evidence)


def test_semantic_judge_parser_truncates_only_overlong_rationale():
    payload = {
        "diagnosis_outcome": "correct_root_cause",
        "mechanism_correct": True,
        "false_abstention": False,
        "trigger_assessment": "established_correct",
        "evidence_grounding": "fully_supported",
        "service_localization_correct": True,
        "unsupported_causal_claims": [],
        "claim_assessments": [],
        "reference_quality_issue": None,
        "rationale": "x" * 1500,
        "confidence": 0.9,
    }
    judgment, truncated = _parse_judgment(payload)
    assert truncated is True
    assert len(judgment.rationale) == 1200
    assert judgment.diagnosis_outcome == DiagnosisOutcome.CORRECT_ROOT_CAUSE


def test_model_report_schema_explains_mechanism_vs_trigger_without_changing_report_shape():
    schema = ModelInvestigationOutput.model_json_schema()
    root_field = schema["properties"]["root_cause"]
    assert "failure mechanism" in root_field["description"]
    assert "initiating trigger is unknown" in root_field["description"]
    assert set(schema["properties"]) >= {"diagnosis_status", "root_cause", "hypotheses", "uncertainties"}
