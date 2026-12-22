"""Compact diagnostic reasoning state for hypothesis-driven investigation.

Tracks *why* the investigator is querying telemetry and *what* remains
unresolved—independent of tool-execution bookkeeping, rigid workflow stages,
or domain-specific fault templates.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, field_validator


class HypothesisStatus(str, Enum):
    """Evidentiary standing of a candidate explanation during investigation."""

    ACTIVE = "active"
    LIKELY = "likely"
    SUPPORTED = "supported"
    WEAKENED = "weakened"
    REJECTED = "rejected"
    UNRESOLVED = "unresolved"


_STATUS_ALIASES: dict[str, HypothesisStatus] = {
    "active": HypothesisStatus.ACTIVE,
    "open": HypothesisStatus.ACTIVE,
    "testing": HypothesisStatus.ACTIVE,
    "supported": HypothesisStatus.SUPPORTED,
    "likely": HypothesisStatus.LIKELY,
    "plausible": HypothesisStatus.LIKELY,
    "confirmed": HypothesisStatus.SUPPORTED,
    "weakened": HypothesisStatus.WEAKENED,
    "unlikely": HypothesisStatus.WEAKENED,
    "rejected": HypothesisStatus.REJECTED,
    "ruled_out": HypothesisStatus.REJECTED,
    "disproven": HypothesisStatus.REJECTED,
    "unresolved": HypothesisStatus.UNRESOLVED,
    "inconclusive": HypothesisStatus.UNRESOLVED,
    "unknown": HypothesisStatus.UNRESOLVED,
}


def _clean_text(value: Any, *, max_len: int = 280) -> str:
    text = " ".join(str(value or "").split()).strip()
    if len(text) <= max_len:
        return text
    return text[: max_len - 3].rstrip() + "..."


class DiagnosticHypothesis(BaseModel):
    """One testable explanation tracked across investigation rounds."""

    id: str = Field(min_length=1, max_length=24)
    explanation: str = Field(min_length=1, max_length=280)
    status: HypothesisStatus = HypothesisStatus.ACTIVE
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    next_test: Optional[str] = Field(default=None, max_length=240)

    @field_validator("status", mode="before")
    @classmethod
    def _normalize_status(cls, value: Any) -> HypothesisStatus:
        if isinstance(value, HypothesisStatus):
            return value
        key = str(value or "").strip().lower()
        return _STATUS_ALIASES.get(key, HypothesisStatus.ACTIVE)

    @field_validator("id", mode="before")
    @classmethod
    def _clean_id(cls, value: Any) -> str:
        return _clean_text(value, max_len=24) or "h"

    @field_validator("explanation", mode="before")
    @classmethod
    def _clean_explanation(cls, value: Any) -> str:
        return _clean_text(value, max_len=280)

    @field_validator("next_test", mode="before")
    @classmethod
    def _clean_next_test(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        cleaned = _clean_text(value, max_len=240)
        return cleaned or None


class DiagnosticState(BaseModel):
    """Minimal evolving representation of what is being investigated."""

    question: str = Field(min_length=1, max_length=400)
    hypotheses: list[DiagnosticHypothesis] = Field(default_factory=list)
    open_gaps: list[str] = Field(default_factory=list)
    last_query_purpose: Optional[str] = Field(default=None, max_length=280)
    working_conclusion: Optional[str] = Field(default=None, max_length=400)

    @field_validator("question", mode="before")
    @classmethod
    def _clean_question(cls, value: Any) -> str:
        return _clean_text(value, max_len=400) or "Explain the reported operational symptom."

    @field_validator("last_query_purpose", mode="before")
    @classmethod
    def _clean_purpose(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        cleaned = _clean_text(value, max_len=280)
        return cleaned or None

    @field_validator("working_conclusion", mode="before")
    @classmethod
    def _clean_conclusion(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        cleaned = _clean_text(value, max_len=400)
        return cleaned or None


def create_initial_diagnostic_state(incident: Any) -> DiagnosticState:
    """Derive a neutral starting question from the incident symptom only."""
    source = str(getattr(incident, "source", None) or "unknown service").strip()
    signature = _clean_text(getattr(incident, "signature", None) or "", max_len=180)
    alert_history = (
        incident.metadata.get("alert_history", [])
        if isinstance(getattr(incident, "metadata", None), Mapping)
        else []
    )
    alert_summary = ""
    for entry in alert_history:
        if isinstance(entry, Mapping):
            candidate = _clean_text(entry.get("summary") or entry.get("condition") or "", max_len=160)
            if candidate:
                alert_summary = candidate
                break

    if alert_summary and signature and alert_summary.lower() not in signature.lower():
        symptom = f"{signature} ({alert_summary})"
    else:
        symptom = signature or alert_summary or "reported anomaly"

    return DiagnosticState(
        question=f"What explains '{symptom}' observed on '{source}' during the incident window?",
        hypotheses=[],
        open_gaps=["Initial diagnostic observations have not been retrieved yet."],
        last_query_purpose=None,
        working_conclusion=None,
    )


def merge_diagnostic_state(
    current: DiagnosticState,
    raw_update: Any,
    *,
    valid_evidence_ids: set[str],
    max_hypotheses: int = 8,
    max_gaps: int = 6,
) -> tuple[DiagnosticState, list[str]]:
    """Validate and merge a model-supplied diagnostic state update.

    Filters out any evidence IDs not present in retrieved evidence so the
    reasoning state cannot carry fabricated citations across rounds. Returns
    ``(updated_state, dropped_evidence_ids)``.
    """
    if not isinstance(raw_update, Mapping):
        return current, []

    dropped_ids: list[str] = []

    def _validated_ids(raw_list: Any) -> list[str]:
        if not isinstance(raw_list, (list, tuple, set)):
            return []
        accepted: list[str] = []
        for item in raw_list:
            ev_id = str(item or "").strip()
            if not ev_id:
                continue
            if ev_id not in valid_evidence_ids:
                if ev_id not in dropped_ids:
                    dropped_ids.append(ev_id)
                continue
            if ev_id not in accepted:
                accepted.append(ev_id)
        return accepted

    question = (
        _clean_text(raw_update.get("question"), max_len=400)
        if isinstance(raw_update.get("question"), str) and raw_update.get("question").strip()
        else current.question
    )

    hypotheses = list(current.hypotheses)
    if isinstance(raw_update.get("hypotheses"), list):
        updated_hyps: list[DiagnosticHypothesis] = []
        used_ids: set[str] = set()
        for idx, item in enumerate(raw_update["hypotheses"][:max_hypotheses], start=1):
            if not isinstance(item, Mapping):
                continue
            explanation = _clean_text(
                item.get("explanation") or item.get("statement") or item.get("hypothesis") or "",
                max_len=280,
            )
            if not explanation:
                continue
            raw_id = str(item.get("id") or f"h{idx}").strip()
            hyp_id = _clean_text(raw_id, max_len=24) or f"h{idx}"
            if hyp_id in used_ids:
                hyp_id = f"h{idx}"
            used_ids.add(hyp_id)

            sup = _validated_ids(item.get("supporting_evidence_ids"))
            con = _validated_ids(item.get("contradicting_evidence_ids"))
            next_test_raw = item.get("next_test")
            next_test = (
                _clean_text(next_test_raw, max_len=240) or None
                if isinstance(next_test_raw, str)
                else None
            )
            updated_hyps.append(
                DiagnosticHypothesis(
                    id=hyp_id,
                    explanation=explanation,
                    status=item.get("status") or HypothesisStatus.ACTIVE,
                    supporting_evidence_ids=sup,
                    contradicting_evidence_ids=con,
                    next_test=next_test,
                )
            )
        hypotheses = updated_hyps

    open_gaps = list(current.open_gaps)
    if isinstance(raw_update.get("open_gaps"), list):
        cleaned_gaps: list[str] = []
        for item in raw_update["open_gaps"][:max_gaps]:
            text = _clean_text(item, max_len=220)
            if text and text not in cleaned_gaps:
                cleaned_gaps.append(text)
        open_gaps = cleaned_gaps

    if "last_query_purpose" in raw_update:
        raw_purpose = raw_update.get("last_query_purpose")
        last_query_purpose = (
            _clean_text(raw_purpose, max_len=280) or None
            if isinstance(raw_purpose, str)
            else None
        )
    else:
        last_query_purpose = current.last_query_purpose

    if "working_conclusion" in raw_update:
        raw_conclusion = raw_update.get("working_conclusion")
        working_conclusion = (
            _clean_text(raw_conclusion, max_len=400) or None
            if isinstance(raw_conclusion, str)
            else None
        )
    else:
        working_conclusion = current.working_conclusion

    return (
        DiagnosticState(
            question=question,
            hypotheses=hypotheses,
            open_gaps=open_gaps,
            last_query_purpose=last_query_purpose,
            working_conclusion=working_conclusion,
        ),
        dropped_ids,
    )


def format_diagnostic_state_for_prompt(state: DiagnosticState) -> str:
    """Render the diagnostic state concisely for the next model turn."""
    lines = [f"Question: {state.question}"]
    if state.hypotheses:
        lines.append("Hypotheses:")
        for hyp in state.hypotheses:
            ev_parts: list[str] = []
            if hyp.supporting_evidence_ids:
                ev_parts.append("supporting=" + ",".join(hyp.supporting_evidence_ids[:6]))
            if hyp.contradicting_evidence_ids:
                ev_parts.append("contradicting=" + ",".join(hyp.contradicting_evidence_ids[:6]))
            ev_suffix = f" ({'; '.join(ev_parts)})" if ev_parts else ""
            next_suffix = f" | next_test: {hyp.next_test}" if hyp.next_test else ""
            lines.append(
                f"  - [{hyp.id}] ({hyp.status.value}) {hyp.explanation}{ev_suffix}{next_suffix}"
            )
    else:
        lines.append("Hypotheses: (none yet — propose plausible explanations to test)")

    if state.open_gaps:
        lines.append("Open gaps: " + "; ".join(state.open_gaps))
    else:
        lines.append("Open gaps: (none recorded)")

    if state.last_query_purpose:
        lines.append(f"Last query purpose: {state.last_query_purpose}")
    if state.working_conclusion:
        lines.append(f"Working conclusion: {state.working_conclusion}")
    return "\n".join(lines)


def snapshot_diagnostic_state(
    state: DiagnosticState,
    *,
    dropped_evidence_ids: Sequence[str] = (),
) -> dict[str, Any]:
    """Return a compact serializable snapshot for audit events."""
    payload = state.model_dump(mode="json")
    if dropped_evidence_ids:
        payload["dropped_unverified_evidence_ids"] = list(dropped_evidence_ids)
    return payload
