"""Deterministic incident investigator.

Classification and baseline investigation are produced from observed log evidence.
"""

from __future__ import annotations

from app.serving.decision_engine import IncidentAnalysis, validate_analysis
from app.serving.triage import classify


class InvestigationLoop:
    _last_tool_calls: list = []
    _last_iterations: int = 0
    _last_fallback: bool = False

    def investigate(self, incident, project, evidence=None) -> IncidentAnalysis:
        _baseline, result = self._baseline(incident, evidence)
        return validate_analysis(result, incident)

    def baseline(self, incident, evidence=None) -> IncidentAnalysis:
        """Produce a durable, deterministic assessment from observed evidence."""
        _baseline, result = self._baseline(incident, evidence)
        return result

    def _baseline(self, incident, evidence):
        baseline = classify(incident, evidence)
        result = _from_baseline(incident, baseline)
        self._last_tool_calls = []
        self._last_iterations = 1
        self._last_fallback = True
        return baseline, result


def _from_baseline(incident, baseline) -> IncidentAnalysis:
    return IncidentAnalysis(
        severity=baseline.severity,
        disposition=baseline.disposition,
        confidence=baseline.confidence,
        summary=baseline.summary,
        suspected_root_cause=baseline.root_cause,
        next_steps=baseline.next_steps,
        ticket_title=baseline.ticket_title,
        ticket_body=f"{baseline.summary}\n\nRecommended next steps: "
        + "; ".join(baseline.next_steps),
    )


_loop: InvestigationLoop | None = None


def get_investigation_loop() -> InvestigationLoop:
    global _loop
    if _loop is None:
        _loop = InvestigationLoop()
    return _loop
