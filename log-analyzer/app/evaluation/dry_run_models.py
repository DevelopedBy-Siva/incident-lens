"""Zero-cost model doubles for checking evaluation runner wiring."""

from __future__ import annotations

import math
import re
import subprocess
from pathlib import Path
from typing import Any

from langchain_core.messages import AIMessage

from app.shared.schemas import DiagnosisStatus, ModelInvestigationOutput

_EVIDENCE_ID_RE = re.compile(r"\b(ev-[a-zA-Z0-9_-]+)\b")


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
        return proc.stdout.strip() if proc.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo, hi = math.floor(rank), math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 3)
    weight = rank - lo
    return round(ordered[lo] * (1.0 - weight) + ordered[hi] * weight, 3)


def _mean(values: list[float]) -> float:
    return round(sum(values) / len(values), 3) if values else 0.0


def _fmt_ratio(count: int, total: int) -> str:
    return f"{count}/0 (n/a)" if total <= 0 else f"{count}/{total} ({count / total * 100.0:.1f}%)"


def _dry_run_report(messages: list[Any]) -> ModelInvestigationOutput:
    prompt_text = "\n".join(str(getattr(message, "content", "")) for message in messages)
    evidence_ids = list(dict.fromkeys(_EVIDENCE_ID_RE.findall(prompt_text)))[:5]
    return ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.5,
        summary="Dry-run model double completed; it does not assess diagnostic quality.",
        root_cause=None,
        observed_facts=[f"[{evidence_id}] Evidence was present in the prompt." for evidence_id in evidence_ids[:3]],
        hypotheses=[],
        uncertainties=["A hosted model is required to assess root cause and diagnostic quality."],
        supporting_evidence_ids=evidence_ids[:3],
        recommended_remediation=["Review the evidence with a configured model before taking action."],
    )


class _DryRunSingleCallStructuredRunnable:
    def invoke(self, messages: list[Any], config: dict[str, Any] | None = None) -> dict[str, Any]:
        del config
        report = _dry_run_report(messages)
        raw = AIMessage(
            content=report.model_dump_json(),
            usage_metadata={"input_tokens": 100, "output_tokens": 80, "total_tokens": 180},
        )
        return {"raw": raw, "parsed": report, "parsing_error": None}


class DryRunSingleCallModel:
    """No-network model double for single-call evaluation setup checks."""

    def with_structured_output(self, schema: Any, include_raw: bool = True) -> _DryRunSingleCallStructuredRunnable:
        del schema, include_raw
        return _DryRunSingleCallStructuredRunnable()


class _DryRunBoundAgentModel:
    def invoke(self, messages: list[Any], config: dict[str, Any] | None = None) -> AIMessage:
        del config
        report = _dry_run_report(messages)
        return AIMessage(
            content=report.model_dump_json(),
            usage_metadata={"input_tokens": 100, "output_tokens": 80, "total_tokens": 180},
        )


class DryRunAgenticModel:
    """No-network model double that returns a schema-valid, inconclusive report."""

    def bind_tools(self, tools: list[Any]) -> _DryRunBoundAgentModel:
        del tools
        return _DryRunBoundAgentModel()
