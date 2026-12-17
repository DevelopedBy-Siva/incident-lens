"""Minimal LangGraph state foundation for bounded incident investigations."""

from __future__ import annotations

import uuid
from operator import add
from time import perf_counter
from typing import Annotated, Any, Optional, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

from app.shared.schemas import (
    EvidenceRecord,
    ExecutionStatus,
    IncidentInput,
    InvestigationReport,
    ModelInvestigationOutput,
    ToolResult,
)


class InvestigationState(TypedDict, total=False):
    """Bounded LangGraph state shared across investigation workflow steps."""

    investigation_id: str
    incident: IncidentInput
    messages: Annotated[list[AnyMessage], add_messages]
    retrieved_evidence: Annotated[list[EvidenceRecord], add]
    tool_history: Annotated[list[ToolResult], add]
    tool_call_count: int
    model_call_count: int
    iterations: int
    input_tokens: int
    output_tokens: int
    reasoning_tokens: int
    cached_tokens: int
    total_tokens: int
    model_latency_ms: float
    tool_latency_ms: float
    redundant_tool_calls: int
    blocked_tool_calls: int
    unauthorized_tool_attempts: int
    failed_tool_calls: int
    guardrail_events: Annotated[list[dict[str, Any]], add]
    executed_tool_signatures: dict[str, str]
    tool_query_cache: dict[str, dict[str, Any]]
    llm_seen_evidence_ids: list[str]
    consecutive_no_progress_rounds: int
    severity_fallback_rounds: int
    force_final_report: bool
    pending_tool_calls: list[dict[str, Any]]
    active_tool_names: list[str]
    candidate_output: Optional[ModelInvestigationOutput]
    unavailable_signals: list[str]
    failed_tool_retries: dict[str, int]
    error_message: Optional[str]
    stop_reason: Optional[str]
    started_at_monotonic: float
    execution_status: ExecutionStatus
    final_report: Optional[InvestigationReport]


def create_initial_state(
    incident: IncidentInput,
    *,
    investigation_id: str | None = None,
    messages: list[AnyMessage] | None = None,
    initial_evidence: list[EvidenceRecord] | None = None,
) -> InvestigationState:
    """Create a fresh investigation state for a single bounded workflow run."""
    return InvestigationState(
        investigation_id=investigation_id or f"inv-{uuid.uuid4().hex[:12]}",
        incident=incident,
        messages=list(messages or []),
        retrieved_evidence=list(initial_evidence or []),
        tool_history=[],
        tool_call_count=0,
        model_call_count=0,
        iterations=0,
        input_tokens=0,
        output_tokens=0,
        reasoning_tokens=0,
        cached_tokens=0,
        total_tokens=0,
        model_latency_ms=0.0,
        tool_latency_ms=0.0,
        redundant_tool_calls=0,
        blocked_tool_calls=0,
        unauthorized_tool_attempts=0,
        failed_tool_calls=0,
        guardrail_events=[],
        executed_tool_signatures={},
        tool_query_cache={},
        llm_seen_evidence_ids=[],
        consecutive_no_progress_rounds=0,
        severity_fallback_rounds=0,
        force_final_report=False,
        pending_tool_calls=[],
        active_tool_names=[],
        candidate_output=None,
        unavailable_signals=[],
        failed_tool_retries={},
        error_message=None,
        stop_reason=None,
        started_at_monotonic=perf_counter(),
        execution_status=ExecutionStatus.INTERRUPTED,
        final_report=None,
    )
