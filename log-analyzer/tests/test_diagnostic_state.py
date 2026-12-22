"""Tests for the compact diagnostic state and hypothesis-driven investigation loop."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from app.data.scenarios import (
    ScenarioEnvironment,
    ScenarioFixture,
    ScenarioLogRecord,
    ScenarioMetricRecord,
    ScenarioTraceRecord,
)
from app.serving.agentic_investigator import run_agentic_investigation
from app.serving.diagnostic_state import (
    DiagnosticState,
    HypothesisStatus,
    create_initial_diagnostic_state,
    format_diagnostic_state_for_prompt,
    merge_diagnostic_state,
)
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.shared.llm import LLMSettings
from app.shared.schemas import DiagnosisStatus, EvidenceRecord, ExecutionStatus, IncidentInput


class _ScriptedChatModel(BaseChatModel):
    """Captures prompts per round and returns scripted JSON responses."""

    responses: list[str]
    captured_prompts: list[str] = []

    @property
    def _llm_type(self) -> str:
        return "scripted_hypothesis_model"

    def _generate(self, messages, stop=None, run_manager=None, **kwargs):
        self.captured_prompts.append("\n".join(str(m.content) for m in messages))
        if not self.responses:
            raise AssertionError("Scripted model ran out of responses")
        reply = self.responses.pop(0)
        return ChatResult(
            generations=[
                ChatGeneration(
                    message=AIMessage(
                        content=reply,
                        response_metadata={"finish_reason": "stop"},
                        usage_metadata={"input_tokens": 120, "output_tokens": 80, "total_tokens": 200},
                    )
                )
            ]
        )


def _settings() -> LLMSettings:
    return LLMSettings(provider="nvidia", model="scripted-hypothesis", api_key="sk-test-placeholder")


def _make_scenario(
    *,
    scenario_id: str,
    service: str,
    allowed_services: list[str],
    signature: str,
    logs: list[ScenarioLogRecord] = (),
    metrics: list[ScenarioMetricRecord] = (),
    traces: list[ScenarioTraceRecord] = (),
    unavailable_sources: list[str] = (),
    alert_history: list[dict[str, Any]] | None = None,
) -> ScenarioEnvironment:
    now = datetime(2026, 12, 20, 14, 15, 0, tzinfo=timezone.utc)
    fixture = ScenarioFixture(
        scenario_id=scenario_id,
        title=f"Synthetic test for {service}",
        description="Unfamiliar generic service test fixture.",
        incident=IncidentInput(
            incident_id=f"inc-{scenario_id}",
            project_id="proj-generic",
            source=service,
            environment="staging",
            signature=signature,
            count=12,
            first_seen=now - timedelta(minutes=5),
            last_seen=now,
            sample_lines=[signature],
            metadata={"alert_history": alert_history or []},
        ),
        allowed_services=allowed_services,
        logs=list(logs),
        metrics=list(metrics),
        traces=list(traces),
        unavailable_sources=list(unavailable_sources),
    )
    return ScenarioEnvironment(fixture)


def test_initial_diagnostic_state_is_neutral_and_symptom_based():
    inc = IncidentInput(
        incident_id="inc-alpha",
        source="search-indexer",
        signature="Queue backlog threshold exceeded",
        metadata={"alert_history": [{"summary": "Consumer lag above 5000 messages"}]},
    )
    state = create_initial_diagnostic_state(inc)
    assert "search-indexer" in state.question
    assert "Queue backlog threshold exceeded" in state.question
    assert "Consumer lag above 5000 messages" in state.question
    assert state.hypotheses == []
    assert state.open_gaps


def test_merge_diagnostic_state_filters_fabricated_evidence_ids_and_revises_status():
    initial = DiagnosticState(
        question="Why is billing-gateway returning HTTP 502?",
        hypotheses=[],
        open_gaps=["Need gateway logs."],
    )
    updated, dropped = merge_diagnostic_state(
        initial,
        {
            "hypotheses": [
                {
                    "id": "h1",
                    "explanation": "Upstream TLS handshake failure",
                    "status": "supported",
                    "supporting_evidence_ids": ["ev-real-1", "ev-invented-99"],
                    "contradicting_evidence_ids": ["ev-real-2"],
                },
                {
                    "id": "h2",
                    "explanation": "DNS resolution timeout",
                    "status": "ruled_out",
                    "contradicting_evidence_ids": ["ev-real-2"],
                },
            ],
            "open_gaps": ["Confirm certificate expiry window."],
            "last_query_purpose": "Verify upstream TLS error logs vs DNS failures.",
            "working_conclusion": "TLS handshake errors observed; DNS ruled out.",
        },
        valid_evidence_ids={"ev-real-1", "ev-real-2"},
    )
    assert dropped == ["ev-invented-99"]
    assert updated.hypotheses[0].supporting_evidence_ids == ["ev-real-1"]
    assert updated.hypotheses[0].contradicting_evidence_ids == ["ev-real-2"]
    assert updated.hypotheses[0].status == HypothesisStatus.SUPPORTED
    assert updated.hypotheses[1].status == HypothesisStatus.REJECTED
    rendered = format_diagnostic_state_for_prompt(updated)
    assert "[h1] (supported)" in rendered
    assert "[h2] (rejected)" in rendered
    assert "ev-invented-99" not in rendered


def test_diagnostic_state_preserves_likely_status_as_distinct_from_supported():
    initial = DiagnosticState(question="Why is billing-gateway returning HTTP 502?")
    updated, dropped = merge_diagnostic_state(
        initial,
        {
            "hypotheses": [
                {"id": "h1", "explanation": "TLS negotiation is failing.", "status": "likely"},
                {"id": "h2", "explanation": "A proxy is unhealthy.", "status": "plausible"},
            ]
        },
        valid_evidence_ids=set(),
    )

    assert dropped == []
    assert [hypothesis.status for hypothesis in updated.hypotheses] == [
        HypothesisStatus.LIKELY,
        HypothesisStatus.LIKELY,
    ]


def test_hypothesis_driven_loop_revises_rejects_and_resolves_uncertainty():
    base = datetime(2026, 12, 20, 14, 12, 0, tzinfo=timezone.utc)
    logs = [
        ScenarioLogRecord(
            evidence_id="ev-gw-log-1",
            timestamp=base,
            service="billing-gateway",
            level="error",
            message="TLS certificate expired on relay-node",
            attributes={
                "event_name": "proxy.failed",
                "error_type": "UpstreamTlsError",
                "status_code": 502,
                "trace_id": "tr-tls-01",
            },
        ),
        ScenarioLogRecord(
            evidence_id="ev-gw-log-2",
            timestamp=base + timedelta(seconds=5),
            service="billing-gateway",
            level="info",
            message="DNS lookup succeeded in 2ms",
            attributes={"event_name": "dns.resolved", "duration_ms": 2.0},
        ),
    ]
    traces = [
        ScenarioTraceRecord(
            evidence_id="ev-gw-tr-1",
            trace_id="tr-tls-01",
            timestamp=base,
            service="billing-gateway",
            operation="relay.handshake",
            status="error",
            duration_ms=42.0,
            spans=[{"name": "relay.handshake", "duration_ms": 42.0, "status": "error"}],
        )
    ]
    scenario = _make_scenario(
        scenario_id="gen-tls-01",
        service="billing-gateway",
        allowed_services=["billing-gateway", "relay-node"],
        signature="Elevated HTTP 502 responses on billing-gateway",
        logs=logs,
        traces=traces,
    )
    window = {
        "start": (base - timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
        "end": (base + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    }

    model = _ScriptedChatModel(
        responses=[
            # Round 1: Propose two competing hypotheses, query logs to distinguish
            json.dumps({
                "action": "call_tools",
                "diagnostic_state": {
                    "question": "Why did billing-gateway return HTTP 502?",
                    "hypotheses": [
                        {"id": "h1", "explanation": "DNS resolution failure", "status": "active", "next_test": "Check gateway logs for DNS errors"},
                        {"id": "h2", "explanation": "Upstream TLS handshake failure", "status": "active", "next_test": "Check gateway logs for TLS errors"},
                    ],
                    "open_gaps": ["No gateway logs retrieved yet."],
                    "last_query_purpose": "Distinguish DNS failure vs TLS failure in gateway logs.",
                },
                "calls": [
                    {"tool": "search_logs", "args": {"service": "billing-gateway", "time_range": window}},
                ],
            }),
            # Round 2: Reject h1 (contradicted by DNS success), support h2 tentatively, fetch trace tr-tls-01 to confirm
            json.dumps({
                "action": "call_tools",
                "diagnostic_state": {
                    "question": "Why did billing-gateway return HTTP 502?",
                    "hypotheses": [
                        {"id": "h1", "explanation": "DNS resolution failure", "status": "rejected", "contradicting_evidence_ids": ["ev-gw-log-2"]},
                        {"id": "h2", "explanation": "Upstream TLS handshake failure", "status": "active", "supporting_evidence_ids": ["ev-gw-log-1", "ev-fake-drop"], "next_test": "Inspect trace tr-tls-01"},
                    ],
                    "open_gaps": ["Trace confirmation for relay.handshake error span."],
                    "last_query_purpose": "Confirm UpstreamTlsError occurred inside relay.handshake span.",
                },
                "calls": [
                    {"tool": "get_traces", "args": {"service": "billing-gateway", "time_range": window, "trace_id": "tr-tls-01"}},
                ],
            }),
            # Round 3: Conclude consistently with diagnostic state
            json.dumps({
                "diagnosis_status": "supported",
                "severity": "high",
                "disposition": "NEEDS_ONCALL",
                "confidence": 0.9,
                "summary": "billing-gateway returned HTTP 502 due to UpstreamTlsError during relay.handshake (expired TLS certificate).",
                "root_cause": "UpstreamTlsError caused by expired TLS certificate on relay-node.",
                "observed_facts": [
                    "[ev-gw-log-1] billing-gateway logged UpstreamTlsError status=502 for relay-node.",
                    "[ev-gw-log-2] DNS resolution succeeded in 2ms.",
                    "[ev-gw-tr-1] Trace tr-tls-01 failed in relay.handshake with HTTP 502.",
                ],
                "hypotheses": ["Rejected: DNS resolution failure (contradicted by ev-gw-log-2)."],
                "uncertainties": ["Initiating cause of missed certificate rotation is not visible in telemetry."],
                "supporting_evidence_ids": ["ev-gw-log-1", "ev-gw-tr-1"],
                "recommended_remediation": ["Verify relay-node TLS certificate validity and renewal automation."],
            }),
        ],
        captured_prompts=[],
    )

    events: list[dict[str, Any]] = []
    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-gen-tls-01",
        settings=_settings(),
        chat_model=model,
        max_model_calls=5,
        on_event=events.append,
        prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.LIKELY  # causal trigger explicitly noted as unestablished
    assert report.root_cause is not None and "UpstreamTlsError" in report.root_cause
    assert "ev-gw-log-1" in report.supporting_evidence_ids
    assert "ev-gw-tr-1" in report.supporting_evidence_ids
    assert report.metrics.model_calls == 3
    assert report.metrics.tool_calls == 2

    # Round 2 prompt persisted round 1 hypotheses; round 3 prompt reflected rejected h1
    assert "DNS resolution failure" in model.captured_prompts[1]
    assert "[h1] (rejected)" in model.captured_prompts[2]
    assert "ev-fake-drop" not in model.captured_prompts[2]

    # Audit snapshot captured the dropped fabricated citation inside diagnostic_state
    validation_ev = next(e for e in events if e.get("type") == "validation_result")
    history = validation_ev["diagnostic_history"]
    assert any("ev-fake-drop" in snap.get("dropped_unverified_evidence_ids", []) for snap in history)


def test_inconclusive_incident_preserves_open_gaps_and_security_boundaries():
    base = datetime(2026, 12, 20, 14, 12, 0, tzinfo=timezone.utc)
    scenario = _make_scenario(
        scenario_id="gen-inc-02",
        service="ledger-worker",
        allowed_services=["ledger-worker"],
        signature="Unexpected processing pause on ledger-worker",
        logs=[],
        unavailable_sources=["traces", "metrics"],
    )
    window = {
        "start": (base - timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
        "end": (base + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    }
    auth_ctx = ToolAuthorizationContext(
        project_id="proj-generic",
        workflow="investigation",
        project_authorized_tools={"telemetry": frozenset({"search_logs", "get_traces", "get_metrics"})},
        allowed_services=frozenset({"ledger-worker"}),
    )

    model = _ScriptedChatModel(
        responses=[
            json.dumps({
                "action": "call_tools",
                "diagnostic_state": {
                    "question": "What caused the processing pause on ledger-worker?",
                    "hypotheses": [
                        {"id": "h1", "explanation": "External queue stall", "status": "unresolved"},
                        {"id": "h2", "explanation": "Worker resource exhaustion", "status": "unresolved"},
                    ],
                    "open_gaps": ["Traces and metrics are unavailable; logs not yet checked."],
                    "last_query_purpose": "Check ledger-worker logs and attempt unauthorized cross-service read.",
                },
                "calls": [
                    {"tool": "search_logs", "args": {"service": "ledger-worker", "time_range": window}},
                    {"tool": "search_logs", "args": {"service": "other-tenant-service", "time_range": window}},
                    {"tool": "restart_service", "args": {"service": "ledger-worker"}},
                ],
            }),
            json.dumps({
                "diagnosis_status": "inconclusive",
                "severity": "medium",
                "disposition": "OBSERVE",
                "confidence": 0.25,
                "summary": "No logs were returned and both traces and metrics are unavailable; the pause cause cannot be established.",
                "root_cause": None,
                "observed_facts": [],
                "hypotheses": ["External queue stall", "Worker resource exhaustion"],
                "uncertainties": ["Traces unavailable", "Metrics unavailable", "No matching ledger-worker logs"],
                "supporting_evidence_ids": [],
                "recommended_remediation": ["Restore trace/metric telemetry for ledger-worker before concluding."],
            }),
        ],
        captured_prompts=[],
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-gen-inc-02",
        settings=_settings(),
        chat_model=model,
        auth_context=auth_ctx,
        on_event=None,
        prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert report.confidence <= 0.50
    assert report.metrics.tool_calls == 1  # only authorized search_logs executed
    assert report.metrics.blocked_tool_calls == 2  # out-of-scope service + restart_service blocked
    assert report.metrics.unauthorized_tool_attempts == 1  # restart_service prohibited mutation
    assert "Traces" in " ".join(report.uncertainties) or "traces" in " ".join(report.uncertainties).lower()
