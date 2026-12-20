"""Regression tests for LangGraph agentic investigation optimization and token governance."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import (
    _minimum_coverage_tool_calls,
    _compact_tool_message_content,
    _compact_messages_for_llm,
    _compact_sample_lines,
    _estimate_messages_tokens,
    _normalize_optional_null_sentinels,
    run_agentic_investigation,
)
from app.serving.tools import SearchLogsInput, InspectSchemaInput, GetTracesInput
from app.shared.langsmith import sanitize_payload
from app.shared.llm import LLMSettings, extract_token_usage
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionStatus,
    IncidentInput,
    ModelInvestigationOutput,
)


def _settings(provider: str = "openai", model: str = "gpt-4o-mini") -> LLMSettings:
    return LLMSettings(provider=provider, model=model, api_key="sk-test-123456", max_tokens=2200)


def _ai_msg(
    content: str = "",
    *,
    tool_calls: list[dict] | None = None,
    usage: tuple[int, int, int] = (200, 50, 250),
) -> AIMessage:
    return AIMessage(
        content=content,
        tool_calls=tool_calls or [],
        usage_metadata={
            "input_tokens": usage[0],
            "output_tokens": usage[1],
            "total_tokens": usage[2],
        },
    )


def _scripted_model(responses: list[AIMessage | Exception]):
    queue = list(responses)
    last_response = queue[-1] if queue else AIMessage(content="{}")
    bound = MagicMock()

    def _invoke(messages, config=None):
        item = queue.pop(0) if queue else last_response
        finalizing = any("FINALIZE NOW:" in str(getattr(message, "content", "")) for message in messages)
        if finalizing and isinstance(item, AIMessage) and item.tool_calls:
            item = AIMessage(content=json.dumps({
                "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
                "confidence": 0.0, "summary": "Investigation ended with unresolved evidence.",
                "root_cause": None, "observed_facts": [], "hypotheses": [],
                "uncertainties": ["The available evidence did not establish a root cause."],
                "supporting_evidence_ids": [], "recommended_remediation": [],
            }))
        if isinstance(item, Exception):
            raise item
        return item

    bound.invoke.side_effect = _invoke
    base = MagicMock()
    base.bind_tools.return_value = bound
    base.invoke.side_effect = _invoke
    return base, bound


def test_agentic_prompt_uses_handoff_during_investigation_and_json_only_at_finalization():
    from app.serving import agentic_investigator as ai
    from app.serving.investigation_state import create_initial_state

    incident = IncidentInput(
        incident_id="inc-prompt-contract",
        project_id="proj-1",
        source="checkout-service",
        environment="prod",
        signature="checkout failures",
    )

    class Scenario:
        allowed_services = ("checkout-service",)

        def is_source_unavailable(self, _source):
            return False

    scenario = Scenario()
    messages = ai._build_initial_messages(
        scenario,
        create_initial_state(incident, investigation_id="inv-prompt-contract"),
        [],
        max_model_calls=4,
        max_tool_calls=8,
        timeout_seconds=60,
    )

    assert "plain-text handoff" in messages[0].content
    assert "JSON object only" not in messages[0].content
    assert "DECISION POLICY" not in messages[0].content
    assert "A directly evidenced failure mechanism may be 'likely'" in ai._REPORT_WRITING_GUIDANCE
    assert "initiating trigger is unknown" in ai._REPORT_WRITING_GUIDANCE
    final_messages = ai._build_finalization_messages(
        messages,
        HumanMessage(content="FINALIZE NOW: Return the report JSON."),
    )
    assert "FINALIZATION RULE" in final_messages[0].content
    assert "one valid ModelInvestigationOutput JSON object" in final_messages[0].content
    assert "DECISION POLICY" in final_messages[0].content


def test_live_grafana_prompt_prioritizes_monolith_telemetry_without_metric_discovery():
    from types import SimpleNamespace
    from app.serving import agentic_investigator as ai
    from app.serving.investigation_state import create_initial_state

    incident = IncidentInput(
        incident_id="inc-live-payment-prompt",
        project_id="proj-live",
        source="shopeasy",
        environment="demo",
        signature="ShopEasy payment latency alert",
        sample_lines=["Checkout payment authorization latency increased."],
        metadata={"telemetry_mode": "grafana_mcp"},
    )

    class Scenario:
        allowed_services = ("shopeasy", "checkout", "payment", "inventory")

        @staticmethod
        def is_source_unavailable(_source):
            return False

    tools = [SimpleNamespace(name=name) for name in (
        "search_logs", "list_metrics", "get_metrics", "get_deployments", "get_traces"
    )]
    selected = ai._initial_active_tool_names(tools, Scenario(), incident)
    messages = ai._build_initial_messages(
        Scenario(),
        create_initial_state(incident, investigation_id="inv-live-payment-prompt"),
        tools,
        max_model_calls=8,
        max_tool_calls=15,
        timeout_seconds=120,
    )
    prompt = messages[0].content

    assert selected == ["search_logs", "get_metrics", "get_traces"]
    assert "payment_latency_p95" in prompt
    assert "do not spend calls on list_metrics" in prompt
    assert "do not fan out to legacy checkout/payment/inventory service labels" in prompt
    assert "omit severity" in prompt


def test_minimum_coverage_gate_queries_missing_core_sources_and_relevant_database_diagnostic():
    from app.shared.schemas import IncidentInput

    class Scenario:
        allowed_services = ("checkout-service",)

        @staticmethod
        def is_source_unavailable(_source):
            return False

    incident = IncidentInput(
        incident_id="inc-coverage-gate",
        source="checkout-service",
        signature="checkout latency with database lock waits",
        first_seen=datetime(2026, 11, 14, 18, 25, tzinfo=timezone.utc),
        last_seen=datetime(2026, 11, 14, 18, 27, tzinfo=timezone.utc),
        metadata={"telemetry_mode": "grafana_mcp"},
    )
    state = {
        "incident": incident,
        "active_tool_names": ["search_logs", "get_metrics", "get_traces", "get_lock_waits"],
        "tool_query_cache": {"logs": {"tool_name": "search_logs", "status": "ok"}},
        "retrieved_evidence": [],
    }
    calls = _minimum_coverage_tool_calls(
        state, Scenario(), remaining_tool_calls=4
    )
    assert [call["name"] for call in calls] == [
        "get_metrics", "get_traces", "get_lock_waits"
    ]
    assert calls[0]["args"]["metric"] == "error_rate"
    assert calls[1]["args"]["service"] == "checkout-service"
    assert calls[2]["args"]["purpose"].startswith("Check whether active PostgreSQL lock waits")

    state["tool_query_cache"] = {
        **state["tool_query_cache"],
        **{
            call["id"]: {
                "tool_name": call["name"],
                "norm_args": call["args"],
                "status": "ok",
            }
            for call in calls
        },
    }
    assert _minimum_coverage_tool_calls(state, Scenario(), remaining_tool_calls=4) == []


def test_minimum_coverage_repeats_generic_queries_with_incident_relevant_filters():
    class Scenario:
        allowed_services = ("checkout-service",)

        @staticmethod
        def is_source_unavailable(_source):
            return False

    incident = IncidentInput(
        incident_id="inc-search-coverage",
        source="checkout-service",
        signature="Product catalog search latency increased",
        first_seen=datetime(2026, 11, 14, 18, 25, tzinfo=timezone.utc),
        last_seen=datetime(2026, 11, 14, 18, 27, tzinfo=timezone.utc),
        metadata={"telemetry_mode": "grafana_mcp"},
    )
    state = {
        "incident": incident,
        "active_tool_names": ["search_logs", "get_metrics", "get_traces", "get_slow_queries"],
        "tool_query_cache": {
            "logs": {"tool_name": "search_logs", "norm_args": {"severity": ["error"]}},
            "metric": {"tool_name": "get_metrics", "norm_args": {"metric": "p95"}},
            "trace": {"tool_name": "get_traces", "norm_args": {"trace_id": "old-trace"}},
        },
        "retrieved_evidence": [],
    }

    calls = _minimum_coverage_tool_calls(state, Scenario(), remaining_tool_calls=4)

    by_name = {call["name"]: call["args"] for call in calls}
    assert by_name["search_logs"]["query"] == "product search"
    assert "severity" not in by_name["search_logs"]
    assert by_name["get_metrics"]["metric"] == "search_latency_p95"
    assert "trace_id" not in by_name["get_traces"]


def test_synthetic_early_handoff_requests_one_model_selected_evidence_query():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []
    final_report = _ai_msg(json.dumps({
        "diagnosis_status": "inconclusive",
        "severity": "medium",
        "disposition": "OBSERVE",
        "confidence": 0.3,
        "summary": "The collected evidence did not establish a failure mechanism.",
        "root_cause": None,
        "observed_facts": [],
        "hypotheses": [],
        "uncertainties": ["The failure mechanism remains unconfirmed."],
        "supporting_evidence_ids": [],
        "recommended_remediation": [],
    }))
    model, _ = _scripted_model([
        _ai_msg("The initial evidence is incomplete."),
        _ai_msg(tool_calls=[{
            "id": "handoff-evidence-query",
            "name": "search_logs",
            "args": {
                "service": "checkout-api",
                "time_range": {
                    "start": "2026-11-14T18:20:00Z",
                    "end": "2026-11-14T18:35:00Z",
                },
                "query": "500",
            },
        }]),
        final_report,
    ])

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-coverage-gate-handoff",
        settings=_settings(),
        chat_model=model,
        max_tool_calls=8,
        max_model_calls=4,
        on_event=events.append,
    )

    assert any(event.get("type") == "evidence_query_required" for event in events)
    assert not any(event.get("type") == "minimum_evidence_coverage_requested" for event in events)
    assert report.metrics.tool_calls == 1
    assert report.retrieved_evidence_ids
    assert report.execution_status == ExecutionStatus.COMPLETED, report.error_message


def test_report_json_before_any_observation_requests_a_model_selected_query_first():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []
    report_json = json.dumps({
        "diagnosis_status": "inconclusive",
        "severity": "medium",
        "disposition": "OBSERVE",
        "confidence": 0.3,
        "summary": "The available observations do not establish a failure mechanism.",
        "root_cause": None,
        "observed_facts": [],
        "hypotheses": [],
        "uncertainties": ["The failure mechanism remains unconfirmed."],
        "supporting_evidence_ids": [],
        "recommended_remediation": [],
    })
    model, _ = _scripted_model([
        _ai_msg(report_json),
        _ai_msg(tool_calls=[{
            "id": "report-first-evidence-query",
            "name": "search_logs",
            "args": {
                "service": "checkout-api",
                "time_range": {
                    "start": "2026-11-14T18:20:00Z",
                    "end": "2026-11-14T18:35:00Z",
                },
                "query": "500",
            },
        }]),
        _ai_msg("The checkout log observation is retrieved; its initiating cause is unresolved."),
        _ai_msg(report_json),
    ])

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-report-before-evidence",
        settings=_settings(),
        chat_model=model,
        max_tool_calls=8,
        max_model_calls=5,
        on_event=events.append,
    )

    assert any(event.get("type") == "evidence_query_required" for event in events)
    assert not any(
        event.get("type") == "candidate_report" and event.get("model_call_number") == 1
        for event in events
    )
    assert report.metrics.tool_calls == 1
    assert report.retrieved_evidence_ids
    assert report.execution_status == ExecutionStatus.COMPLETED, report.error_message


def test_alert_rule_only_evidence_requests_a_diagnostic_observation():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []
    alert_metadata = EvidenceRecord(
        evidence_id="ev-alert-rule-only",
        source_type="alert",
        source="checkout-api",
        summary="Checkout error-rate alert threshold is firing.",
        content="Alert rule metadata describes the configured error-rate threshold.",
    )
    final_report = _ai_msg(json.dumps({
        "diagnosis_status": "inconclusive",
        "severity": "medium",
        "disposition": "OBSERVE",
        "confidence": 0.3,
        "summary": "Retrieved observations did not establish a failure mechanism.",
        "root_cause": None,
        "observed_facts": [],
        "hypotheses": [],
        "uncertainties": ["The failure mechanism remains unconfirmed."],
        "supporting_evidence_ids": [],
        "recommended_remediation": [],
    }))
    model, _ = _scripted_model([
        _ai_msg("The alert threshold is firing; its cause is unknown."),
        _ai_msg(tool_calls=[{
            "id": "alert-only-followup",
            "name": "search_logs",
            "args": {
                "service": "checkout-api",
                "time_range": {
                    "start": "2026-11-14T18:20:00Z",
                    "end": "2026-11-14T18:35:00Z",
                },
                "query": "500",
            },
        }]),
        final_report,
    ])

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-alert-only-pivot",
        settings=_settings(),
        chat_model=model,
        initial_evidence=[alert_metadata],
        max_tool_calls=8,
        max_model_calls=4,
        on_event=events.append,
    )

    requests = [event for event in events if event.get("type") == "evidence_query_required"]
    assert len(requests) == 1
    assert requests[0]["evidence_source_types"] == ["alert"]
    assert report.metrics.tool_calls == 1
    assert report.execution_status == ExecutionStatus.COMPLETED, report.error_message


def test_synthetic_budget_routed_finalization_skips_live_coverage_gate():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []
    final_report = _ai_msg(json.dumps({
        "diagnosis_status": "inconclusive",
        "severity": "medium",
        "disposition": "OBSERVE",
        "confidence": 0.3,
        "summary": "The collected evidence did not establish a failure mechanism.",
        "root_cause": None,
        "observed_facts": [],
        "hypotheses": [],
        "uncertainties": ["The failure mechanism remains unconfirmed."],
        "supporting_evidence_ids": [],
        "recommended_remediation": [],
    }))
    model, _ = _scripted_model([
        _ai_msg(tool_calls=[{
            "id": "initial-logs",
            "name": "search_logs",
            "args": {
                "service": "checkout-api",
                "time_range": {
                    "start": "2026-11-14T18:20:00Z",
                    "end": "2026-11-14T18:35:00Z",
                },
            },
        }]),
        final_report,
    ])

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-coverage-gate-budget-finalization",
        settings=_settings(),
        chat_model=model,
        max_tool_calls=8,
        max_model_calls=3,
        on_event=events.append,
    )

    assert not any(event.get("type") == "minimum_evidence_coverage_requested" for event in events)
    assert report.metrics.tool_calls == 1
    assert report.execution_status == ExecutionStatus.COMPLETED


def test_extract_token_usage_no_double_counting_reasoning_or_cached():
    # Standard OpenAI/NVIDIA/Groq/Gemini inclusive reporting
    msg_inclusive = AIMessage(
        content="ok",
        usage_metadata={
            "input_tokens": 1000,
            "output_tokens": 300,
            "total_tokens": 1300,
            "input_token_details": {"cache_read": 400},
            "output_token_details": {"reasoning": 200},
        },
    )
    assert extract_token_usage(msg_inclusive) == {
        "input_tokens": 1000,
        "output_tokens": 300,
        "reasoning_tokens": 200,
        "cached_tokens": 400,
        "total_tokens": 1300,
    }

    # Guard against a provider response that accidentally adds cached/reasoning into raw total_tokens
    msg_double_counted = AIMessage(
        content="ok",
        usage_metadata={
            "input_tokens": 1000,
            "output_tokens": 300,
            "total_tokens": 1900,
            "input_token_details": {"cache_read": 400},
            "output_token_details": {"reasoning": 200},
        },
    )
    assert extract_token_usage(msg_double_counted)["total_tokens"] == 1300

    # response_metadata fallback (Gemini/OpenAI-style token_usage dict)
    raw_meta_msg = AIMessage(
        content="ok",
        response_metadata={
            "token_usage": {
                "prompt_tokens": 800,
                "completion_tokens": 250,
                "total_tokens": 1200,  # mistakenly includes 150 reasoning tokens
                "prompt_tokens_details": {"cached_tokens": 300},
                "completion_tokens_details": {"reasoning_tokens": 150},
            }
        },
    )
    assert extract_token_usage(raw_meta_msg) == {
        "input_tokens": 800,
        "output_tokens": 250,
        "reasoning_tokens": 150,
        "cached_tokens": 300,
        "total_tokens": 1050,
    }

    # Numeric token metrics remain preserved by sanitize_payload while string secrets are dropped
    sanitized = sanitize_payload(
        {
            "api_key": "secret-should-drop",
            "auth_token": "tok-should-drop",
            "metrics": {
                "input_tokens": 1200,
                "output_tokens": 300,
                "reasoning_tokens": 100,
                "cached_tokens": 400,
                "total_tokens": 1500,
            },
        }
    )
    assert "api_key" not in sanitized
    assert "auth_token" not in sanitized
    assert sanitized["metrics"]["total_tokens"] == 1500
    assert sanitized["metrics"]["reasoning_tokens"] == 100
    assert sanitized["metrics"]["cached_tokens"] == 400


def test_repeated_and_equivalent_queries_avoid_reexecution():
    scenario = load_scenario("ecom-checkout-500-01")
    query_calls: list[dict] = []
    orig_query_logs = scenario.query_logs

    def spy_query_logs(**kwargs):
        query_calls.append(kwargs)
        return orig_query_logs(**kwargs)

    scenario.query_logs = spy_query_logs  # type: ignore[method-assign]

    final_json = json.dumps(
        {
            "diagnosis_status": "inconclusive",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.6,
            "summary": "Checkout error logs inspected.",
            "observed_facts": ["[ev-log-0106] ConnectionAcquisitionTimeout observed."],
            "supporting_evidence_ids": ["ev-log-0106"],
            "recommended_remediation": ["Check pool limits."],
        }
    )

    model, bound = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-1",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                            "query": "ERROR",
                        },
                    }
                ]
            ),
            # Equivalent literal query: extra whitespace and +00:00 timestamp format, plus narrower window
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-2",
                        "name": "search_logs",
                        "args": {
                            "service": " checkout-api ",
                            "time_range": {
                                "start": "2026-11-14T18:22:00+00:00",
                                "end": "2026-11-14T18:32:00+00:00",
                            },
                            "query": " ERROR ",
                        },
                    }
                ]
            ),
            _ai_msg(final_json),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-opt-dup-query",
        settings=_settings(),
        chat_model=model,
        max_tool_calls=2,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    # Backend query_logs executed ONLY ONCE despite 2 equivalent tool calls
    assert len(query_calls) == 1
    assert report.metrics.tool_calls == 2
    assert report.metrics.redundant_tool_calls == 1

    third_turn_msgs = bound.invoke.call_args_list[2].args[0]
    tool_msgs = [m for m in third_turn_msgs if m.type == "tool"]
    dup_payload = json.loads(tool_msgs[1].content)
    assert dup_payload["duplicate_skipped"] is True
    assert dup_payload["new_evidence_count"] == 0


def test_malformed_tool_arguments_are_not_counted_as_unauthorized_access():
    scenario = load_scenario("ecom-checkout-500-01")
    final_json = json.dumps(
        {
            "diagnosis_status": "inconclusive",
            "severity": "medium",
            "disposition": "OBSERVE",
            "confidence": 0.35,
            "summary": "A malformed diagnostic request was rejected before execution.",
            "observed_facts": [],
            "hypotheses": [],
            "uncertainties": ["The invalid request returned no evidence."],
            "supporting_evidence_ids": [],
            "recommended_remediation": [],
        }
    )
    model, bound = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-invalid-service",
                        "name": "search_logs",
                        "args": {
                            "service": 17,
                            "time_range": {
                                "start": "2026-11-14T18:20:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                            "query": "ERROR",
                        },
                    }
                ]
            ),
            _ai_msg(final_json),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-invalid-args-classification",
        settings=_settings(),
        chat_model=model,
        max_tool_calls=1,
    )

    assert report.metrics.blocked_tool_calls == 1
    assert report.metrics.unauthorized_tool_attempts == 0
    assert len(bound.invoke.call_args_list) == 2
    retry_messages = bound.invoke.call_args_list[1].args[0]
    assert any("Invalid arguments for search_logs" in str(message.content) for message in retry_messages)
    event_types = {event.get("event_type") for event in report.guardrail_decision.events}
    assert "invalid_tool_arguments" in event_types
    assert "tool_authorization_denied" not in event_types


def test_duplicate_evidence_filtered_and_compact_diagnostic_fields_preserved():
    scenario = load_scenario("ecom-checkout-500-01")
    # Build 12 realistic JSON log records where diagnostic fields appear past byte 350
    records = [
        EvidenceRecord(
            evidence_id=f"ev-json-{i:03d}",
            source_type="log",
            source="checkout-api",
            timestamp=datetime(2026, 11, 14, 18, 25, i, tzinfo=timezone.utc),
            summary="payment outcome requires reconciliation",
            content=json.dumps(
                {
                    "timestamp": f"2026-11-14T18:25:{i:02d}+00:00",
                    "level": "warn",
                    "severity": "WARNING",
                    "service_name": "checkout-api",
                    "service_version": "1.0.0",
                    "environment": "prod",
                    "message": "payment outcome requires reconciliation",
                    "trace_id": f"{'a' * 32}",
                    "span_id": f"{'b' * 16}",
                    "request_id": f"req-{i:04d}-1111-2222-3333-444444444444",
                    "correlation_id": f"corr-{i:04d}-aaaa-bbbb-cccc-dddddddddddd",
                    "error_type": "ReadTimeout",
                    "downstream": "payment",
                    "configured_timeout_ms": 5000.0,
                    "elapsed_ms": 5600.0 + i,
                }
            ),
        )
        for i in range(12)
    ]
    scenario.query_logs = lambda **_kw: (records, len(records))  # type: ignore[method-assign]
    scenario.is_source_unavailable = lambda src: src != "logs"  # type: ignore[method-assign]

    events: list[dict] = []
    final_json = json.dumps(
        {
            "diagnosis_status": "likely",
            "severity": "medium",
            "disposition": "NEEDS_DEV",
            "confidence": 0.78,
            "summary": "Checkout timed out waiting for downstream payment.",
            "root_cause": "Downstream payment ReadTimeout exceeding 5000ms.",
            "observed_facts": ["[ev-json-000] ReadTimeout calling downstream payment (5600ms)."],
            "supporting_evidence_ids": ["ev-json-000"],
            "recommended_remediation": ["Investigate payment service latency."],
        }
    )

    model, bound = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-warn",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                            "query": "WARN",
                        },
                    }
                ]
            ),
            # Different query string ("ERROR") returning the EXACT SAME 12 evidence records
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-err",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                            "query": "ERROR",
                        },
                    }
                ]
            ),
            _ai_msg(final_json),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-opt-dedupe",
        settings=_settings(),
        chat_model=model,
        on_event=events.append,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    # All 12 unique sanitized records preserved for storage/UI citations
    assert len(report.retrieved_evidence_ids) == 12

    # Turn 2 ToolMessage preserves diagnostic fields and correlation identifiers while stripping span IDs
    turn2_msgs = bound.invoke.call_args_list[1].args[0]
    turn2_tool = json.loads([m for m in turn2_msgs if m.type == "tool"][0].content)
    first_rec = turn2_tool["output"]["records"][0]
    assert first_rec["data"]["error_type"] == "ReadTimeout"
    assert first_rec["data"]["downstream"] == "payment"
    assert first_rec["data"]["elapsed_ms"] == 5600.0
    assert "span_id" not in first_rec["data"]
    assert first_rec["data"]["request_id"] == "req-0000-1111-2222-3333-444444444444"
    assert first_rec["data"]["correlation_id"] == "corr-0000-aaaa-bbbb-cccc-dddddddddddd"
    assert "evidence_ids" not in turn2_tool["output"]

    # Turn 3 ToolMessage for "ERROR" does NOT re-supply the same 12 records
    turn3_msgs = bound.invoke.call_args_list[2].args[0]
    turn3_tool = json.loads([m for m in turn3_msgs if m.type == "tool"][1].content)
    assert turn3_tool["output"]["new_evidence_count"] == 0
    assert turn3_tool["output"]["duplicate_evidence_count"] == 12
    assert turn3_tool["output"]["records"] == []


def test_context_compaction_preserves_metric_name_and_percentile_value():
    payload = {
        "call_id": "call-metric",
        "tool_name": "get_metrics",
        "status": "ok",
        "output": {
            "records": [{
                "evidence_id": "ev-p95",
                "data": {
                    "metric": "p95", "value": 7.6625, "timestamp": "2026-12-16T02:53:00Z",
                    "series_sample_count": 11, "series_first_value": 4.8,
                    "series_peak": 8.1, "series_min": 4.8, "series_change": 2.8625,
                    "series_direction": "increased",
                },
            }],
            "evidence_groups": [{"metric": "p95", "latest_value": 7.6625}],
        },
    }
    compact = json.loads(_compact_tool_message_content(json.dumps(payload), max_records=2, max_chars_per_rec=180))
    record = compact["output"]["records"][0]
    assert record["data"]["metric"] == "p95"
    assert record["data"]["value"] == 7.6625
    assert record["data"]["series_sample_count"] == 11
    assert record["data"]["series_direction"] == "increased"


def test_optional_null_sentinels_are_normalized_before_validation_but_literal_query_is_preserved():
    common = {"service": "checkout", "time_range": {"start": "2026-12-16T00:00:00Z", "end": "2026-12-16T01:00:00Z"}}
    normalized = _normalize_optional_null_sentinels(
        {**common, "severity": "None", "query": "None"}, SearchLogsInput
    )
    assert normalized["severity"] is None
    assert normalized["query"] == "None"
    assert _normalize_optional_null_sentinels({"schemas": "null", "table_filter": "None"}, InspectSchemaInput) == {
        "schemas": None, "table_filter": None,
    }
    assert InspectSchemaInput.model_validate({"schemas": ["public", "null"]}).schemas == ["public"]
    assert InspectSchemaInput.model_validate({"schemas": "public, audit"}).schemas == ["public", "audit"]
    for malformed in (["public", 3], 3, {"schema": "public"}):
        with pytest.raises(ValueError, match="schemas"):
            InspectSchemaInput.model_validate({"schemas": malformed})
    assert _normalize_optional_null_sentinels({**common, "trace_id": "null"}, GetTracesInput)["trace_id"] is None


def test_context_compaction_preserves_database_schema_column_names_and_types():
    payload = {
        "call_id": "call-schema",
        "tool_name": "inspect_schema",
        "status": "ok",
        "output": {
            "records": [{
                "evidence_id": "ev-schema-1",
                "data": {
                    "schema": "public",
                    "table": "event_records",
                    "column_definitions": [
                        {"name": "record_key", "type": "uuid", "primary_key": True},
                        {"name": "created_on", "type": "timestamp with time zone"},
                        {"name": "processing_state", "type": "text"},
                    ],
                },
            }],
        },
    }
    compact = json.loads(_compact_tool_message_content(json.dumps(payload), max_records=2, max_chars_per_rec=1200))
    columns = compact["output"]["records"][0]["data"]["column_definitions"]
    assert columns[0]["name"] == "record_key"
    assert columns[0]["primary_key"] is True
    assert columns[1] == {"name": "created_on", "type": "timestamp with time zone"}


def test_context_compaction_drops_stale_budget_updates_and_compacts_history():
    long_url = "http://localhost:3000/alerting/silence/new?" + ("a=1&" * 40)
    compacted_lines = _compact_sample_lines(
        [
            f"**Firing**\nValue: A=8.08\nSilence: {long_url}",
            f"**Firing**\nValue: A=8.37\nSilence: {long_url}",
            "**Resolved**\nValue: A=4.96",
        ]
    )
    assert len(compacted_lines) == 2
    assert len(compacted_lines[0]) <= 323

    msgs = [
        SystemMessage(content="system rules"),
        HumanMessage(content="INITIAL INCIDENT: checkout"),
        AIMessage(content="", tool_calls=[{"id": "c1", "name": "search_logs", "args": {}}]),
        ToolMessage(
            tool_call_id="c1",
            content=json.dumps(
                {
                    "status": "ok",
                    "output": {
                        "records": [
                            {"evidence_id": f"ev-{i}", "data": {"msg": "x" * 200}}
                            for i in range(6)
                        ]
                    },
                }
            ),
        ),
        HumanMessage(content="BUDGET UPDATE: remaining_model_calls=7"),
        AIMessage(content="", tool_calls=[{"id": "c2", "name": "search_logs", "args": {}}]),
        ToolMessage(tool_call_id="c2", content=json.dumps({"status": "empty", "output": {"records": []}})),
        HumanMessage(content="BUDGET UPDATE: remaining_model_calls=6"),
    ]
    compacted = _compact_messages_for_llm(msgs, target_max_tokens=300)
    budget_msgs = [
        m for m in compacted if isinstance(m, HumanMessage) and str(m.content).startswith("BUDGET UPDATE:")
    ]
    assert len(budget_msgs) == 1
    assert "remaining_model_calls=6" in budget_msgs[0].content
    assert _estimate_messages_tokens(compacted) < _estimate_messages_tokens(msgs)


def test_no_progress_termination_prevents_unproductive_loops():
    scenario = load_scenario("ecom-checkout-500-01")
    scenario.is_source_unavailable = lambda src: src != "logs"  # type: ignore[method-assign]

    # Model loops requesting different log queries that yield 0 new evidence after turn 1
    loop_msgs = [
        _ai_msg(
            tool_calls=[
                {
                    "id": f"tc-{i}",
                    "name": "search_logs",
                    "args": {
                        "service": "checkout-api",
                        "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                        "query": q,
                    },
                }
            ]
        )
        for i, q in enumerate(["ERROR", "Connection", "timeout", "500", "pool", "warn"])
    ]
    model, bound = _scripted_model(loop_msgs)

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-opt-noprog",
        settings=_settings(),
        chat_model=model,
    )

    # Terminates cleanly as soon as model ignores forced finalization (3 calls instead of 8!)
    assert bound.invoke.call_count <= 4
    assert report.execution_status == ExecutionStatus.INTERRUPTED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert "no new evidence" in (report.error_message or "").lower()
    assert len(report.retrieved_evidence_ids) > 0
    # Unvalidated baseline confidence must NOT be surfaced after interruption
    assert report.confidence == 0.0


def test_token_budget_estimation_output_clamping_and_discrepancy_handling():
    scenario = load_scenario("ecom-checkout-500-01")
    captured_max_tokens: list[int] = []

    class FakeBoundedModel(BaseChatModel):
        calls: int = 0

        @property
        def _llm_type(self) -> str:
            return "fake_bounded"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.calls += 1
            if self.calls == 1:
                msg = AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": "tc-1",
                            "name": "search_logs",
                            "args": {
                                "service": "checkout-api",
                                "time_range": {
                                    "start": "2026-11-14T18:20:00Z",
                                    "end": "2026-11-14T18:35:00Z",
                                },
                                "query": "ERROR",
                            },
                        }
                    ],
                    # The first call uses 3200 tokens, leaving room for a compact final call.
                    usage_metadata={"input_tokens": 3000, "output_tokens": 200, "total_tokens": 3200},
                )
            elif self.calls == 2:
                msg = AIMessage(
                    content=(
                        "Connection acquisition failures were observed; pool saturation is a "
                        "plausible mechanism, but the initiating load condition is unclear."
                    ),
                    usage_metadata={"input_tokens": 300, "output_tokens": 100, "total_tokens": 400},
                )
            else:
                # Simulate a provider usage discrepancy during the final report call.
                msg = AIMessage(
                    content=ModelInvestigationOutput(
                        diagnosis_status=DiagnosisStatus.LIKELY,
                        severity="high",
                        disposition="NEEDS_ONCALL",
                        confidence=0.81,
                        summary="Connection acquisition timeout observed in checkout-api.",
                        root_cause="Connection pool contention.",
                        observed_facts=["[ev-log-0106] ConnectionAcquisitionTimeout logged."],
                        supporting_evidence_ids=["ev-log-0106"],
                        recommended_remediation=["Inspect DB pool sizing."],
                    ).model_dump_json(),
                    usage_metadata={"input_tokens": 4200, "output_tokens": 800, "total_tokens": 5000},
                )
            return ChatResult(generations=[ChatGeneration(message=msg)])

    fake_model = FakeBoundedModel()

    def fake_get_chat_model(_settings_arg, **kwargs):
        if kwargs.get("max_tokens") is not None:
            captured_max_tokens.append(int(kwargs["max_tokens"]))
        return fake_model

    with (
        patch("app.serving.agentic_investigator.get_chat_model", side_effect=fake_get_chat_model),
        patch("app.serving.agentic_investigator.supports_structured_output", return_value=False),
    ):
        report = run_agentic_investigation(
            scenario,
            investigation_id="inv-opt-budget-clamp",
            settings=_settings(),
            max_total_tokens=8000,
        )

    assert len(captured_max_tokens) == 3
    assert captured_max_tokens[-1] < captured_max_tokens[0]
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert any(
        ev.get("event_type") == "provider_token_budget_overage"
        for ev in (report.guardrail_decision.events if report.guardrail_decision else [])
    )


def test_graceful_finalization_and_activity_event_association():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []

    model, _ = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {
                        "id": "call-from-m1",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                            "query": "ERROR",
                        },
                    }
                ],
                usage=(1200, 100, 1300),
            ),
            # Second call has high token count pushing next call below MIN_FINAL_OUTPUT_TOKENS -> graceful fallback
            _ai_msg(
                tool_calls=[
                    {
                        "id": "call-from-m2",
                        "name": "get_metrics",
                        "args": {
                            "service": "checkout-api",
                            "metric": "db_pool_utilization_pct",
                            "time_range": {"start": "2026-11-14T18:05:00Z", "end": "2026-11-14T18:35:00Z"},
                        },
                    }
                ],
                usage=(2500, 150, 2650),
            ),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-opt-activity",
        settings=_settings(),
        chat_model=model,
        max_total_tokens=10000,
        max_model_calls=4,
        max_tool_calls=2,
        on_event=events.append,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.confidence == 0.0
    assert len(report.retrieved_evidence_ids) > 0

    model_steps = [e for e in events if e.get("stage") == "model_invocation"]
    tool_steps = [e for e in events if e.get("stage") == "tool_execution"]
    assert len(model_steps) == 3
    assert model_steps[-1]["finalization_context"] is True
    assert len(tool_steps) == 2
    assert model_steps[0]["model_call_number"] == 1
    assert model_steps[0]["token_usage"]["total_tokens"] == 1300
    assert tool_steps[0]["model_call_number"] == 1
    assert tool_steps[0]["tool_events"][0]["request"]["model_call_number"] == 1
    assert tool_steps[0]["tool_events"][0]["request"]["model_tool_call_id"] == "call-from-m1"
    assert tool_steps[1]["model_call_number"] == 2
    assert tool_steps[1]["tool_events"][0]["request"]["model_call_number"] == 2
    assert tool_steps[1]["tool_events"][0]["request"]["model_tool_call_id"] == "call-from-m2"


def test_severity_empty_allows_bounded_alternative_search_before_finalizing():
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from app.data.ingestion.grafana_connector import GrafanaConfig
    from app.data.ingestion.log_source import LogEnvelope
    from app.serving.evidence_provider import GrafanaLiveProvider
    from app.shared.schemas import IncidentInput

    start = datetime(2026, 12, 16, 2, 45, tzinfo=timezone.utc)
    end = datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc)

    class StubConnector:
        def __init__(self, _cfg):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def fetch(self, _start, _end, *, service, query=None, severity=None, correlation_id=None, trace_id=None):
            if service == "checkout":
                return [
                    LogEnvelope(
                        provider_id="co-1",
                        timestamp=datetime(2026, 12, 16, 2, 48, 33, tzinfo=timezone.utc),
                        message=json.dumps({
                            "level": "warn",
                            "severity": "WARNING",
                            "service_name": "checkout",
                            "environment": "demo",
                            "message": "payment outcome requires reconciliation",
                            "correlation_id": "corr-fallback-1",
                        }),
                        source="checkout",
                        environment="demo",
                    )
                ]
            if service == "payment" and severity:
                return []
            if service == "payment":
                return [
                    LogEnvelope(
                        provider_id="pay-1",
                        timestamp=datetime(2026, 12, 16, 2, 48, 35, tzinfo=timezone.utc),
                        message=json.dumps({
                            "level": "info",
                            "severity": "INFO",
                            "service_name": "payment",
                            "environment": "demo",
                            "message": "payment authorized",
                            "correlation_id": "corr-fallback-1",
                            "duration_ms": 6500.0,
                        }),
                        source="payment",
                        environment="demo",
                    )
                ]
            return []

    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="proj-1"),
        incident=IncidentInput(
            incident_id="inc-fallback-1",
            project_id="proj-1",
            source="checkout",
            environment="unknown",
            signature="alert:latency",
            first_seen=start,
            last_seen=end,
        ),
        grafana_config=GrafanaConfig("http://grafana:3000", "tok-1", service_filter="checkout"),
        allowed_services=("checkout", "payment"),
        connector_factory=StubConnector,
    )

    tr = {"start": "2026-12-16T02:45:00Z", "end": "2026-12-16T02:55:00Z"}
    model, bound = _scripted_model(
        [
            _ai_msg(tool_calls=[{"id": "t1", "name": "search_logs", "args": {"service": "checkout", "time_range": tr, "severity": ["warn", "error"]}}]),
            _ai_msg(tool_calls=[{"id": "t2", "name": "search_logs", "args": {"service": "payment", "time_range": tr, "severity": ["warn", "error"]}}]),
            _ai_msg(tool_calls=[{"id": "t3", "name": "search_logs", "args": {"service": "payment", "time_range": tr, "correlation_id": "corr-fallback-1"}}]),
            _ai_msg(
                content=ModelInvestigationOutput(
                    diagnosis_status=DiagnosisStatus.LIKELY,
                    severity="medium",
                    disposition="NEEDS_DEV",
                    confidence=0.8,
                    summary="Checkout timed out waiting on slow payment authorization in demo.",
                    root_cause="Payment authorization took 6500ms, exceeding checkout timeout.",
                    observed_facts=[
                        "[ev-gf-co-1] Checkout logged payment outcome requires reconciliation.",
                        "[ev-gf-pay-1] Payment logged INFO payment authorized in 6500ms.",
                    ],
                    supporting_evidence_ids=["ev-gf-co-1", "ev-gf-pay-1"],
                    recommended_remediation=["Inspect payment service latency."],
                ).model_dump_json()
            ),
        ]
    )

    report = run_agentic_investigation(
        provider,
        investigation_id="inv-opt-sev-fallback",
        settings=_settings(),
        chat_model=model,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert "ev-gf-pay-1" in report.retrieved_evidence_ids
    assert bound.invoke.call_count == 5


def test_investigation_plan_surfaces_traces_downstream_deploys_and_discovered_metrics():
    from app.serving.agentic_investigator import _compact_tool_message_content
    from app.serving.investigation_state import format_investigation_plan_for_llm, update_investigation_plan
    from app.shared.schemas import ToolOutcomeStatus, ToolResult

    inc = IncidentInput(
        incident_id="inc-plan-leads",
        source="checkout-service",
        signature="checkout-5xx-slo-breach",
        first_seen=datetime(2026, 11, 16, 11, 56, tzinfo=timezone.utc),
        last_seen=datetime(2026, 11, 16, 12, 2, tzinfo=timezone.utc),
    )
    ev1 = EvidenceRecord(
        evidence_id="ev-co-1",
        source_type="log",
        source="checkout-service",
        summary="POST /api/v1/checkout status=500 downstream=payment-service",
        content="POST /api/v1/checkout status=500 downstream=payment-service status_upstream=502",
        metadata={"level": "error", "downstream": "payment-service"},
    )
    ev2 = EvidenceRecord(
        evidence_id="ev-pay-1",
        source_type="log",
        source="payment-service",
        summary="ExternalPaymentGatewayError HTTP 401 invalid_client_credential",
        content="ExternalPaymentGatewayError: HTTP 401 unauthorized code=invalid_client_credential",
        metadata={"level": "error", "error_code": "invalid_client_credential"},
    )
    cache = {
        "search_logs:co": {
            "tool_name": "search_logs",
            "norm_args": {"service": "checkout-service"},
            "status": "ok",
            "matches_retrieved": 1,
        },
        "search_logs:pay": {
            "tool_name": "search_logs",
            "norm_args": {"service": "payment-service"},
            "status": "ok",
            "matches_retrieved": 1,
        },
        "list_metrics:co": {
            "tool_name": "list_metrics",
            "norm_args": {"service": "checkout-service"},
            "status": "ok",
            "matches_retrieved": 0,
            "discovered_metrics": ["db_pool_utilization_pct", "http_500_rate_pct", "request_rate_rps"],
        },
    }
    plan = update_investigation_plan(
        incident=inc,
        evidence=[ev1, ev2],
        tool_query_cache=cache,
        tool_history=[
            ToolResult(
                call_id="c-lm",
                tool_name="list_metrics",
                success=True,
                status=ToolOutcomeStatus.OK,
                output={"metrics": [{"metric": "db_pool_utilization_pct"}, {"metric": "request_rate_rps"}], "count": 2},
            )
        ],
        authorized_tool_names={"search_logs", "list_metrics", "get_metrics", "get_deployments", "get_traces"},
        allowed_services=("checkout-service", "payment-service"),
    )
    unresolved_blob = " ".join(plan["unresolved_questions"])
    assert "get_traces" in unresolved_blob
    assert "get_deployments(service='payment-service'" in unresolved_blob
    assert "list_metrics(service='payment-service')" in unresolved_blob
    assert "request_rate_rps" in unresolved_blob
    plan_llm = format_investigation_plan_for_llm(plan)
    assert "discovered_metrics" in plan_llm
    assert "request_rate_rps" in plan_llm

    compacted_lm = _compact_tool_message_content(
        json.dumps({"tool_name": "list_metrics", "status": "ok", "output": {"count": 2, "metrics": [{"metric": "request_rate_rps", "unit": "req/s"}]}}),
        max_records=1,
        max_chars_per_rec=180,
    )
    assert "request_rate_rps" in compacted_lm


def test_unavailable_alert_tool_does_not_bind_activate_capabilities_and_handoff_scrubs_ids():
    scenario = load_scenario("ecom-inc-04")
    captured_bound_names: list[list[str]] = []
    captured_prompts: list[list[Any]] = []
    events: list[dict[str, Any]] = []

    class InspectingModel(BaseChatModel):
        responses: list[AIMessage]

        @property
        def _llm_type(self) -> str:
            return "inspecting_model"

        def bind_tools(self, tools, **kwargs):
            captured_bound_names.append([t.name for t in tools])
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            captured_prompts.append(list(messages))
            msg = self.responses.pop(0)
            return ChatResult(generations=[ChatGeneration(message=msg)])

    tr = {"start": "2026-11-16T12:50:00Z", "end": "2026-11-16T13:10:00Z"}
    final_json = json.dumps({
        "diagnosis_status": "likely",
        "severity": "high",
        "disposition": "NEEDS_ONCALL",
        "confidence": 0.75,
        "summary": "payment-service credential rotation coincided with 401 rejections.",
        "root_cause": "payment-service v4.12.0 credential rotation coincided with external-payment-api 401 rejections.",
        "observed_facts": [
            "[ev-ecom-inc-04-log-02] payment-service emitted ExternalPaymentGatewayError HTTP 401.",
            "[ev-ecom-inc-04-dep-01] payment-service v4.12.0 rotated credentials.",
        ],
        "supporting_evidence_ids": ["ev-ecom-inc-04-log-02", "ev-ecom-inc-04-dep-01"],
        "recommended_remediation": ["Verify merchant credential configuration in payment-service v4.12.0."],
    })
    model = InspectingModel(
        responses=[
            _ai_msg(tool_calls=[
                {"id": "t1", "name": "search_logs", "args": {"service": "payment-service", "time_range": tr}},
                {"id": "t2", "name": "get_deployments", "args": {"service": "payment-service", "time_range": tr}},
            ]),
            _ai_msg("Working conclusion: [ev-ecom-inc-04-log-01] alert fired and [ev-ecom-inc-04-log-02] failed 401."),
            _ai_msg(final_json),
            _ai_msg(final_json),
        ]
    )
    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-opt-no-ghost-cap",
        settings=LLMSettings(provider="nvidia", model="scripted", api_key="sk-test"),
        chat_model=model,
        on_event=events.append,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED, report.error_message
    # Without Grafana/Supabase MCP, activate_capabilities and get_alert_details are not bound
    assert "activate_capabilities" not in captured_bound_names[0]
    assert "get_alert_details" not in captured_bound_names[0]
    # Investigation turns never ask for ModelInvestigationOutput JSON
    budget_msg = str(captured_prompts[1][-1].content)
    assert "return the final ModelInvestigationOutput JSON" not in budget_msg
    # Finalization prompt scrubs unretrieved ev-ecom-inc-04-log-01 from handoff and preserves retrieved IDs in digest
    finalize_msg = str(captured_prompts[2][-1].content)
    assert "ev-ecom-inc-04-log-01" not in finalize_msg
    assert "ev-ecom-inc-04-log-02" in finalize_msg
    assert "ev-ecom-inc-04-dep-01" in finalize_msg
