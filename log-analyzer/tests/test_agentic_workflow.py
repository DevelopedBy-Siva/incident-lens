"""Tests for the bounded LangGraph investigation workflow."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from datetime import timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from langchain_core.messages import AIMessage

from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import (
    MAX_MODEL_CALLS,
    MAX_TOOL_CALLS,
    _format_evidence_for_batch_prompt,
    _parse_model_report,
    run_agentic_investigation,
)
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.shared import langsmith as langsmith_mod
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionStatus,
    InvestigationReport,
    ToolOutcomeStatus,
)


def _ai_msg(
    content: str = "",
    *,
    tool_calls: list[dict] | None = None,
    usage: tuple[int, int, int] = (120, 40, 160),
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


class _MappingContentModel:
    """Fake chat model returning provider-style mapping content."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.prompts = []

    def bind_tools(self, _tools):
        return self

    def invoke(self, messages, config=None):
        self.prompts.append(str(getattr(messages[-1], "content", "")))
        response = self.responses.pop(0)
        if isinstance(response, tuple):
            content, finish_reason = response
        else:
            content, finish_reason = response, "stop"
        return SimpleNamespace(
            content=content,
            usage_metadata={"input_tokens": 10, "output_tokens": 5, "total_tokens": 15},
            response_metadata={"finish_reason": finish_reason},
            tool_calls=[],
        )


def test_active_agent_evidence_context_orders_time_and_surfaces_cross_service_ids():
    evidence = [
        EvidenceRecord(
            evidence_id="ev-later",
            source_type="trace",
            source="payment-service",
            timestamp="2026-12-20T10:02:00Z",
            summary="payment span failed",
            content='{"trace_id":"trace-123","request_id":"req-9","status":"error"}',
            metadata={"trace_id": "trace-123", "request_id": "req-9"},
        ),
        EvidenceRecord(
            evidence_id="ev-earlier",
            source_type="log",
            source="checkout-service",
            timestamp="2026-12-20T10:01:00Z",
            summary="request started",
            content='{"trace_id":"trace-123","request_id":"req-9","message":"checkout started"}',
            metadata={"trace_id": "trace-123", "request_id": "req-9"},
        ),
    ]
    context = _format_evidence_for_batch_prompt(evidence)
    assert context.index("ev-earlier") < context.index("ev-later")
    assert "trace-123" in context
    assert "req-9" in context
    assert "Shared cross-service IDs" in context


def test_mapping_call_tools_response_executes_through_complete_graph():
    scenario = load_scenario("ecom-checkout-500-01")
    service = scenario.allowed_services[0]
    model = _MappingContentModel([
        {
            "action": "call_tools",
            "diagnostic_state": {"question": "What caused the incident?", "hypotheses": [], "open_gaps": ["retrieve logs"]},
            "calls": [{"tool": "search_logs", "args": {"service": service, "query": "ConnectionAcquisitionTimeout"}}],
        },
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "Evidence is insufficient to establish a cause.",
            "root_cause": None, "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    events = []
    report = run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, on_event=events.append, prefetch_baseline=False,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.tool_calls == 1
    assert report.metrics.model_calls == 2
    assert any(step.get("stage") == "tool_execution" for step in events)


def test_truncated_call_tools_response_executes_only_complete_calls_through_graph():
    scenario = load_scenario("ecom-checkout-500-01")
    service = scenario.allowed_services[0]
    model = _MappingContentModel([(
        '{"action":"call_tools","calls":[{"tool":"search_logs","args":'
        f'{{"service":"{service}","query":"ConnectionAcquisitionTimeout"}}}}'
        ',{"tool":"search_logs","args":{"service":"',
        "length",
    ), {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "Evidence is insufficient to establish a cause.",
            "root_cause": None, "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    events = []
    report = run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, on_event=events.append, prefetch_baseline=False,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.tool_calls == 1
    assert report.metrics.model_calls == 2
    assert any(step.get("stage") == "tool_execution" for step in events)
    planned = next(step for step in events if step.get("title", "").startswith("Planned "))
    assert planned["effective_output_token_limit"] == 2200
    assert planned["finish_reason"] == "length"
    assert planned["output_truncated"] is True


def test_forced_final_tool_request_retries_report_only_then_returns_inconclusive():
    scenario = load_scenario("ecom-checkout-500-01")
    model = _MappingContentModel([
        ({"action": "call_tools", "calls": [{"tool": "search_logs", "args": {"service": scenario.allowed_services[0]}}]}, "length"),
        ({"action": "call_tools", "calls": [{"tool": "search_logs", "args": {"service": scenario.allowed_services[0]}}]}, "length"),
    ])
    seed = EvidenceRecord(evidence_id="ev-seed", source_type="log", source="checkout-api", summary="Observed request failure")
    events = []
    report = run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, max_tool_calls=0,
        initial_evidence=[seed],
        on_event=events.append,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.metrics.model_calls == 2
    assert report.metrics.tool_calls == 0
    assert "ev-seed" in report.retrieved_evidence_ids
    assert "Do NOT call tools" in model.prompts[1]
    failed_repair = next(event for event in events if event.get("type") == "report_repair" and event.get("status") == "failed")
    assert failed_repair["finish_reason"] == "length"
    assert failed_repair["effective_output_token_limit"] == 2200
    assert failed_repair["output_truncated"] is True


def test_output_allowance_is_capped_by_remaining_total_token_budget():
    scenario = load_scenario("ecom-checkout-500-01")
    model = _MappingContentModel([
        {
            "action": "call_tools",
            "calls": [{"tool": "search_logs", "args": {"service": scenario.allowed_services[0]}}],
        },
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "Evidence is insufficient to establish a cause.",
            "root_cause": None, "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    events = []
    run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, max_total_tokens=20, on_event=events.append,
    )
    calls = [event for event in events if event.get("stage") == "model_invocation"]
    assert [event["effective_output_token_limit"] for event in calls] == [20, 5]


def test_graph_accepts_discovered_histogram_and_summary_families_for_supported_aggregations():
    scenario = load_scenario("ecom-checkout-500-01")
    service = scenario.allowed_services[0]
    scenario.list_metrics = lambda *, service: [
        {"metric": "request_duration_seconds_bucket"},
        {"metric": "request_duration_seconds_sum"},
        {"metric": "request_duration_seconds_count"},
        {"metric": "request_duration_seconds_created"},
        {"metric": "queue_wait_seconds_sum"},
        {"metric": "queue_wait_seconds_count"},
    ]
    metric_requests = []

    def query_metrics(*, service, metric, start, end, limit):
        metric_requests.append(metric)
        record = EvidenceRecord(
            evidence_id=f"ev-{metric}", source_type="metric", source=service,
            summary=f"Observed {metric} aggregate", content=f"Observed {metric} aggregate",
        )
        return [record], 1

    scenario.query_metrics = query_metrics
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [{"tool": "list_metrics", "args": {"service": service}}]},
        {"action": "call_tools", "calls": [
            {"tool": "get_metrics", "args": {"service": service, "metric": "request_duration_seconds", "aggregation": "p95", "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"}}},
            {"tool": "get_metrics", "args": {"service": service, "metric": "queue_wait_seconds", "aggregation": "avg", "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"}}},
        ]},
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "The discovered metric families were queried; cause remains unconfirmed.",
            "root_cause": None, "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    events = []
    report = run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, on_event=events.append, prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert set(metric_requests) == {"request_duration_seconds", "queue_wait_seconds"}
    assert report.metrics.tool_calls == 3
    assert not any(event.get("event_type") == "invalid_tool_arguments" for event in report.guardrail_decision.events)
    executions = [event for event in events if event.get("stage") == "tool_execution"]
    assert len(executions) == 2
    assert all(result["result"]["status"] == "ok" for result in executions[-1]["tool_events"])


def test_graph_searches_onset_newest_first_then_fetches_earlier_logs_separately():
    scenario = load_scenario("ecom-checkout-500-01")
    service = scenario.allowed_services[0]
    incident = scenario.get_initial_incident()
    incident.metadata["telemetry_mode"] = "grafana_mcp"
    scenario.get_initial_incident = lambda: incident
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [{
            "tool": "search_logs", "args": {
                "service": service,
                "severity": "error",
                "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
            },
        }]},
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "The onset and earlier log windows were inspected.",
            "root_cause": None, "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    events = []
    report = run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, on_event=events.append, prefetch_baseline=False,
    )

    incident = scenario.get_initial_incident()
    onset = incident.first_seen.replace(tzinfo=timezone.utc) if incident.first_seen.tzinfo is None else incident.first_seen.astimezone(timezone.utc)
    execution = next(event for event in events if event.get("stage") == "tool_execution")
    searches = [tool["request"]["arguments"] for tool in execution["tool_events"]]
    assert len(searches) == 2
    assert all(item["direction"] == "backward" for item in searches)
    assert all(set(item["severity"]) == {"warn", "error"} for item in searches)
    assert searches[0]["time_range"]["start"] == (onset - timedelta(minutes=2)).isoformat().replace("+00:00", "Z")
    assert searches[0]["time_range"]["end"] == (onset + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    assert searches[1]["time_range"]["start"] < searches[0]["time_range"]["start"]
    assert searches[1]["time_range"]["end"] < searches[0]["time_range"]["start"]
    assert report.metrics.tool_calls == 2


def test_first_log_search_without_severity_stays_unfiltered():
    scenario = load_scenario("ecom-checkout-500-01")
    incident = scenario.get_initial_incident()
    incident.metadata["telemetry_mode"] = "synthetic"
    scenario.get_initial_incident = lambda: incident
    service = scenario.allowed_services[0]
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [{
            "tool": "search_logs",
            "args": {
                "service": service,
                "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                "query": "latency",
            },
        }]},
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "All log levels were inspected.", "root_cause": None,
            "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    events = []

    report = run_agentic_investigation(
        scenario,
        settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model,
        on_event=events.append,
        prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    execution = next(event for event in events if event.get("stage") == "tool_execution")
    searches = [tool["request"]["arguments"] for tool in execution["tool_events"]]
    assert len(searches) == 1
    assert "severity" not in searches[0]
    assert searches[0]["direction"] == "backward"


def test_repeated_authorization_validation_rejection_is_feedback_and_finalizes():
    scenario = load_scenario("ecom-checkout-500-01")
    service = "out-of-scope-service"
    rejected_call = {
        "tool": "get_metrics",
        "args": {
            "service": service,
            "metric": "request_duration_seconds",
            "aggregation": "p95",
            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
        },
    }
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [rejected_call]},
        {"action": "call_tools", "calls": [rejected_call]},
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.2, "summary": "Repeated rejected queries were not retried further.",
            "root_cause": None, "observed_facts": [], "hypotheses": [],
            "uncertainties": ["No diagnostic evidence was retrieved."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])
    auth_context = ToolAuthorizationContext(
        project_id=scenario.get_initial_incident().project_id,
        allowed_services=frozenset(scenario.allowed_services),
    )

    report = run_agentic_investigation(
        scenario,
        settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model,
        auth_context=auth_context,
        max_model_calls=8,
        prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.model_calls == 3
    assert report.metrics.tool_calls == 0
    assert "get_metrics was rejected" in model.prompts[1]
    assert "outside allowed scope" in model.prompts[1]
    assert "Repeated authorization-rejected round" in model.prompts[2]
    assert "FINALIZE NOW" in model.prompts[2]


def test_zero_evidence_turn_keeps_last_batch_and_prior_queries_in_prompt():
    scenario = load_scenario("ecom-checkout-500-01")
    incident = scenario.get_initial_incident()
    incident.metadata["telemetry_mode"] = "synthetic"
    scenario.get_initial_incident = lambda: incident

    def empty_query_logs(*, service, start, end, query, limit, max_content_chars):
        return [], 0

    scenario.query_logs = empty_query_logs
    service = scenario.allowed_services[0]
    time_range = {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"}
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [{
            "tool": "search_logs",
            "args": {"service": service, "time_range": time_range, "query": "never-match-zero-evidence"},
        }]},
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.2, "summary": "The query returned no diagnostic evidence.",
            "root_cause": None, "observed_facts": [], "hypotheses": [],
            "uncertainties": ["No matching logs were retrieved."],
            "supporting_evidence_ids": [], "recommended_remediation": [],
        },
    ])

    report = run_agentic_investigation(
        scenario,
        settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert len(model.prompts) == 2
    assert "LAST BATCH:" in model.prompts[1]
    assert "search_logs (service=" in model.prompts[1]
    assert "never-match-zero-evidence" in model.prompts[1]
    assert "PRIOR QUERIES (exact repeats are skipped; changed arguments are allowed):" in model.prompts[1]


def test_mixed_batch_reports_empty_call_and_skipped_duplicate_with_new_record():
    scenario = load_scenario("ecom-checkout-500-01")
    incident = scenario.get_initial_incident()
    incident.metadata["telemetry_mode"] = "synthetic"
    scenario.get_initial_incident = lambda: incident

    def query_logs(*, service, start, end, query, limit, max_content_chars):
        if query == "empty-call":
            return [], 0
        evidence_id = "ev-seed" if query == "seed-call" else "ev-new-record"
        return [EvidenceRecord(
            evidence_id=evidence_id,
            source_type="log",
            source=service,
            timestamp=start,
            summary=f"matched {query}",
            content=f"matched {query}",
        )], 1

    scenario.query_logs = query_logs
    service = scenario.allowed_services[0]
    time_range = {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"}
    seed_call = {
        "tool": "search_logs",
        "args": {"service": service, "time_range": time_range, "query": "seed-call"},
    }
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [seed_call]},
        {"action": "call_tools", "calls": [
            seed_call,
            {
                "tool": "search_logs",
                "args": {"service": service, "time_range": time_range, "query": "new-record"},
            },
            {
                "tool": "search_logs",
                "args": {"service": service, "time_range": time_range, "query": "empty-call"},
            },
        ]},
        {
            "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
            "confidence": 0.3, "summary": "One additional log was retrieved; one query was empty.",
            "root_cause": None, "observed_facts": ["[ev-new-record] matched new-record"],
            "hypotheses": [], "uncertainties": ["The cause remains unconfirmed."],
            "supporting_evidence_ids": ["ev-new-record"], "recommended_remediation": [],
        },
    ])

    report = run_agentic_investigation(
        scenario,
        settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert len(model.prompts) == 3
    assert "search_logs (service=" in model.prompts[2]
    assert "query=empty-call" in model.prompts[2]
    assert "returned 0 matching records" in model.prompts[2]
    assert "Skipped 1 exact duplicate call(s)" in model.prompts[2]
    assert "seed-call" in model.prompts[2]


def test_graph_reports_corrected_metric_argument_then_finalizes_after_one_repeat():
    scenario = load_scenario("ecom-checkout-500-01")
    service = scenario.allowed_services[0]
    scenario.list_metrics = lambda *, service: [
        {"metric": "request_duration_seconds_bucket"},
        {"metric": "request_duration_seconds_sum"},
        {"metric": "request_duration_seconds_count"},
    ]
    bad_call = {"tool": "get_metrics", "args": {
        "service": service, "metric": "request_durations_seconds", "aggregation": "p95",
        "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
    }}
    final_report = {
        "diagnosis_status": "inconclusive", "severity": "medium", "disposition": "OBSERVE",
        "confidence": 0.2, "summary": "The rejected metric query was not repeated after finalization.",
        "root_cause": None, "observed_facts": [], "hypotheses": [], "uncertainties": ["Cause is unconfirmed."],
        "supporting_evidence_ids": [], "recommended_remediation": [],
    }
    model = _MappingContentModel([
        {"action": "call_tools", "calls": [{"tool": "list_metrics", "args": {"service": service}}]},
        {"action": "call_tools", "calls": [bad_call]},
        {"action": "call_tools", "calls": [bad_call]},
        final_report,
    ])
    events = []
    report = run_agentic_investigation(
        scenario, settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=model, on_event=events.append, prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.model_calls == 4
    assert report.metrics.tool_calls == 2
    assert report.metrics.redundant_tool_calls == 1
    assert "Corrected arguments: use metric='request_duration_seconds' with aggregation='p95'." in model.prompts[2]
    assert "FINALIZE NOW" in model.prompts[3]
    final_call = next(event for event in events if event.get("model_call_number") == 4 and event.get("stage") == "model_invocation")
    assert final_call["finalization_context"] is True


def _scripted_model(responses: list[AIMessage | Exception]):
    queue = list(responses)
    last_response = queue[-1] if queue else AIMessage(content="{}")
    bound = MagicMock()

    def _invoke(messages, config=None):
        item = queue.pop(0) if queue else last_response
        finalizing = any(
            "FINALIZE NOW:" in str(getattr(message, "content", ""))
            for message in messages
        )
        if finalizing and isinstance(item, AIMessage) and item.tool_calls:
            item = _ai_msg(json.dumps({
                "diagnosis_status": "inconclusive",
                "severity": "medium",
                "disposition": "OBSERVE",
                "confidence": 0.0,
                "summary": "The investigation reached its execution budget with unresolved evidence.",
                "root_cause": None,
                "observed_facts": [],
                "hypotheses": [],
                "uncertainties": ["No supported root cause was recovered before the investigation budget ended."],
                "supporting_evidence_ids": [],
                "recommended_remediation": [],
            }))
        if isinstance(item, Exception):
            raise item
        return item

    bound.invoke.side_effect = _invoke
    base = MagicMock()
    base.bind_tools.return_value = bound
    # The final report has a no-tools invocation after the investigation handoff.
    base.invoke.side_effect = _invoke
    return base, bound


def test_agentic_parser_normalizes_scalar_recommended_remediation():
    candidate = _parse_model_report(json.dumps({
        "diagnosis_status": "likely",
        "severity": "medium",
        "disposition": "NEEDS_DEV",
        "confidence": 0.7,
        "summary": "Checkout latency is elevated.",
        "recommended_remediation": "Investigate payment service latency before adding a circuit breaker.",
    }))

    assert candidate.recommended_remediation == [
        "Investigate payment service latency before adding a circuit breaker."
    ]


def test_agentic_workflow_normal_completion_on_sufficient_evidence():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-01")

    final_json = json.dumps(
        {
            "diagnosis_status": "supported",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.93,
            "summary": "checkout-api HTTP 500 spike was caused by connection pool exhaustion under elevated request demand.",
            "root_cause": "Increased request demand saturated the orders-primary connection pool (50/50 active connections), causing acquisition timeouts while orders-db remained healthy and no recent deploy occurred.",
            "observed_facts": [
                "[ev-log-0106] ConnectionAcquisitionTimeout on orders-primary (active=50/50, waiting=28).",
                "[ev-met-0104] db_pool_utilization_pct reached 100.0%.",
                "[ev-met-0108] request_rate_rps rose to 410.0 req/s.",
                "[ev-met-0112] orders-db CPU remained at 46.5%.",
                "[ev-dep-0101] Last checkout-api deploy was v2.14.3 on 2026-11-11.",
                "[ev-trc-0102] Trace tr-9001 spent 3001.5ms in db.pool.acquire.",
            ],
            "hypotheses": [],
            "uncertainties": [],
            "supporting_evidence_ids": [
                "ev-log-0106",
                "ev-met-0104",
                "ev-met-0108",
                "ev-met-0112",
                "ev-dep-0101",
                "ev-trc-0102",
            ],
            "recommended_remediation": [
                "Review checkout-api connection pool limits against peak concurrent request volume.",
                "Add request rate limiting or horizontal scaling for traffic spikes.",
            ],
            "ticket_title": "checkout-api HTTP 500 errors from connection pool saturation",
            "ticket_body": "High traffic saturated orders-primary pool.",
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
                            "time_range": {
                                "start": "2026-11-14T18:20:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                            "query": "ERROR",
                        },
                    },
                    {
                        "id": "tc-2",
                        "name": "get_metrics",
                        "args": {
                            "service": "checkout-api",
                            "metric": "db_pool_utilization_pct",
                            "time_range": {
                                "start": "2026-11-14T18:05:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                        },
                    },
                    {
                        "id": "tc-3",
                        "name": "get_metrics",
                        "args": {
                            "service": "checkout-api",
                            "metric": "request_rate_rps",
                            "time_range": {
                                "start": "2026-11-14T18:05:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                        },
                    },
                ],
                usage=(200, 60, 260),
            ),
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-4",
                        "name": "get_metrics",
                        "args": {
                            "service": "orders-db",
                            "metric": "db_cpu_pct",
                            "time_range": {
                                "start": "2026-11-14T18:20:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                        },
                    },
                    {
                        "id": "tc-5",
                        "name": "get_deployments",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {
                                "start": "2026-11-10T00:00:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                        },
                    },
                    {
                        "id": "tc-6",
                        "name": "get_traces",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {
                                "start": "2026-11-14T18:20:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                        },
                    },
                ],
                usage=(350, 75, 425),
            ),
            _ai_msg(final_json, usage=(450, 140, 590)),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-01",
        settings=settings,
        chat_model=model,
        prefetch_baseline=False,
    )

    # The active workflow binds only authorized read-only tools.
    expected_tools = {
        "search_logs", "list_metrics", "get_metrics", "get_deployments", "get_traces", "get_alert_details",
    }
    bound_tools = model.bind_tools.call_args[0][0]
    assert set(t.name for t in bound_tools).issubset(expected_tools)
    first_bound = model.bind_tools.call_args_list[0][0][0]
    assert len(first_bound) <= len(expected_tools)
    assert bound.invoke.call_count == 3

    assert isinstance(report, InvestigationReport)
    assert report.workflow_name == "agentic_investigation"
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert "unconfirmed" in (report.root_cause or "").lower()
    assert any("connection pool" in item.lower() for item in report.hypotheses)
    assert "ev-log-0106" in report.supporting_evidence_ids
    assert report.metrics.model_calls == 3
    assert report.metrics.tool_calls == 6
    assert report.metrics.input_tokens == 1000
    assert report.metrics.output_tokens == 275
    assert report.metrics.total_tokens == 1275
    assert report.guardrail_decision is not None
    assert report.guardrail_decision.allowed is True


def test_agentic_workflow_missing_evidence_returns_inconclusive():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-02")

    final_json = json.dumps(
        {
            "diagnosis_status": "inconclusive",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.58,
            "summary": "checkout-api had HTTP 500 errors, but pool and trace telemetry are unavailable.",
            "root_cause": None,
            "observed_facts": [
                "[ev-log-0202] POST /api/v1/checkout returned status=500.",
            ],
            "hypotheses": ["Downstream timeout or pool saturation."],
            "uncertainties": ["Pool metrics and traces could not be retrieved."],
            "supporting_evidence_ids": ["ev-log-0202"],
            "recommended_remediation": [
                "Restore missing telemetry collectors and inspect checkout-api error logs."
            ],
        }
    )

    model, _ = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-1",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {
                                "start": "2026-11-14T19:00:00Z",
                                "end": "2026-11-14T19:15:00Z",
                            },
                            "query": "500",
                        },
                    },
                    {
                        "id": "tc-2",
                        "name": "get_metrics",
                        "args": {
                            "service": "checkout-api",
                            "metric": "db_pool_utilization_pct",
                            "time_range": {
                                "start": "2026-11-14T19:00:00Z",
                                "end": "2026-11-14T19:15:00Z",
                            },
                        },
                    },
                    {
                        "id": "tc-3",
                        "name": "get_traces",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {
                                "start": "2026-11-14T19:00:00Z",
                                "end": "2026-11-14T19:15:00Z",
                            },
                        },
                    },
                ]
            ),
            _ai_msg(final_json),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-02",
        settings=settings,
        chat_model=model,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert any("Telemetry unavailable" in u for u in report.uncertainties)


def test_invalid_tool_requests_and_retry_limit_are_enforced_and_counted():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-02")

    # Turn 1: unknown tool + bad args + 1st failed out-of-scope call
    # Turn 2: 1st retry of failed out-of-scope call (allowed) + 2nd retry (blocked!)
    # Turn 3: valid log query + inconclusive finish on turn 4
    valid_logs_call = {
        "id": "tc-ok",
        "name": "search_logs",
        "args": {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T19:05:00Z",
                "end": "2026-11-14T19:15:00Z",
            },
            "query": "500",
        },
    }
    bad_scope_call = {
        "id": "tc-bad-scope",
        "name": "search_logs",
        "args": {
            "service": "secret-service",
            "time_range": {
                "start": "2026-11-14T19:05:00Z",
                "end": "2026-11-14T19:15:00Z",
            },
            "query": "500",
        },
    }

    final_json = json.dumps(
        {
            "diagnosis_status": "inconclusive",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.6,
            "summary": "Only generic 500 logs observed.",
            "observed_facts": ["[ev-log-0202] status=500 observed."],
            "supporting_evidence_ids": ["ev-log-0202"],
            "recommended_remediation": ["Check checkout-api stack traces."],
        }
    )

    model, bound = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {"id": "tc-unk", "name": "restart_service", "args": {"service": "checkout-api"}},
                    {"id": "tc-mal", "name": "search_logs", "args": {"service": "checkout-api"}},
                    bad_scope_call,
                ]
            ),
            _ai_msg(
                tool_calls=[
                    {**bad_scope_call, "id": "tc-retry-1"},
                    {**bad_scope_call, "id": "tc-retry-2"},
                    valid_logs_call,
                ]
            ),
            _ai_msg(final_json),
        ]
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-invalid",
        settings=settings,
        chat_model=model,
        prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    # Unknown and malformed calls were blocked; exact out-of-scope retries are
    # deduplicated, leaving the malformed-argument call, first out-of-scope call,
    # and valid log query as the three provider invocations.
    assert report.metrics.tool_calls == 3
    assert report.metrics.model_calls == 3

    assert report.metrics.unauthorized_tool_attempts == 1
    assert report.metrics.redundant_tool_calls == 2


def test_budget_exhaustion_on_repeated_tool_requests_terminates_cleanly():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-01")
    orig_query_logs = scenario.query_logs

    def _query_with_progress(**kwargs):
        recs, total = orig_query_logs(**kwargs)
        q = kwargs.get("query", "")
        if q == "ERROR":
            return recs, total
        return (
            [
                EvidenceRecord(
                    evidence_id=f"ev-prog-{q}",
                    source_type="log",
                    source="checkout-api",
                    summary=f"Distinct match for {q}",
                    content=f"Distinct match for {q}",
                )
            ],
            1,
        )

    scenario.query_logs = _query_with_progress  # type: ignore[method-assign]

    # Model keeps requesting distinct productive batches until MAX_TOOL_CALLS is reached.
    turn_responses = [
        _ai_msg(
            tool_calls=[
                {
                    "id": f"tc-{turn}-{i}",
                    "name": "search_logs",
                    "args": {
                        "service": "checkout-api",
                        "time_range": {
                            "start": "2026-11-14T18:25:00Z",
                            "end": "2026-11-14T18:35:00Z",
                        },
                        "query": "ERROR" if (turn == 0 and i == 0) else f"q-{turn}-{i}",
                    },
                }
                for i in range(3)
            ]
        )
        for turn in range(7)
    ]
    model, _ = _scripted_model(turn_responses)

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-budget",
        settings=settings,
        chat_model=model,
        prefetch_baseline=False,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert report.metrics.tool_calls == MAX_TOOL_CALLS
    assert report.citations_validated is True
    assert report.supporting_evidence_ids == []
    assert "ev-log-0106" in report.retrieved_evidence_ids
    assert report.metrics.model_calls <= MAX_MODEL_CALLS


def test_model_call_budget_exhaustion_terminates_at_max_model_calls():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-01")
    scenario.query_metrics = lambda **kw: (  # type: ignore[method-assign]
        [
            EvidenceRecord(
                evidence_id=f"ev-met-{kw.get('metric')}",
                source_type="metric",
                source=kw.get("service", "checkout-api"),
                summary=f"Metric {kw.get('metric')}",
                content=f"Metric {kw.get('metric')}",
            )
        ],
        1,
    )

    # The final two call slots are reserved for report generation and bounded repair.
    responses = [
        _ai_msg(
            tool_calls=[
                {
                    "id": f"tc-{i}",
                    "name": "get_metrics",
                    "args": {
                        "service": "checkout-api",
                        "metric": f"metric_series_{i}",
                        "time_range": {
                            "start": "2026-11-14T18:25:00Z",
                            "end": "2026-11-14T18:35:00Z",
                        },
                    },
                }
            ]
        )
        for i in range(MAX_MODEL_CALLS)
    ]
    model, bound = _scripted_model(responses)

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-model-budget",
        settings=settings,
        chat_model=model,
        max_tool_calls=20,
        max_model_calls=MAX_MODEL_CALLS,
        prefetch_baseline=False,
    )

    assert bound.invoke.call_count + model.invoke.call_count == MAX_MODEL_CALLS
    assert report.metrics.model_calls == MAX_MODEL_CALLS
    assert report.metrics.tool_calls == MAX_MODEL_CALLS - 1
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.error_message is None


def test_timeout_model_failure_and_malformed_report_preserve_evidence():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-01")

    tool_turn = _ai_msg(
        tool_calls=[
            {
                "id": "tc-1",
                "name": "search_logs",
                "args": {
                    "service": "checkout-api",
                    "time_range": {
                        "start": "2026-11-14T18:25:00Z",
                        "end": "2026-11-14T18:35:00Z",
                    },
                    "query": "ConnectionAcquisitionTimeout",
                },
            }
        ]
    )

    # 1. Timeout on turn 2 preserves turn 1 evidence
    timeout_model, _ = _scripted_model([tool_turn, TimeoutError("LLM timed out")])
    timeout_report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-timeout",
        settings=settings,
        chat_model=timeout_model,
    )
    assert timeout_report.execution_status == ExecutionStatus.TIMED_OUT
    assert timeout_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert timeout_report.citations_validated is False
    assert timeout_report.supporting_evidence_ids == []
    assert "ev-log-0106" in timeout_report.retrieved_evidence_ids

    # 2. Malformed final output preserves turn 1 evidence
    malformed_model, _ = _scripted_model([tool_turn, _ai_msg("not valid json at all")])
    malformed_report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-malformed",
        settings=settings,
        chat_model=malformed_model,
        prefetch_baseline=False,
    )
    assert malformed_report.execution_status == ExecutionStatus.FAILED
    assert malformed_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert malformed_report.citations_validated is False
    assert malformed_report.supporting_evidence_ids == []
    assert "ev-log-0106" in malformed_report.retrieved_evidence_ids

    # 3. Overall investigation wall-clock timeout before first LLM call
    model_unused, bound_unused = _scripted_model([_ai_msg("unused")])
    instant_timeout = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-instant-to",
        settings=settings,
        chat_model=model_unused,
        timeout_seconds=0.0,
    )
    assert bound_unused.invoke.call_count == 0
    assert instant_timeout.execution_status == ExecutionStatus.TIMED_OUT
    assert instant_timeout.diagnosis_status == DiagnosisStatus.INCONCLUSIVE


def test_agentic_workflow_emits_hierarchical_langsmith_traces():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-01")
    model, _ = _scripted_model(
        [
            _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-1",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {
                                "start": "2026-11-14T18:25:00Z",
                                "end": "2026-11-14T18:35:00Z",
                            },
                            "query": "ConnectionAcquisitionTimeout",
                        },
                    }
                ],
                usage=(150, 45, 195),
            ),
            _ai_msg(
                json.dumps(
                    {
                        "diagnosis_status": "likely",
                        "severity": "high",
                        "disposition": "NEEDS_ONCALL",
                        "confidence": 0.82,
                        "summary": "Connection acquisition timeouts observed.",
                        "root_cause": "Database pool contention on orders-primary.",
                        "observed_facts": ["[ev-log-0106] ConnectionAcquisitionTimeout logged."],
                        "supporting_evidence_ids": ["ev-log-0106"],
                        "recommended_remediation": ["Inspect connection pool metrics."],
                    }
                ),
                usage=(250, 80, 330),
            ),
        ]
    )

    recorded = []
    diagnostic_events = []

    @contextmanager
    def fake_trace(**kwargs):
        run = MagicMock()
        recorded.append((kwargs, run))
        yield run

    with (
        patch.dict(
            os.environ,
            {
                "LANGSMITH_TRACING": "true",
                "LANGSMITH_API_KEY": "lsv2_test_key",
                "LANGSMITH_PROJECT": "incident-lens",
            },
            clear=False,
        ),
        patch.object(langsmith_mod, "_langsmith_trace", fake_trace),
    ):
        report = run_agentic_investigation(
            scenario,
            investigation_id="inv-ag-ls",
            settings=settings,
            chat_model=model,
            on_event=diagnostic_events.append,
            prefetch_baseline=False,
        )

    assert report.execution_status == ExecutionStatus.COMPLETED
    names = [kwargs["name"] for kwargs, _ in recorded]
    for expected in (
        "agentic_investigation",
        "model_invocation",
        "search_logs",
        "report_validation",
    ):
        assert expected in names

    parent_kwargs, parent_run = recorded[0]
    assert parent_kwargs["name"] == "agentic_investigation"
    assert parent_kwargs["metadata"]["investigation_id"] == "inv-ag-ls"
    parent_outputs = parent_run.end.call_args.kwargs["outputs"]
    assert parent_outputs["model_calls"] == 2
    assert parent_outputs["tool_calls"] == 1
    assert parent_outputs["total_tokens"] == 525
    model_steps = [event for event in diagnostic_events if event.get("stage") == "model_invocation"]
    assert model_steps and model_steps[0].get("model_call_number") == 1
    assert "Planned" in model_steps[0]["title"]
    assert any(event.get("type") == "candidate_report" for event in diagnostic_events)
    assert any(event.get("type") == "validation_result" for event in diagnostic_events)
    assert any(event.get("type") == "termination" for event in diagnostic_events)
    config_event = next(event for event in diagnostic_events if event.get("type") == "configuration")
    assert config_event["model_name"] == "gpt-4o-mini"
    assert "code_revision" in config_event


def test_batch_prompt_preserves_structured_log_fields_and_surfaces_unfetched_trace_leads():
    records = [
        EvidenceRecord(
            evidence_id="ev-log-slow-1",
            source_type="log",
            source="billing-api",
            timestamp="2026-12-21T02:18:23Z",
            summary="authorization slow",
            content=json.dumps({
                "timestamp": "2026-12-21T02:18:23Z",
                "level": "warn",
                "severity": "WARNING",
                "service_name": "billing-api",
                "environment": "demo",
                "message": "authorization slow",
                "event_name": "gateway.authorization.slow",
                "downstream": "mock_gateway",
                "result": "success",
                "duration_ms": 1507.59,
                "trace_id": "f0316ab85a74ba059a5fffb3f05aab92",
                "request_id": "085b3409-5660-4401-bf9f-0dd8e977b698",
                "order_id": "4116c907-c556-421a-ad5e-d99092f50f71",
            }),
            metadata={
                "trace_id": "f0316ab85a74ba059a5fffb3f05aab92",
                "duration_ms": 1507.59,
                "downstream": "mock_gateway",
                "event_name": "gateway.authorization.slow",
            },
        )
    ]
    prompt_text = _format_evidence_for_batch_prompt(records)
    assert "authorization slow" in prompt_text
    assert "1507.59" in prompt_text
    assert "mock_gateway" in prompt_text
    assert "f0316ab85a74ba059a5fffb3f05aab92" in prompt_text
    assert "085b3409-5660-4401-bf9f-0dd8e977b698" in prompt_text
    assert "Unfetched trace_id(s)" in prompt_text
    assert "not a percentile" in prompt_text


def test_duplicate_only_rounds_give_feedback_once_then_finalize():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-checkout-500-01")
    dup_call = {
        "id": "tc-dup",
        "name": "search_logs",
        "args": {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
            "query": "ConnectionAcquisitionTimeout",
        },
    }
    captured_prompts: list[str] = []
    responses = [
        _ai_msg(tool_calls=[dup_call]),
            _ai_msg(tool_calls=[dup_call]),  # first repeated turn -> finalization next
            _ai_msg(tool_calls=[dup_call]),  # ignored as a tool request during forced finalization
        _ai_msg(json.dumps({
            "diagnosis_status": "inconclusive",
            "severity": "medium",
            "disposition": "OBSERVE",
            "confidence": 0.4,
            "summary": "Finalized cleanly after repeated duplicate queries.",
            "root_cause": None,
            "observed_facts": ["[ev-log-0106] ConnectionAcquisitionTimeout logged."],
            "supporting_evidence_ids": ["ev-log-0106"],
            "recommended_remediation": ["Check pool saturation metrics not yet retrieved."],
        })),
    ]
    queue = list(responses)
    bound = MagicMock()

    def _invoke(messages, config=None):
        captured_prompts.append(str(getattr(messages[-1], "content", "")))
        return queue.pop(0)

    bound.invoke.side_effect = _invoke
    model = MagicMock()
    model.bind_tools.return_value = bound
    model.invoke.side_effect = _invoke

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-dup-stop",
        settings=settings,
        chat_model=model,
        max_model_calls=8,
        prefetch_baseline=False,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.model_calls == 4
    assert report.metrics.tool_calls == 1
    assert report.metrics.redundant_tool_calls == 1
    assert any("Already retrieved results" in prompt for prompt in captured_prompts)
    assert any("exact repeats" in prompt for prompt in captured_prompts)
    assert any("search_logs" in prompt for prompt in captured_prompts)


def test_list_metrics_results_are_surfaced_in_next_planning_prompt():
    settings = LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")
    scenario = load_scenario("ecom-inc-01")
    captured_prompts: list[str] = []
    responses = [
        _ai_msg(tool_calls=[{"id": "tc-list", "name": "list_metrics", "args": {"service": "checkout-service"}}]),
        _ai_msg(tool_calls=[{
            "id": "tc-log",
            "name": "search_logs",
            "args": {
                "service": "checkout-service",
                "time_range": {"start": "2026-11-16T09:40:00Z", "end": "2026-11-16T10:05:00Z"},
            },
        }]),
        _ai_msg(json.dumps({
            "diagnosis_status": "inconclusive",
            "severity": "medium",
            "disposition": "OBSERVE",
            "confidence": 0.4,
            "summary": "Checked available metrics and logs.",
            "root_cause": None,
            "observed_facts": [],
            "supporting_evidence_ids": [],
            "recommended_remediation": ["Review remaining unretrieved metrics."],
        })),
    ]
    queue = list(responses)
    bound = MagicMock()

    def _invoke(messages, config=None):
        captured_prompts.append(str(getattr(messages[-1], "content", "")))
        return queue.pop(0)

    bound.invoke.side_effect = _invoke
    model = MagicMock()
    model.bind_tools.return_value = bound
    model.invoke.side_effect = _invoke

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-list-metrics-surface",
        settings=settings,
        chat_model=model,
        prefetch_baseline=False,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert "DISCOVERED METRICS" in captured_prompts[1]
    assert "db_pool_utilization_pct" in captured_prompts[1]
    assert "0 new evidence records" not in captured_prompts[1]


def test_validator_preserves_env_contrast_and_does_not_demote_alert_context_to_hypotheses():
    from app.serving.report_validator import validate_and_finalize_report
    from app.shared.schemas import ExecutionMetrics, IncidentInput, ModelInvestigationOutput

    ev = EvidenceRecord(
        evidence_id="ev-log-1",
        source_type="log",
        source="billing-api",
        summary="authorization slow",
        content='{"message":"authorization slow","environment":"demo"}',
        metadata={"environment": "demo"},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-val-1",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-1", source="billing-api", environment="unknown"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.7,
            summary="billing-api authorization slow observed.",
            root_cause="Slow authorization calls in billing-api.",
            observed_facts=[
                "[alert:3289d0372a27b0ef] Alert triggered at 02:18:50Z",
                "[ev-log-1] authorization slow",
            ],
            hypotheses=["Transient downstream slowdown."],
            supporting_evidence_ids=["alert:3289d0372a27b0ef", "ev-log-1"],
            recommended_remediation=[
                "Confirm whether the affected traffic was production or mock/demo before prioritizing a change"
            ],
        ),
        retrieved_evidence=[ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=2),
    )
    assert not any("Alert triggered" in h for h in report.hypotheses)
    assert any("production or mock/demo" in r for r in report.recommended_remediation)
    assert not any("demo or mock/demo" in r for r in report.recommended_remediation)


def test_format_evidence_summarizes_traces_preserves_logs_metrics_and_tracks_fetched_ids():
    import json
    from datetime import datetime, timezone
    from app.serving.agentic_investigator import _format_discovered_metrics_block, _format_evidence_for_batch_prompt

    t0 = datetime(2026, 12, 21, 2, 18, 0, tzinfo=timezone.utc)
    records: list[EvidenceRecord] = []
    # 5 traces x 16 spans = 80 spans
    for i in range(5):
        tid = f"trace-{i:04d}-abcdef123456"
        records.append(EvidenceRecord(
            evidence_id=f"ev-root-{i}", source_type="trace", source="svc-a", timestamp=t0,
            summary="POST /submit",
            content=json.dumps({
                "id": f"root-{i}", "parentId": "0000000000000000", "name": "POST /submit",
                "durationMs": 1520.0, "status": "unset",
                "attributes": {"http.status_code": 200, "resource.telemetry.sdk.version": "1.46.2"},
            }),
            metadata={"trace_id": tid, "span_id": f"root-{i}", "parent_span_id": "0000000000000000", "operation_name": "POST /submit", "duration_ms": 1520.0},
        ))
        records.append(EvidenceRecord(
            evidence_id=f"ev-slow-{i}", source_type="trace", source="svc-a", timestamp=t0,
            summary="auth.call",
            content=json.dumps({
                "id": f"slow-{i}", "parentId": f"root-{i}", "name": "auth.call",
                "durationMs": 1510.0, "status": "unset", "attributes": {},
            }),
            metadata={"trace_id": tid, "span_id": f"slow-{i}", "parent_span_id": f"root-{i}", "operation_name": "auth.call", "duration_ms": 1510.0},
        ))
        for j in range(14):
            records.append(EvidenceRecord(
                evidence_id=f"ev-fast-{i}-{j}", source_type="trace", source="svc-a", timestamp=t0,
                summary="SELECT db",
                content=json.dumps({"id": f"f-{i}-{j}", "parentId": f"root-{i}", "name": "SELECT db", "durationMs": 1.2}),
                metadata={"trace_id": tid, "span_id": f"f-{i}-{j}", "parent_span_id": f"root-{i}", "operation_name": "SELECT db", "duration_ms": 1.2},
            ))
    # 12 warning logs referencing fetched traces + 1 empty-attempted + 1 truly unfetched trace
    for i in range(12):
        ref_tid = f"trace-{i:04d}-abcdef123456" if i < 5 else ("trace-empty-999" if i == 5 else "trace-unfetched-123")
        records.append(EvidenceRecord(
            evidence_id=f"ev-log-{i}", source_type="log", source="svc-a", timestamp=t0,
            summary="auth slow",
            content=json.dumps({"message": "auth slow", "trace_id": ref_tid, "duration_ms": 1500 + i}),
            metadata={"severity": "warn", "trace_id": ref_tid, "duration_ms": 1500 + i},
        ))
    # 1 cumulative metric record
    records.append(EvidenceRecord(
        evidence_id="ev-met-1", source_type="metric", source="svc-a", timestamp=t0,
        summary="svc_duration_seconds_sum: 96",
        content=json.dumps({"metric": {"__name__": "svc_duration_seconds_sum"}, "values": [[1, "96"]]}),
        metadata={
            "metric_name": "svc_duration_seconds_sum",
            "metric_kind": "cumulative_histogram_sum",
            "interpretation_note": "Cumulative sum since process start.",
            "value": "96",
        },
    ))

    text = _format_evidence_for_batch_prompt(
        records, attempted_trace_ids={"trace-empty-999": "empty"},
    )
    # All 5 fetched traces summarized + recognized as fetched (never unfetched!)
    assert "Retrieved trace_id(s):" in text
    assert "trace-0000-abcdef123456" in text
    assert "Attempted trace_id(s) without spans: trace-empty-999 (empty)" in text
    assert "Additional unfetched trace_id(s) matching already-inspected patterns:" in text
    assert "Unfetched trace_id(s) observed in logs" not in text
    assert "corroborate the same mechanism" in text
    # All 12 logs and the metric stay present (not dropped by 80 spans!)
    assert "ev-met-1" in text
    for i in range(12):
        assert f"ev-log-{i}" in text
    assert "Metric semantics:" in text
    assert "Cumulative sum since process start" in text
    # Noisy SDK attribute does not bloat output.
    assert "resource.telemetry.sdk.version" not in text

    disc = _format_discovered_metrics_block({
        "svc-a": [
            "svc_duration_seconds_bucket",
            "svc_duration_seconds_sum",
            "svc_duration_seconds_count",
            "svc_errors_total",
            "svc_queue_depth",
        ]
    })
    assert "histograms" in disc
    assert "counters" in disc
    assert "gauges" in disc
    assert "svc_duration_seconds" in disc


def test_prompt_groups_corroborating_trace_leads_and_flags_temporal_and_outcome_gaps():
    import json
    from datetime import datetime, timezone
    from app.serving.agentic_investigator import _format_evidence_for_batch_prompt

    recs = [
        EvidenceRecord(
            evidence_id="ev-t1", source_type="trace", source="svc",
            timestamp=datetime(2026, 12, 21, 2, 18, 12, tzinfo=timezone.utc),
            summary="POST /pay",
            content=json.dumps({"id": "r1", "parentId": "0000000000000000", "name": "POST /pay", "durationMs": 1520.0}),
            metadata={"trace_id": "t-inspected", "operation_name": "POST /pay", "duration_ms": 1520.0},
        ),
        EvidenceRecord(
            evidence_id="ev-l1", source_type="log", source="svc",
            timestamp=datetime(2026, 12, 21, 2, 18, 12, tzinfo=timezone.utc),
            summary="slow op",
            content=json.dumps({"event_name": "pay.slow", "message": "slow op", "result": "success", "trace_id": "t-inspected"}),
            metadata={"event_name": "pay.slow", "severity": "warn", "result": "success", "trace_id": "t-inspected"},
        ),
        EvidenceRecord(
            evidence_id="ev-l2", source_type="log", source="svc",
            timestamp=datetime(2026, 12, 21, 2, 18, 15, tzinfo=timezone.utc),
            summary="slow op",
            content=json.dumps({"event_name": "pay.slow", "message": "slow op", "result": "success", "trace_id": "t-dup-1"}),
            metadata={"event_name": "pay.slow", "severity": "warn", "result": "success", "trace_id": "t-dup-1"},
        ),
        EvidenceRecord(
            evidence_id="ev-l3", source_type="log", source="svc",
            timestamp=datetime(2026, 12, 21, 2, 18, 16, tzinfo=timezone.utc),
            summary="slow op",
            content=json.dumps({"event_name": "pay.slow", "message": "slow op", "result": "success", "trace_id": "t-dup-2"}),
            metadata={"event_name": "pay.slow", "severity": "warn", "result": "success", "trace_id": "t-dup-2"},
        ),
        EvidenceRecord(
            evidence_id="ev-l4", source_type="log", source="svc",
            timestamp=datetime(2026, 12, 21, 2, 18, 17, tzinfo=timezone.utc),
            summary="db timeout",
            content=json.dumps({"event_name": "db.timeout", "message": "db timeout", "trace_id": "t-new-pattern"}),
            metadata={"event_name": "db.timeout", "severity": "warn", "trace_id": "t-new-pattern"},
        ),
    ]
    alert_hist = [{
        "state": "Recovered",
        "starts_at": "2026-12-21T02:15:20Z",
        "ends_at": "2026-12-21T02:16:01Z",
        "summary": "Requests failure rate exceeds 5%",
    }]
    text = _format_evidence_for_batch_prompt(recs, log_query_truncated=True)
    unfetched_line = next(ln for ln in text.splitlines() if ln.startswith("Unfetched trace_id(s)"))
    assert "t-new-pattern [db.timeout" in unfetched_line
    assert "Additional unfetched trace_id(s) matching already-inspected patterns:" in text
    assert "t-dup-1" not in unfetched_line
    assert "truncated at query limit" in text
    # Ad-hoc warning banners were removed in favor of factual evidence presentation + DiagnosticState.
    assert "TEMPORAL MISMATCH WARNING" not in text
    assert "SYMPTOM-OUTCOME MISMATCH" not in text


def test_validator_no_longer_applies_ad_hoc_temporal_or_symptom_regex_downgrades():
    from datetime import datetime, timezone
    from app.serving.report_validator import validate_and_finalize_report
    from app.shared.schemas import ExecutionMetrics, IncidentInput, ModelInvestigationOutput

    post_rec_ev = EvidenceRecord(
        evidence_id="ev-post-1", source_type="log", source="svc",
        timestamp=datetime(2026, 12, 21, 2, 16, 55, tzinfo=timezone.utc),
        summary="request failed RuntimeError on POST /checkout",
        content='{"message":"request failed RuntimeError on POST /checkout","error_type":"RuntimeError"}',
        metadata={"severity": "error", "error_type": "RuntimeError"},
    )
    rep_temp = validate_and_finalize_report(
        investigation_id="inv-temp-1", workflow_name="agentic_investigation",
        incident=IncidentInput(
            incident_id="inc-t1", source="svc",
            metadata={"alert_history": [
                {"state": "Recovered", "starts_at": "2026-12-21T02:15:20Z", "ends_at": "2026-12-21T02:16:01Z", "summary": "Failure rate exceeds 5%"},
            ]},
        ),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED, severity="high", disposition="NEEDS_DEV",
            confidence=0.92, summary="RuntimeError occurred after recovery.",
            root_cause="RuntimeError on POST /checkout.",
            observed_facts=["[ev-post-1] RuntimeError at 02:16:55Z"],
            supporting_evidence_ids=["ev-post-1"],
        ),
        retrieved_evidence=[post_rec_ev], unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED, metrics=ExecutionMetrics(model_calls=2, tool_calls=2),
    )
    assert "temporal_mismatch_downgraded" not in rep_temp.guardrail_decision.tags
    assert "ev-post-1" in rep_temp.supporting_evidence_ids

    slow_ok_ev = EvidenceRecord(
        evidence_id="ev-ok-1", source_type="log", source="svc",
        timestamp=datetime(2026, 12, 21, 2, 18, 12, tzinfo=timezone.utc),
        summary="payment authorization slow",
        content='{"message":"payment authorization slow","result":"success","duration_ms":1518}',
        metadata={"severity": "warn", "result": "success", "duration_ms": 1518},
    )
    rep_mis = validate_and_finalize_report(
        investigation_id="inv-mis-1", workflow_name="agentic_investigation",
        incident=IncidentInput(
            incident_id="inc-m1", source="svc",
            metadata={"alert_history": [{
                "state": "Alert", "starts_at": "2026-12-21T02:17:20Z", "ends_at": None,
                "summary": "Checkout failures exceed 5% of requests",
            }]},
        ),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY, severity="high", disposition="NEEDS_DEV",
            confidence=0.75, summary="Slow payment authorization observed.",
            root_cause="Slow payment authorization drove checkout failures.",
            observed_facts=["[ev-ok-1] payment authorization slow, result=success"],
            supporting_evidence_ids=["ev-ok-1"],
        ),
        retrieved_evidence=[slow_ok_ev], unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED, metrics=ExecutionMetrics(model_calls=2, tool_calls=2),
    )
    assert "symptom_outcome_mismatch_downgraded" not in rep_mis.guardrail_decision.tags


