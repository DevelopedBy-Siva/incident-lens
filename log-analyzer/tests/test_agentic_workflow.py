"""Tests for the bounded LangGraph investigation workflow."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from unittest.mock import MagicMock, patch

from langchain_core.messages import AIMessage

from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import (
    MAX_MODEL_CALLS,
    MAX_TOOL_CALLS,
    REGISTERED_TOOL_NAMES,
    _parse_model_report,
    run_agentic_investigation,
)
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
    )

    # Dynamic tool exposure binds only authorized read-only tools (plus optional activate_capabilities)
    bound_tools = model.bind_tools.call_args[0][0]
    assert set(t.name for t in bound_tools).issubset(set(REGISTERED_TOOL_NAMES) | {"activate_capabilities"})
    first_bound = model.bind_tools.call_args_list[0][0][0]
    assert len(first_bound) <= len(REGISTERED_TOOL_NAMES)
    assert bound.invoke.call_count == 4

    assert isinstance(report, InvestigationReport)
    assert report.workflow_name == "agentic_investigation"
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert "unconfirmed" in (report.root_cause or "").lower()
    assert any("connection pool" in item.lower() for item in report.hypotheses)
    assert "ev-log-0106" in report.supporting_evidence_ids
    assert report.metrics.model_calls == 4
    assert report.metrics.tool_calls == 6
    assert report.metrics.input_tokens == 1450
    assert report.metrics.output_tokens == 415
    assert report.metrics.total_tokens == 1865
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
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    # All 6 attempted tool calls (including unknown, malformed args, retries) counted
    assert report.metrics.tool_calls == 6
    assert report.metrics.model_calls == 4

    # Verify the 2nd retry received the explicit retry-limit error in ToolMessage
    second_turn_messages = bound.invoke.call_args_list[1].args[0]
    third_turn_messages = bound.invoke.call_args_list[2].args[0]
    tool_msgs = [m for m in third_turn_messages if m.type == "tool"]
    retry2_payload = json.loads(tool_msgs[4].content)
    assert retry2_payload["status"] == ToolOutcomeStatus.INVALID_QUERY.value
    assert "Retry limit exceeded" in retry2_payload["error"]
    assert len(second_turn_messages) < len(third_turn_messages)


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
    )

    assert bound.invoke.call_count == MAX_MODEL_CALLS - 1
    assert report.metrics.model_calls == MAX_MODEL_CALLS - 1
    assert report.metrics.tool_calls == MAX_MODEL_CALLS - 2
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
    assert "ev-log-0106" in timeout_report.provisional_evidence_ids

    # 2. Malformed final output preserves turn 1 evidence
    malformed_model, _ = _scripted_model([tool_turn, _ai_msg("not valid json at all")])
    malformed_report = run_agentic_investigation(
        scenario,
        investigation_id="inv-ag-malformed",
        settings=settings,
        chat_model=malformed_model,
    )
    assert malformed_report.execution_status == ExecutionStatus.FAILED
    assert malformed_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert malformed_report.citations_validated is False
    assert malformed_report.supporting_evidence_ids == []
    assert "ev-log-0106" in malformed_report.provisional_evidence_ids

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
        )

    assert report.execution_status == ExecutionStatus.COMPLETED
    names = [kwargs["name"] for kwargs, _ in recorded]
    for expected in (
        "agentic_investigation",
        "state_update",
        "model_invocation",
        "tool_selection",
        "search_logs",
        "report_validation",
        "finalization",
    ):
        assert expected in names

    parent_kwargs, parent_run = recorded[0]
    assert parent_kwargs["name"] == "agentic_investigation"
    assert parent_kwargs["metadata"]["investigation_id"] == "inv-ag-ls"
    parent_outputs = parent_run.end.call_args.kwargs["outputs"]
    assert parent_outputs["model_calls"] == 3
    assert parent_outputs["tool_calls"] == 1
    assert parent_outputs["total_tokens"] == 855
    model_steps = [event for event in diagnostic_events if event.get("stage") == "model_invocation"]
    assert model_steps and model_steps[0].get("model_messages")
    assert model_steps[0].get("active_tool_schemas")
    assert any(event.get("type") == "candidate_report" for event in diagnostic_events)
    assert any(event.get("type") == "validation_result" for event in diagnostic_events)
    assert any(event.get("type") == "termination" for event in diagnostic_events)
    config_event = next(event for event in diagnostic_events if event.get("type") == "configuration")
    assert config_event["model_name"] == "gpt-4o-mini"
    assert "code_revision" in config_event
