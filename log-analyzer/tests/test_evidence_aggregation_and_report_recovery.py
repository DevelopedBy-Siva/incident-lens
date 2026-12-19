"""Regression tests for evidence deduplication, deterministic aggregation, and bounded report recovery."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from app.data.ingestion.grafana_connector import GrafanaConfig
from app.data.ingestion.log_source import LogEnvelope
from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import (
    _parse_model_report,
    run_agentic_investigation,
)
from app.serving.evidence_aggregation import (
    aggregate_evidence_records,
    select_diverse_records_for_llm,
)
from app.serving.evidence_provider import GrafanaLiveProvider
from app.serving.report_validator import _correct_false_negative_metric_series_claim
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionStatus,
    IncidentInput,
    ModelInvestigationOutput,
)


def _checkout_log(
    idx: int,
    *,
    ts_sec: int,
    event_name: str = "payment.outcome.unknown",
    message: str = "payment outcome requires reconciliation",
    elapsed_ms: float = 5600.0,
    correlation_id: str | None = None,
    trace_id: str | None = None,
    request_id: str | None = None,
) -> LogEnvelope:
    payload = {
        "timestamp": f"2026-12-16T02:48:{ts_sec:02d}+00:00",
        "level": "warn",
        "severity": "WARNING",
        "service_name": "checkout",
        "environment": "demo",
        "event_name": event_name,
        "message": message,
        "error_type": "ReadTimeout",
        "downstream": "payment",
        "configured_timeout_ms": 5000.0,
        "elapsed_ms": elapsed_ms,
        "correlation_id": correlation_id or f"corr-{idx:04d}",
        "trace_id": trace_id or f"trace-{idx:04d}",
        "request_id": request_id or f"req-{idx:04d}",
    }
    return LogEnvelope(
        provider_id=None,
        timestamp=datetime(2026, 12, 16, 2, 48, ts_sec, tzinfo=timezone.utc),
        message=json.dumps(payload),
        source="checkout",
        environment="demo",
    )


def test_report_corrects_unavailable_error_rate_trend_when_series_was_retrieved():
    record = EvidenceRecord(
        evidence_id="ev-error-rate-series", source_type="metric", source="checkout",
        timestamp=datetime(2026, 12, 16, 2, 50, tzinfo=timezone.utc),
        summary="error_rate: 0.18", content='{"values":[[1,"0.02"],[2,"0.18"]]}',
        metadata={
            "metric_name": "error_rate", "value": 0.18, "series_first_value": 0.02,
            "series_sample_count": 2, "series_change": 0.16, "series_direction": "increased",
        },
    )
    updated, changed = _correct_false_negative_metric_series_claim(
        "The error-rate trajectory is unavailable.", [record]
    )
    assert changed
    assert "2 finite samples" in updated
    assert "0.02 to 0.18" in updated
    assert "increased by 0.16" in updated
    assert "[ev-error-rate-series]" in updated


def test_report_does_not_infer_a_metric_trend_from_one_point_or_other_metric():
    record = EvidenceRecord(
        evidence_id="ev-p95", source_type="metric", source="checkout",
        timestamp=datetime(2026, 12, 16, 2, 50, tzinfo=timezone.utc),
        summary="p95: 0.18", content="{}",
        metadata={"metric_name": "p95", "value": 0.18, "series_sample_count": 1},
    )
    text = "The error-rate trajectory is unavailable."
    assert _correct_false_negative_metric_series_claim(text, [record]) == (text, False)


def test_preserves_legitimate_repeated_events_and_deduplicates_exact_re_fetches():
    same_ts = datetime(2026, 12, 16, 2, 48, 10, tzinfo=timezone.utc)
    # Two distinct requests at the exact same timestamp with identical message text
    req_a = _checkout_log(1, ts_sec=10, correlation_id="corr-req-a", request_id="req-a", elapsed_ms=5410.0)
    req_b = _checkout_log(2, ts_sec=10, correlation_id="corr-req-b", request_id="req-b", elapsed_ms=5890.0)
    # Identical timestamp & identifiers (if a connector returns two distinct occurrences or re-fetches)
    call_count = 0

    class MultiQueryConnector:
        def __init__(self, _cfg):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def fetch(self, _start, _end, *, service, query=None, severity=None, correlation_id=None, trace_id=None):
            nonlocal call_count
            call_count += 1
            return [req_a, req_b]

    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="proj-1"),
        incident=IncidentInput(
            incident_id="inc-dedupe",
            project_id="proj-1",
            source="checkout",
            environment="demo",
            first_seen=datetime(2026, 12, 16, 2, 45, tzinfo=timezone.utc),
            last_seen=datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc),
        ),
        grafana_config=GrafanaConfig("http://grafana:3000", "tok-1", service_filter="checkout"),
        allowed_services=("checkout",),
        connector_factory=MultiQueryConnector,
    )

    recs_1, total_1 = provider.query_logs(
        service="checkout",
        start=datetime(2026, 12, 16, 2, 45, tzinfo=timezone.utc),
        end=datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc),
        query=None,
        severity=["warn"],
        limit=20,
        max_content_chars=1000,
    )
    recs_2, total_2 = provider.query_logs(
        service="checkout",
        start=datetime(2026, 12, 16, 2, 45, tzinfo=timezone.utc),
        end=datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc),
        query="reconciliation",
        severity=None,
        limit=20,
        max_content_chars=1000,
    )
    assert total_1 == 2 and total_2 == 2
    # Legitimate repeated requests produce distinct IDs; exact re-fetches share identical IDs
    assert recs_1[0].evidence_id != recs_1[1].evidence_id
    assert {r.evidence_id for r in recs_1} == {r.evidence_id for r in recs_2}
    assert {r.metadata["correlation_id"] for r in recs_1} == {"corr-req-a", "corr-req-b"}


def test_deterministic_evidence_aggregation_and_diversity_selection():
    records: list[EvidenceRecord] = []
    # 18 nearly identical Checkout read timeout warnings
    for i in range(18):
        records.append(
            EvidenceRecord(
                evidence_id=f"ev-co-timeout-{i:02d}",
                source_type="log",
                source="checkout",
                timestamp=datetime(2026, 12, 16, 2, 48, i, tzinfo=timezone.utc),
                summary="payment outcome requires reconciliation",
                content=json.dumps({
                    "level": "warn",
                    "severity": "WARNING",
                    "service_name": "checkout",
                    "environment": "demo",
                    "event_name": "payment.outcome.unknown",
                    "message": "payment outcome requires reconciliation",
                    "error_type": "ReadTimeout",
                    "downstream": "payment",
                    "configured_timeout_ms": 5000.0,
                    "elapsed_ms": 5100.0 + (i * 50.0),
                    "correlation_id": "corr-shared-77" if i == 5 else f"corr-co-{i}",
                    "trace_id": "trace-shared-77" if i == 5 else f"trace-co-{i}",
                }),
                metadata={"environment": "demo"},
            )
        )
    # 2 Checkout reconciliation deferred warnings
    for j in range(2):
        records.append(
            EvidenceRecord(
                evidence_id=f"ev-co-defer-{j:02d}",
                source_type="log",
                source="checkout",
                timestamp=datetime(2026, 12, 16, 2, 49, j, tzinfo=timezone.utc),
                summary="payment reconciliation deferred",
                content=json.dumps({
                    "level": "warn",
                    "severity": "WARNING",
                    "service_name": "checkout",
                    "environment": "demo",
                    "event_name": "payment.reconciliation.deferred",
                    "message": "payment reconciliation deferred",
                    "downstream": "payment",
                    "correlation_id": f"corr-def-{j}",
                }),
                metadata={"environment": "demo"},
            )
        )
    # 1 Payment log sharing corr-shared-77
    records.append(
        EvidenceRecord(
            evidence_id="ev-pay-shared-01",
            source_type="log",
            source="payment",
            timestamp=datetime(2026, 12, 16, 2, 48, 7, tzinfo=timezone.utc),
            summary="payment authorized",
            content=json.dumps({
                "level": "info",
                "severity": "INFO",
                "service_name": "payment",
                "environment": "demo",
                "event_name": "payment.authorization.succeeded",
                "message": "payment authorized",
                "duration_ms": 6510.2,
                "correlation_id": "corr-shared-77",
                "trace_id": "trace-shared-77",
            }),
            metadata={"environment": "demo", "correlation_id": "corr-shared-77", "trace_id": "trace-shared-77"},
        )
    )

    groups = aggregate_evidence_records(records)
    assert len(groups) == 3
    timeout_group = next(g for g in groups if g.get("event_name") == "payment.outcome.unknown")
    assert timeout_group["observed_count"] == 18
    assert timeout_group["first_seen"] == "2026-12-16T02:48:00Z"
    assert timeout_group["last_seen"] == "2026-12-16T02:48:17Z"
    assert timeout_group["numeric_stats"]["elapsed_ms"]["min"] == 5100.0
    assert timeout_group["numeric_stats"]["elapsed_ms"]["max"] == 5950.0
    assert "corr-shared-77" in timeout_group["correlation_ids"]
    assert all(eid.startswith("ev-") for eid in timeout_group["representative_evidence_ids"])

    # Diversity selection caps near-identical records while preserving distinct patterns & shared correlation
    raw_dicts = [r.model_dump(mode="json") for r in records[:20]]
    selected, new_count, dup_count, omitted = select_diverse_records_for_llm(
        raw_dicts,
        seen_llm_ids=set(),
        shared_correlation_ids={"corr-shared-77"},
        max_records=3,
        max_chars=1200,
    )
    assert new_count == 20
    assert dup_count == 0
    assert omitted == 20 - len(selected)
    selected_ids = {rec["evidence_id"] for rec in selected}
    assert "ev-co-timeout-05" in selected_ids  # shared correlation ID prioritized
    assert "ev-co-defer-00" in selected_ids    # distinct diagnostic pattern preserved


def test_parser_separates_reasoning_blocks_and_handles_wrappers():
    wrapped = (
        "<think>Let me analyze the timeout logs first.\n"
        '{"not_a_report": true}\n</think>\n'
        "```json\n"
        + json.dumps({
            "ModelInvestigationOutput": {
                "diagnosis_status": "likely",
                "severity": "medium",
                "disposition": "NEEDS_DEV",
                "confidence": 0.78,
                "summary": "Checkout waited on payment.",
                "root_cause": "Payment authorization latency exceeded checkout read timeout.",
                "observed_facts": ["[ev-1] Checkout timed out."],
                "supporting_evidence_ids": ["ev-1"],
            }
        })
        + "\n```"
    )
    parsed = _parse_model_report(wrapped)
    assert parsed.diagnosis_status == DiagnosisStatus.LIKELY
    assert parsed.supporting_evidence_ids == ["ev-1"]

    with pytest.raises(ValueError):
        _parse_model_report("<think>Thinking...</think> {\"diagnosis_status\": \"likely\", ")


def test_bounded_report_repair_recovers_from_truncated_json_without_rerunning_tools():
    scenario = load_scenario("ecom-checkout-500-01")
    scenario.is_source_unavailable = lambda src: src != "logs"  # type: ignore[method-assign]
    tool_calls_seen: list[str] = []
    orig_query_logs = scenario.query_logs

    def spy_query_logs(**kw):
        tool_calls_seen.append(str(kw.get("service")))
        return orig_query_logs(**kw)

    scenario.query_logs = spy_query_logs  # type: ignore[method-assign]

    class TruncatedThenRepairedNvidiaModel(BaseChatModel):
        calls: int = 0
        captured_prompts: list[str] = []

        @property
        def _llm_type(self) -> str:
            return "fake_nvidia"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.calls += 1
            self.captured_prompts.append(str(messages[-1].content))
            if self.calls == 1:
                msg = AIMessage(
                    content="",
                    tool_calls=[{
                        "id": "tc-1",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                            "query": "ERROR",
                        },
                    }],
                    usage_metadata={"input_tokens": 1800, "output_tokens": 200, "total_tokens": 2000},
                )
            elif self.calls == 2:
                # Truncated JSON starting with '{' (previously skipped by `not content.startswith("{")`!)
                msg = AIMessage(
                    content='{"diagnosis_status":"likely","summary":"Truncated mid-stream',
                    usage_metadata={"input_tokens": 2200, "output_tokens": 648, "total_tokens": 2848, "output_token_details": {"reasoning": 549}},
                    response_metadata={"finish_reason": "length"},
                )
            else:
                msg = AIMessage(
                    content=ModelInvestigationOutput(
                        diagnosis_status=DiagnosisStatus.LIKELY,
                        severity="high",
                        disposition="NEEDS_ONCALL",
                        confidence=0.82,
                        summary="checkout-api timed out acquiring connections from orders-primary.",
                        root_cause="Connection acquisition timeout in checkout-api.",
                        observed_facts=["[ev-log-0106] ConnectionAcquisitionTimeout logged."],
                        supporting_evidence_ids=["ev-log-0106"],
                        recommended_remediation=["Inspect connection pool limits."],
                    ).model_dump_json(),
                    usage_metadata={"input_tokens": 750, "output_tokens": 180, "total_tokens": 930},
                    response_metadata={"finish_reason": "stop"},
                )
            return ChatResult(generations=[ChatGeneration(message=msg)])

    fake_model = TruncatedThenRepairedNvidiaModel()
    events = []
    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-repair-01",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron-3.5-lightning-30b-a3b", api_key="nvapi-test"),
        chat_model=fake_model,
        on_event=events.append,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    # The malformed ordinary handoff is not parsed as a report. The dedicated
    # report call can use retrieved evidence and must pass normal validation.
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert report.root_cause == "Connection acquisition timeout in checkout-api."
    assert report.citations_validated is True
    assert "ev-log-0106" in report.supporting_evidence_ids
    assert fake_model.calls == 3
    assert len(tool_calls_seen) == 1  # Finalization did not rerun tool execution
    assert "EVIDENCE_DIGEST" in fake_model.captured_prompts[2]
    assert not any(event.get("type") == "report_repair" for event in events)
    assert report.metrics.total_tokens == 2000 + 2848 + 930


def test_finalization_reserves_budget_for_repair_within_30k_limit():
    scenario = load_scenario("ecom-checkout-500-01")
    scenario.is_source_unavailable = lambda src: src != "logs"  # type: ignore[method-assign]

    class HighTokenModel(BaseChatModel):
        calls: int = 0
        had_tools_on_call: list[bool] = []

        @property
        def _llm_type(self) -> str:
            return "fake_budget"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.calls += 1
            last_text = str(messages[-1].content)
            self.had_tools_on_call.append("FINALIZE NOW" not in last_text)
            if self.calls == 1:
                msg = AIMessage(
                    content="",
                    tool_calls=[{
                        "id": "tc-1",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-api",
                            "time_range": {"start": "2026-11-14T18:20:00Z", "end": "2026-11-14T18:35:00Z"},
                            "query": "ERROR",
                        },
                    }],
                    # Leaves 3200 tokens (< 2656 + est_input), triggering finalize_without_tools cleanly
                    usage_metadata={"input_tokens": 25000, "output_tokens": 1800, "total_tokens": 26800},
                )
            else:
                msg = AIMessage(
                    content=ModelInvestigationOutput(
                        diagnosis_status=DiagnosisStatus.LIKELY,
                        severity="high",
                        disposition="NEEDS_ONCALL",
                        confidence=0.8,
                        summary="checkout-api connection pool timeout.",
                        root_cause="Pool acquisition timeout.",
                        observed_facts=["[ev-log-0106] ConnectionAcquisitionTimeout."],
                        supporting_evidence_ids=["ev-log-0106"],
                    ).model_dump_json(),
                    usage_metadata={"input_tokens": 1400, "output_tokens": 220, "total_tokens": 1620},
                )
            return ChatResult(generations=[ChatGeneration(message=msg)])

    fake_model = HighTokenModel()
    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-budget-res",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron-3.5-lightning-30b-a3b", api_key="nvapi-test"),
        chat_model=fake_model,
        max_total_tokens=30_000,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.total_tokens <= 30_000
    assert fake_model.had_tools_on_call == [True, False]


def test_parse_model_report_truncated_outer_ignores_inner_remediation_dict():
    from app.serving.agentic_investigator import _parse_model_report

    truncated = (
        '{"diagnosis_status":"likely","severity":"medium","disposition":"OBSERVE",'
        '"confidence":0.6,"summary":"Checkout timeouts occurred.",'
        '"structured_remediation":[{"category":"diagnostic_check","action":"Inspect latency"}]'
    )
    with pytest.raises(ValueError, match="truncated JSON investigation report"):
        _parse_model_report(truncated)


def test_compact_messages_for_llm_finalization_pass4_stubs_tool_messages():
    from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
    from app.serving.agentic_investigator import _compact_messages_for_llm, _estimate_messages_tokens

    huge_record = {
        "evidence_id": "ev-001",
        "timestamp": "2026-12-16T02:47:01Z",
        "data": {"message": "payment upstream timeout " * 40, "correlation_id": "corr-1"},
    }
    tool_payload = json.dumps(
        {
            "call_id": "tc-1",
            "tool_name": "search_logs",
            "status": "ok",
            "output": {
                "count": 20,
                "returned_count": 20,
                "matches_retrieved": 34,
                "records": [huge_record, huge_record],
                "evidence_groups": [{"group_id": "grp-1", "observed_count": 20}],
            },
        }
    )
    msgs = [
        SystemMessage(content="System rules " * 80),
        HumanMessage(content="INITIAL INCIDENT\n\nAVAILABLE TOOLS:\n- search_logs: big doc\n\nTELEMETRY & SCOPE BOUNDARIES:\n- ok"),
        AIMessage(content="", tool_calls=[{"id": "tc-1", "name": "search_logs", "args": {"service": "checkout"}}]),
        ToolMessage(tool_call_id="tc-1", content=tool_payload),
    ]
    compacted = _compact_messages_for_llm(msgs, target_max_tokens=400, tools=None)
    compacted_tool = [m for m in compacted if isinstance(m, ToolMessage)][0]
    parsed = json.loads(compacted_tool.content)
    assert parsed["status"] == "ok"
    assert parsed["output"]["matches_retrieved"] == 34
    assert parsed["output"]["records"] == []
    assert "evidence_groups" not in parsed["output"]
    assert _estimate_messages_tokens(compacted, tools=None) < _estimate_messages_tokens(msgs, tools=None)

