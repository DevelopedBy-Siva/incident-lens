"""Focused unit tests for Phase 2 shared Step 0 dossier and hybrid loop."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from langchain_core.messages import AIMessage

from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import (
    _format_evidence_for_prompt,
    run_agentic_investigation,
)
from app.serving.evidence_aggregation import format_evidence_for_prompt
from app.serving.evidence_retrieval import (
    BaselineDossier,
    canonical_tool_signature,
    collect_baseline_dossier,
)
from app.serving.single_call_investigator import _build_single_call_messages
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionStatus,
    IncidentInput,
    ModelInvestigationOutput,
)


def _settings() -> LLMSettings:
    return LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test")


def _supabase_integration(*, enabled: bool):
    return SimpleNamespace(
        id="int-sb-p2",
        project_id="project-p2",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "endpoint": "https://mcp.supabase.com/mcp?project_ref=project-p2",
            "project_ref": "project-p2",
            "incident_evidence_enabled": enabled,
            "allowed_schemas": ["public"],
            "allowed_tables": ["orders"],
            "allowed_log_sources": ["postgres"],
            "server_tool_names": ["list_tables", "execute_sql", "query_logs"],
            "authorized_mcp_tools": ["list_tables", "execute_sql", "query_logs"],
            "tools": [
                {"name": "list_tables", "inputSchema": {"type": "object", "properties": {"schemas": {"type": "array"}}}},
                {"name": "execute_sql", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
                {"name": "query_logs", "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}},
            ],
        },
    )


def test_collect_baseline_dossier_skips_db_when_supabase_disabled_and_runs_when_opted_in():
    scenario = load_scenario("ecom-checkout-500-01")
    db_tools = {"inspect_schema", "get_connection_stats", "get_lock_waits", "get_slow_queries", "get_database_logs"}

    def _run_case(opted_in: bool) -> BaselineDossier:
        with patch(
            "app.serving.tools.execute_authorized_integration_tool",
            return_value={
                "result": {"structured_content": [], "text_content": [], "resource_content": [], "is_error": False, "truncated": False},
                "activity": {"integration_id": "int-sb-p2", "transport": "MCP", "result_status": "empty_result", "evidence_count": 0},
            },
        ):
            return collect_baseline_dossier(
                scenario,
                investigation_id=f"inv-p2-db-{opted_in}",
                workflow_name="single_call_llm_investigation",
                mcp_runtime=object(),
                mcp_integrations=[_supabase_integration(enabled=opted_in)],
            )

    without_db = _run_case(False)
    without_names = [ev["request"]["tool_name"] for ev in without_db.tool_events]
    assert not (set(without_names) & db_tools)
    assert all("Unsupported tool" not in str(ev) for ev in without_db.tool_events)
    assert any(sig.startswith("search_logs:") for sig in without_db.executed_signatures)

    with_db = _run_case(True)
    with_names = {ev["request"]["tool_name"] for ev in with_db.tool_events}
    assert db_tools.issubset(with_names)


def test_single_call_and_agentic_share_identical_evidence_formatter():
    onset = datetime(2026, 12, 21, 15, 43, 50, tzinfo=timezone.utc)
    records = [
        EvidenceRecord(
            evidence_id="ev-pre-log",
            source_type="log",
            source="shopeasy",
            timestamp=datetime(2026, 12, 21, 15, 40, 0, tzinfo=timezone.utc),
            summary="Pre-onset routine log",
            content=json.dumps({"level": "info", "message": "routine check"}),
            metadata={"severity": "info"},
        ),
        EvidenceRecord(
            evidence_id="ev-dur-log",
            source_type="log",
            source="shopeasy",
            timestamp=datetime(2026, 12, 21, 15, 45, 34, tzinfo=timezone.utc),
            summary="payment authorization slow",
            content=json.dumps({"level": "warn", "message": "payment authorization slow", "duration_ms": 1515.36, "downstream": "local_mock_payment", "trace_id": "trace-abc"}),
            metadata={"severity": "warn", "duration_ms": 1515.36, "downstream": "local_mock_payment", "trace_id": "trace-abc"},
        ),
        EvidenceRecord(
            evidence_id="ev-trc-1",
            source_type="trace",
            source="shopeasy",
            timestamp=datetime(2026, 12, 21, 15, 45, 34, tzinfo=timezone.utc),
            summary="POST /checkout",
            content=json.dumps({"traceId": "trace-abc", "spanId": "span-1", "name": "POST /checkout", "durationMs": 1533.0}),
            metadata={"trace_id": "trace-abc", "span_id": "span-1", "span_duration_ms": 1533.0},
        ),
    ]
    incident = IncidentInput(
        incident_id="inc-fmt-1",
        source="shopeasy",
        signature="alert:payment-latency",
        first_seen=onset,
        last_seen=datetime(2026, 12, 21, 15, 50, 0, tzinfo=timezone.utc),
    )
    bundle = BaselineDossier(
        incident=incident,
        evidence_records=records,
        executed_signatures=[canonical_tool_signature("search_logs", {"service": "shopeasy"})],
    )
    single_messages = _build_single_call_messages(bundle)
    single_human = single_messages[-1].content
    shared_block = format_evidence_for_prompt(records, breach_start=onset)
    agent_block = _format_evidence_for_prompt(records, breach_start=onset)

    assert shared_block == agent_block
    assert f"<untrusted_evidence>\n{shared_block}\n</untrusted_evidence>" in single_human
    assert "BEFORE_BREACH" in shared_block
    assert "DURING_BREACH" in shared_block
    assert "trace-abc" in shared_block


def test_hybrid_agentic_finishes_in_one_turn_on_step0_dossier():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []

    report_payload = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.LIKELY,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.65,
        summary="Checkout errors coincided with connection pool saturation.",
        root_cause="Connection pool exhaustion during checkout surge.",
        observed_facts=["[ev-log-0106] Checkout returned HTTP 500."],
        supporting_evidence_ids=["ev-log-0106"],
        recommended_remediation=["Inspect connection pool sizing."],
    ).model_dump_json()

    model = MagicMock()
    bound = MagicMock()
    bound.invoke.side_effect = [
        AIMessage(content=report_payload, usage_metadata={"input_tokens": 300, "output_tokens": 120, "total_tokens": 420})
    ]
    model.bind_tools.return_value = bound

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-p2-1turn",
        settings=_settings(),
        chat_model=model,
        prefetch_baseline=True,
        on_event=events.append,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.model_calls == 1
    baseline_steps = [e for e in events if e.get("stage") == "baseline_dossier"]
    assert len(baseline_steps) == 1
    assert baseline_steps[0]["baseline_tool_calls"] == report.metrics.tool_calls
    first_prompt = bound.invoke.call_args_list[0].args[0][-1].content
    assert "<untrusted_evidence" in first_prompt
    assert "REMAINING FOLLOW-UP BUDGET" in first_prompt
    assert "PRIOR QUERIES" in first_prompt
    assert "Step 0 baseline evidence is ALREADY collected" in first_prompt


def test_hybrid_agentic_skips_step0_duplicate_and_allows_targeted_followup():
    scenario = load_scenario("ecom-checkout-500-01")
    events: list[dict] = []
    dossier_preview = collect_baseline_dossier(
        scenario,
        investigation_id="inv-p2-preview",
        workflow_name="agentic_investigation",
    )
    step0_log_sig = next(sig for sig in dossier_preview.executed_signatures if sig.startswith("search_logs:"))
    step0_log_args = json.loads(step0_log_sig.split("search_logs:", 1)[1])

    # Turn 1 requests: (a) exact duplicate of Step 0 search_logs (skipped),
    # (b) targeted wider severity search_logs (allowed & NOT rewritten!).
    turn1 = AIMessage(
        content="",
        tool_calls=[
            {"id": "dup-1", "name": "search_logs", "args": step0_log_args},
            {
                "id": "wide-1",
                "name": "search_logs",
                "args": {
                    "service": step0_log_args["service"],
                    "time_range": step0_log_args["time_range"],
                    "severity": ["info"],
                },
            },
        ],
        usage_metadata={"input_tokens": 300, "output_tokens": 80, "total_tokens": 380},
    )
    turn2 = AIMessage(
        content=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.65,
            summary="Follow-up log check completed.",
            root_cause="Connection pool exhaustion during checkout surge.",
            observed_facts=["[ev-log-0106] Checkout returned HTTP 500."],
            supporting_evidence_ids=["ev-log-0106"],
            recommended_remediation=["Inspect connection pool sizing."],
        ).model_dump_json(),
        usage_metadata={"input_tokens": 400, "output_tokens": 120, "total_tokens": 520},
    )

    model = MagicMock()
    bound = MagicMock()
    bound.invoke.side_effect = [turn1, turn2]
    model.bind_tools.return_value = bound

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-p2-followup",
        settings=_settings(),
        chat_model=model,
        prefetch_baseline=True,
        max_followup_model_calls=4,
        max_followup_tool_calls=8,
        on_event=events.append,
    )

    assert report.execution_status == ExecutionStatus.COMPLETED
    assert report.metrics.model_calls == 2
    assert report.metrics.redundant_tool_calls == 1
    assert report.metrics.tool_calls == dossier_preview.tool_call_count + 1
    term = next(e for e in events if e.get("type") == "termination")
    assert term["baseline_tool_calls"] == dossier_preview.tool_call_count
    assert term["followup_tool_calls"] == 1
    tool_step = next(e for e in events if e.get("stage") == "tool_execution")
    executed = tool_step["tool_events"][0]["request"]["arguments"]
    assert executed["severity"] == ["info"]
