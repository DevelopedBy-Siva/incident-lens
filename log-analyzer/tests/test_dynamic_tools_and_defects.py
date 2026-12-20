"""Regression tests for dynamic tool exposure, context efficiency, and report validation fixes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage

from app.control.models import ProjectIntegration
from app.data.scenarios import load_scenario
from app.serving.agentic_investigator import (
    ACTIVATE_CAPABILITIES_TOOL_NAME,
    _build_compact_capability_catalog,
    _estimate_tool_schemas_tokens,
    run_agentic_investigation,
)
from app.serving.evidence_aggregation import aggregate_evidence_records, compact_evidence_record_for_llm
from app.serving.grafana_mcp_provider import normalize_grafana_response
from app.serving.mcp_guardrails import ToolAuthorizationContext, sanitize_mcp_tools_for_storage
from app.serving.mcp_runtime import MCPSessionPool
from app.serving.report_validator import _replace_unverified_prod_phrases, validate_and_finalize_report
from app.serving.tools import build_investigation_tools
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    IncidentInput,
    ModelInvestigationOutput,
)


def _ai_msg(content: str = "", *, tool_calls: list[dict] | None = None, usage=(300, 80, 380)) -> AIMessage:
    return AIMessage(
        content=content,
        tool_calls=tool_calls or [],
        usage_metadata={"input_tokens": usage[0], "output_tokens": usage[1], "total_tokens": usage[2]},
    )


def _make_dual_mcp_integrations():
    grafana_tools = [
        {"name": "query_loki_logs", "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "logql": {"type": "string"}, "startRfc3339": {"type": "string"}, "endRfc3339": {"type": "string"}}}},
        {"name": "query_prometheus", "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "expr": {"type": "string"}, "startRfc3339": {"type": "string"}, "endRfc3339": {"type": "string"}}}},
        {"name": "search_tempo_traces", "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "query": {"type": "string"}}}},
        {"name": "get_tempo_trace", "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "traceId": {"type": "string"}}}},
        {"name": "alerting_rules_read", "inputSchema": {"type": "object", "properties": {"folderUid": {"type": "string"}}}},
    ]
    supabase_tools = [
        {"name": "list_tables", "inputSchema": {"type": "object", "properties": {"schemas": {"type": "array"}, "verbose": {"type": "boolean"}}}},
        {"name": "execute_sql", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
        {"name": "query_logs", "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}},
        {"name": "get_advisors", "inputSchema": {"type": "object", "properties": {"type": {"type": "string"}}}},
        {"name": "apply_migration", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}}},
    ]
    grafana = ProjectIntegration(
        id="gf-1",
        project_id="proj-1",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={
            "mcp_endpoint": "http://grafana-mcp:8000/mcp",
            "loki_datasource_uid": "loki",
            "prometheus_datasource_uid": "prometheus",
            "tempo_datasource_uid": "tempo",
            "alert_folder_uid": "shopeasy",
            "service_scope": ["checkout", "payment", "inventory"],
            "tools": sanitize_mcp_tools_for_storage(
                "grafana_mcp",
                grafana_tools,
                approved_tool_names=["query_loki_logs", "query_prometheus", "search_tempo_traces", "get_tempo_trace", "alerting_rules_read"],
            ),
            "server_tool_names": [t["name"] for t in grafana_tools],
            "authorized_mcp_tools": ["query_loki_logs", "query_prometheus", "search_tempo_traces", "get_tempo_trace", "alerting_rules_read"],
        },
    )
    supabase = ProjectIntegration(
        id="sb-1",
        project_id="proj-1",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "project_ref": "shopeasy-app-ref",
            "endpoint": "https://mcp.supabase.com/mcp?project_ref=shopeasy-app-ref",
            "allowed_schemas": ["public"],
            "allowed_tables": ["orders", "payments"],
            "tools": sanitize_mcp_tools_for_storage(
                "supabase_mcp",
                supabase_tools,
                approved_tool_names=["list_tables", "execute_sql", "query_logs", "get_advisors"],
            ),
            "server_tool_names": [t["name"] for t in supabase_tools],
            "authorized_mcp_tools": ["list_tables", "execute_sql", "query_logs", "get_advisors"],
        },
    )
    return [grafana, supabase]


def test_dynamic_tool_exposure_reduces_initial_schema_context_and_supports_activation():
    scenario = load_scenario("ecom-inc-01")
    scenario.allowed_services = ("checkout", "payment", "inventory")
    integrations = _make_dual_mcp_integrations()
    auth_ctx = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-1",
        integrations=integrations,
        allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    pool = MCPSessionPool()
    all_tools = build_investigation_tools(
        scenario,
        auth_context=auth_ctx,
        mcp_runtime=pool,
        mcp_integrations=integrations,
    )
    # 12 tools total (5 grafana capabilities + 7 supabase)
    assert len(all_tools) == 12
    full_schema_tokens = _estimate_tool_schemas_tokens(all_tools)

    catalog_text = _build_compact_capability_catalog(all_tools, scenario)
    assert "observability:" in catalog_text
    assert "database:" in catalog_text
    assert "apply_migration" not in catalog_text

    # Scripted run: Turn 1 activates database capability; Turn 2 sees full DB schemas bound; Turn 3 finalizes
    final_report = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="medium",
        disposition="NEEDS_DEV",
        confidence=0.4,
        summary="Checked initial telemetry and activated database capabilities.",
        root_cause=None,
        observed_facts=[],
        supporting_evidence_ids=[],
        recommended_remediation=["Inspect order reconciliation records."],
    ).model_dump_json()

    model = MagicMock()
    bound = MagicMock()
    captured_messages: list[list] = []

    def _invoke(messages, config=None):
        captured_messages.append(messages)
        idx = len(captured_messages)
        if idx == 1:
            return _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-act",
                        "name": ACTIVATE_CAPABILITIES_TOOL_NAME,
                        "args": {"capabilities": ["inspect_schema", "execute_readonly_sql", "apply_migration"], "reason": "Check order state"},
                    }
                ]
            )
        if idx == 2:
            return _ai_msg(final_report)
        return _ai_msg(final_report)

    bound.invoke.side_effect = _invoke
    model.bind_tools.return_value = bound

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-dyn-1",
        settings=LLMSettings(provider="groq", model="openai/gpt-oss-120b", api_key="test"),
        chat_model=model,
        auth_context=auth_ctx,
        mcp_runtime=pool,
        mcp_integrations=integrations,
    )
    assert report.execution_status == ExecutionStatus.COMPLETED
    # activate_capabilities does not burn external tool_call_count
    assert report.metrics.tool_calls == 0

    turn1_bound = model.bind_tools.call_args_list[0][0][0]
    turn2_bound = model.bind_tools.call_args_list[1][0][0]
    turn1_names = [t.name for t in turn1_bound]
    turn2_names = [t.name for t in turn2_bound]

    # Turn 1 exposes authorized observability tools + activate_capabilities, while DB remains on demand.
    assert "search_logs" in turn1_names
    assert "get_metrics" in turn1_names
    assert ACTIVATE_CAPABILITIES_TOOL_NAME in turn1_names
    assert "execute_readonly_sql" not in turn1_names
    assert "get_database_advisors" not in turn1_names
    assert _estimate_tool_schemas_tokens(turn1_bound) < full_schema_tokens * 0.65

    # Turn 2 exposes newly activated authorized DB tools, NEVER prohibited apply_migration
    assert "inspect_schema" in turn2_names
    assert "execute_readonly_sql" in turn2_names
    assert "apply_migration" not in turn2_names

    # Initial prompt uses compact CAPABILITY CATALOG instead of verbose AVAILABLE TOOLS
    initial_human = str(captured_messages[0][1].content)
    assert "CAPABILITY CATALOG:" in initial_human
    assert "AVAILABLE TOOLS:" not in initial_human


def test_evidence_clues_dynamically_expose_and_encourage_database_tools(monkeypatch):
    monkeypatch.setattr("app.serving.mcp_runtime.validate_mcp_endpoint", lambda ep, **_kw: ep)
    scenario = load_scenario("ecom-inc-01")
    scenario.allowed_services = ("checkout", "payment", "inventory")
    integrations = _make_dual_mcp_integrations()
    auth_ctx = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-1",
        integrations=integrations,
        allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )

    reconcile_rec = EvidenceRecord(
        evidence_id="ev-gfm-reconcile-1",
        source_type="log",
        source="checkout",
        timestamp=datetime(2026, 12, 16, 2, 48, 33, tzinfo=timezone.utc),
        summary="payment reconciliation deferred while order is locked",
        content=json.dumps({
            "message": "payment reconciliation deferred while order is locked",
            "payment_status": "awaiting_reconciliation",
            "order_id": "ord-123",
            "trace_id": "0123456789abcdef0123456789abcdef",
            "environment": "demo",
        }),
        metadata={"environment": "demo", "trace_id": "0123456789abcdef0123456789abcdef"},
    )

    class _FakePool(MCPSessionPool):
        def call(self, **_kwargs):
            return {
                "structured_content": [
                    {
                        "timestamp": "2026-12-16T02:48:33Z",
                        "line": reconcile_rec.content,
                        "labels": {"service_name": "checkout", "level": "warn"},
                    }
                ],
                "text_content": [],
                "is_error": False,
                "truncated": False,
                "duration_ms": 5.0,
            }

    pool = _FakePool()
    final_report = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="medium",
        disposition="NEEDS_DEV",
        confidence=0.45,
        summary="Checkout reported awaiting_reconciliation in demo.",
        root_cause=None,
        observed_facts=[f"[{reconcile_rec.evidence_id}] payment reconciliation deferred while order is locked."],
        supporting_evidence_ids=[reconcile_rec.evidence_id],
        recommended_remediation=["Inspect order state in database."],
    ).model_dump_json()

    model = MagicMock()
    bound = MagicMock()
    captured_messages: list[list] = []

    def _invoke(messages, config=None):
        captured_messages.append(messages)
        if len(captured_messages) == 1:
            return _ai_msg(
                tool_calls=[
                    {
                        "id": "tc-logs",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout",
                            "time_range": {"start": "2026-12-16T02:40:00Z", "end": "2026-12-16T02:55:00Z"},
                            "severity": ["warn", "error"],
                        },
                    }
                ]
            )
        return _ai_msg(final_report)

    bound.invoke.side_effect = _invoke
    model.bind_tools.return_value = bound

    run_agentic_investigation(
        scenario,
        investigation_id="inv-db-clues",
        settings=LLMSettings(provider="groq", model="openai/gpt-oss-120b", api_key="test"),
        chat_model=model,
        auth_context=auth_ctx,
        mcp_runtime=pool,
        mcp_integrations=integrations,
    )

    turn2_bound_names = [t.name for t in model.bind_tools.call_args_list[1][0][0]]
    assert "get_traces" in turn2_bound_names
    assert "inspect_schema" in turn2_bound_names
    assert "execute_readonly_sql" in turn2_bound_names
    assert "get_lock_waits" in turn2_bound_names

    # Budget update on turn 2 encourages checking DB state without forcing a call
    turn2_budget_msg = str(captured_messages[1][-1].content)
    assert "database tools" in turn2_budget_msg.lower()


def test_environment_replacement_never_produces_malformed_uction_or_breaks_non_production():
    text1, changed1 = _replace_unverified_prod_phrases(
        "No production-level checkout logs retrieved; validate against production telemetry in the production environment.",
        "demo",
    )
    assert changed1 is True
    assert "uction" not in text1.lower()
    assert "demo-level" in text1
    assert "in demo" in text1
    assert "demo telemetry" in text1

    text2, changed2 = _replace_unverified_prod_phrases(
        "Telemetry is from a non-production environment.",
        "demo",
    )
    assert changed2 is False
    assert text2 == "Telemetry is from a non-production environment."


def test_likely_without_root_cause_downgrades_to_inconclusive_consistently():
    ev = EvidenceRecord(
        evidence_id="ev-gfm-1",
        source_type="log",
        source="checkout",
        summary="payment outcome requires reconciliation",
        content='{"message":"payment outcome requires reconciliation","environment":"demo"}',
        metadata={"environment": "demo"},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-consistent-diag",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-1", source="checkout", environment="unknown"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.72,
            summary="Checkout latency elevated in demo.",
            root_cause=None,
            observed_facts=["[ev-gfm-1] payment outcome requires reconciliation."],
            hypotheses=["Payment timeout may be involved."],
            supporting_evidence_ids=["ev-gfm-1"],
            recommended_remediation=["Inspect payment latency."],
        ),
        retrieved_evidence=[ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=1),
    )
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert "downgraded_missing_root_cause" in report.guardrail_decision.tags


def test_code_level_root_cause_requires_direct_legacy_evidence_citation():
    log = EvidenceRecord(evidence_id="ev-log-code", source_type="log", source="checkout", summary="checkout timeout observed", content="timeout", metadata={})
    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.SUPPORTED, severity="medium", disposition="NEEDS_DEV", confidence=0.8,
        summary="Checkout latency elevated.", root_cause="The implementation in function payment_timeout caused the error.",
        observed_facts=["[ev-log-code] A timeout occurred."], hypotheses=[], supporting_evidence_ids=["ev-log-code"],
        recommended_remediation=["Review the payment timeout behavior."],
    )
    report = validate_and_finalize_report(
        investigation_id="inv-code-citation", workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-code", source="checkout", environment="demo"), candidate=candidate,
        retrieved_evidence=[log], unavailable_signals=[], execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=1, tool_calls=1),
    )
    assert report.root_cause is None
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert "uncited_code_root_cause_demoted" in report.guardrail_decision.tags

    code = EvidenceRecord(evidence_id="ev-legacy-code", source_type="code", source="legacy_code", summary="Historical source excerpt", content="function payment_timeout", metadata={"legacy": True})
    candidate.root_cause = "The implementation in function payment_timeout caused the error [ev-legacy-code]."
    candidate.supporting_evidence_ids = ["ev-log-code", "ev-gh-code"]
    cited_report = validate_and_finalize_report(
        investigation_id="inv-code-citation-2", workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-code", source="checkout", environment="demo"), candidate=candidate,
        retrieved_evidence=[log, code], unavailable_signals=[], execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=1, tool_calls=2),
    )
    assert cited_report.diagnosis_status == DiagnosisStatus.LIKELY
    assert "unconfirmed" in (cited_report.root_cause or "").lower()
    assert any("[ev-legacy-code]" in item for item in cited_report.hypotheses)


def test_metric_name_and_avg_vs_p95_defects_are_corrected():
    records = normalize_grafana_response(
        "get_metrics",
        "query_prometheus",
        {
            "structured_content": [
                {"metric": {}, "values": [[1797389100, "4.80"], [1797389310, "8.46"], [1797389910, "4.75"]]}
            ],
            "text_content": [],
            "is_error": False,
            "truncated": False,
        },
        datasource_uid="prometheus",
        requested_service="checkout",
        request_arguments={"metric": "p95"},
    )
    assert len(records) == 1
    assert records[0].metadata["metric_name"] == "p95"
    assert records[0].metadata["unit"] == "s"
    assert records[0].metadata["series_peak"] == 8.46

    # Even if request_arguments had no metric label and item["metric"] was {}, metric_name must never be {}
    anon_records = normalize_grafana_response(
        "get_metrics",
        "query_prometheus",
        {"structured_content": [{"metric": {}, "values": [[1797389100, "4.80"]]}], "text_content": [], "is_error": False, "truncated": False},
        datasource_uid="prometheus",
        requested_service="checkout",
        request_arguments={},
    )
    assert not isinstance(anon_records[0].metadata["metric_name"], dict)

    compact = compact_evidence_record_for_llm(records[0])
    assert compact["data"]["metric"] == "p95"
    assert compact["data"]["unit"] == "s"
    assert compact["data"]["series_peak"] == 8.46

    log_ev = EvidenceRecord(
        evidence_id="ev-log-avg",
        source_type="log",
        source="checkout",
        summary="payment outcome requires reconciliation",
        content='{"message":"payment outcome requires reconciliation","elapsed_ms":5642.06,"environment":"demo"}',
        metadata={"environment": "demo"},
    )
    agg_logs = aggregate_evidence_records([log_ev])
    assert agg_logs[0].get("numeric_stats_note") == "retrieved_sample_only_not_percentile"

    report = validate_and_finalize_report(
        investigation_id="inv-p95-avg",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-p95", source="checkout"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="medium",
            disposition="NEEDS_DEV",
            confidence=0.5,
            summary="Checkout latency avg 5642.06ms p95 exceeds threshold.",
            root_cause=None,
            observed_facts=["[ev-log-avg] checkout latency avg 5642.06ms p95 observed."],
            supporting_evidence_ids=["ev-log-avg"],
        ),
        retrieved_evidence=[log_ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=1, tool_calls=1),
    )
    assert "metric_percentile_claim_corrected" in report.guardrail_decision.tags
    assert "avg 5642.06ms p95" not in report.summary.lower()
    assert "avg 5642.06ms p95" not in report.observed_facts[0].lower()


def test_model_output_normalizes_dict_observed_facts():
    parsed = ModelInvestigationOutput.model_validate(
        {
            "diagnosis_status": "inconclusive",
            "severity": "medium",
            "disposition": "NEEDS_DEV",
            "confidence": 0.5,
            "summary": "Payment authorization declined.",
            "observed_facts": [
                {"id": "ev-gfm-1", "fact": "payment authorization declined in demo"},
                {"evidence_id": "ev-sbm-2", "statement": "order status remained pending"},
            ],
            "supporting_evidence_ids": ["ev-gfm-1", "ev-sbm-2"],
        }
    )
    assert parsed.observed_facts == [
        "[ev-gfm-1] payment authorization declined in demo",
        "[ev-sbm-2] order status remained pending",
    ]


def test_tool_input_coerces_literal_none_string_filters():
    from app.serving.tools import GetTracesInput, InspectSchemaInput

    assert InspectSchemaInput(table_filter="None").table_filter is None
    assert InspectSchemaInput(table_filter="null").table_filter is None
    assert InspectSchemaInput(table_filter="orders").table_filter == "orders"
    tr = {"start": "2026-12-16T00:00:00Z", "end": "2026-12-16T00:05:00Z"}
    assert GetTracesInput(service="checkout", time_range=tr, trace_id="None").trace_id is None
