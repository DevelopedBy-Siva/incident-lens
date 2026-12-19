"""Evidence acquisition, report validation, and multi-source reasoning tests."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from app.control.models import ProjectIntegration
from app.data.scenarios import load_scenario
from app.serving import tools as investigation_tools
from app.serving.agentic_investigator import (
    _compact_messages_for_llm,
    _infer_relevant_capabilities_from_evidence,
    run_agentic_investigation,
)
from app.serving.evidence_aggregation import (
    aggregate_evidence_records,
    build_evidence_digest_for_llm,
    compact_evidence_record_for_llm,
    select_diverse_records_for_llm,
)
from app.serving.grafana_mcp_provider import build_remote_arguments, normalize_grafana_response
from app.serving.investigation_state import update_investigation_plan
from app.serving.mcp_guardrails import ToolAuthorizationContext, sanitize_mcp_tools_for_storage
from app.serving.mcp_runtime import MCPSessionPool
from app.serving.report_validator import validate_and_finalize_report
from app.serving.tools import build_investigation_tools
from app.shared.langsmith import sanitize_sensitive_text
from app.shared.llm import LLMSettings
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    IncidentInput,
    ModelInvestigationOutput,
)

SHA_A = "a" * 40


def test_log_level_ranking_and_finalization_digest_keep_citeable_content():
    incident = IncidentInput(
        incident_id="inc-context-fidelity", project_id="proj-test", source="checkout",
        environment="test", signature="checkout errors", count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc), sample_lines=[],
    )
    error_log = EvidenceRecord(
        evidence_id="ev-log-level-error", source_type="log", source="checkout",
        summary="dependency timeout", content="dependency timeout",
        metadata={"level": "error"},
    )
    info_log = EvidenceRecord(
        evidence_id="ev-log-level-info", source_type="log", source="checkout",
        summary="request completed", content="request completed",
        metadata={"level": "info"},
    )
    plan = update_investigation_plan(
        incident=incident, evidence=[info_log, error_log], tool_query_cache={},
        authorized_tool_names={"search_logs"}, allowed_services=("checkout",),
    )
    assert '"evidence_id":"ev-log-level-error"' in plan["supporting_evidence"][0]

    metric = EvidenceRecord(
        evidence_id="ev-metric-pool-peak", source_type="metric", source="checkout",
        summary="db_pool_utilization_pct peak 100%, latest 100%",
        content="db_pool_utilization_pct peak 100%, latest 100%",
        metadata={"metric": "db_pool_utilization_pct", "value": 100.0, "unit": "%", "series_peak": 100.0},
    )
    metric_baseline = EvidenceRecord(
        evidence_id="ev-metric-pool-baseline", source_type="metric", source="checkout",
        summary="db_pool_utilization_pct=40.0 percent",
        content="db_pool_utilization_pct=40.0 percent",
        metadata={"metric": "db_pool_utilization_pct", "value": 40.0, "unit": "%"},
    )
    digest = build_evidence_digest_for_llm([error_log, metric_baseline, metric], max_groups=6, max_chars=2400)
    digest_ids = set(digest["valid_evidence_ids"])
    evidence_by_id = {row["evidence_id"]: row for row in digest["evidence"]}
    assert digest_ids == set(evidence_by_id)
    assert evidence_by_id["ev-metric-pool-peak"]["data"]["value"] == 100.0
    assert evidence_by_id["ev-metric-pool-peak"]["data"]["trend"] == "40.0..100.0 n=2"


def test_sanitize_sensitive_text_preserves_uuids_and_opaque_ids():
    text = (
        "call-737005d6-44d1-4a8e-9b1c-829103bd0cff7f "
        "ev-gfm-1ea9a123456789012345f3 "
        "trace=8b68257bdf42fe1db40241f0460df5b5 "
        "card=4111-2222-3333-4444"
    )
    cleaned = sanitize_sensitive_text(text)
    assert "call-737005d6-44d1-4a8e-9b1c-829103bd0cff7f" in cleaned
    assert "ev-gfm-1ea9a123456789012345f3" in cleaned
    assert "8b68257bdf42fe1db40241f0460df5b5" in cleaned
    assert "4111-2222-3333-4444" not in cleaned
    assert "[REDACTED_PAN]" in cleaned


def test_grafana_search_logs_includes_trace_and_correlation_ids_and_semantic_metrics():
    loki_schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "logql": {"type": "string"},
            "startRfc3339": {"type": "string"},
            "endRfc3339": {"type": "string"},
            "limit": {"type": "integer"},
        },
        "required": ["datasourceUid", "logql", "startRfc3339", "endRfc3339"],
    }
    loki_args = build_remote_arguments(
        "search_logs",
        "query_loki_logs",
        loki_schema,
        {
            "service": "checkout",
            "trace_id": "8b68257bdf42fe1db40241f0460df5b5",
            "correlation_id": "3474d738-239d-4104-b117-bd3ac7e1103b",
            "time_range": {"start": "2026-12-17T00:51:40Z", "end": "2026-12-17T00:56:21Z"},
        },
        {"loki_datasource_uid": "loki"},
    )
    assert '|= "8b68257bdf42fe1db40241f0460df5b5"' in loki_args["logql"]
    assert '|= "3474d738-239d-4104-b117-bd3ac7e1103b"' in loki_args["logql"]

    prom_schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "expr": {"type": "string"},
            "startTime": {"type": "string"},
            "endTime": {"type": "string"},
            "stepSeconds": {"type": "integer"},
        },
        "required": ["datasourceUid", "expr"],
    }
    err_args = build_remote_arguments(
        "get_metrics",
        "query_prometheus",
        prom_schema,
        {
            "service": "checkout",
            "metric": "error_rate",
            "time_range": {"start": "2026-12-17T00:51:40Z", "end": "2026-12-17T00:56:21Z"},
        },
        {"prometheus_datasource_uid": "prometheus"},
    )
    assert "shopeasy_checkout_requests_total" in err_args["expr"]
    assert 'dependency_error|error' in err_args["expr"]

    catalog_args = build_remote_arguments(
        "get_metrics", "query_prometheus", prom_schema,
        {
            "service": "checkout", "metric": "__available_metrics__",
            "time_range": {"start": "2026-12-17T00:51:40Z", "end": "2026-12-17T00:56:21Z"},
        },
        {"prometheus_datasource_uid": "prometheus"},
    )
    assert catalog_args["expr"] == '{instance="checkout:8001"}'

    records = normalize_grafana_response(
        "get_metrics",
        "query_prometheus",
        {"structured_content": {"data": [{"metric": {}, "values": [[1797389010, "4.7749999999999995"]]}]}},
        datasource_uid="prometheus",
        requested_service="checkout",
        request_arguments={"metric": "p95"},
    )
    assert records[0].summary == "p95: 4.775"
    assert records[0].metadata["value"] == "4.775"


def test_github_directory_listing_discovers_authorized_files_safely(monkeypatch):
    with investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE_LOCK:
        investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE.clear()

    file_schema = {
        "type": "object",
        "properties": {
            "owner": {"type": "string"},
            "repo": {"type": "string"},
            "path": {"type": "string"},
            "ref": {"type": "string"},
            "sha": {"type": "string"},
        },
        "required": ["owner", "repo"],
    }
    commits_schema = {
        "type": "object",
        "properties": {
            "owner": {"type": "string"},
            "repo": {"type": "string"},
            "sha": {"type": "string"},
            "page": {"type": "integer"},
            "perPage": {"type": "integer"},
        },
        "required": ["owner", "repo"],
    }
    tools_cfg = [
        {"name": "get_file_contents", "available": True, "inputSchema": file_schema},
        {"name": "list_commits", "available": True, "inputSchema": commits_schema},
    ]
    integration = SimpleNamespace(
        id="gh-int",
        project_id="proj-1",
        integration_type="github_mcp",
        enabled=True,
        config_json={
            "server_url": "https://api.githubcopilot.com/mcp/x/repos/readonly",
            "repository_owner": "DevelopedBy-Siva",
            "repository_name": "incident-lens",
            "authorized_ref": "v2",
            "authorized_refs": ["v2"],
            "source_directories": ["log-server/shopeasy"],
            "tools": tools_cfg,
            "server_tool_names": ["get_file_contents", "list_commits"],
            "authorized_mcp_tools": ["get_file_contents", "list_commits"],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-1",
        integrations=[integration],
        strict_mcp_intersection=True,
    )
    calls: list[dict] = []

    def fake_execute(_runtime, *, tool_name, capability_name, arguments, **kwargs):
        calls.append({"capability": capability_name, "arguments": dict(arguments)})
        activity = {"result_status": "success", "remote_tool_name": tool_name, "transport": "MCP", "arguments": dict(arguments)}
        if capability_name == "list_commits":
            return {
                "activity": activity,
                "result": {"structured_content": [{"sha": SHA_A, "commit": {"committer": {"date": "2026-12-16T00:00:00Z"}}}]},
            }
        if arguments.get("path") == "log-server/shopeasy":
            return {
                "activity": activity,
                "result": {
                    "structured_content": [
                        {"path": "log-server/shopeasy/checkout.py", "name": "checkout.py", "type": "file"},
                        {"path": "log-server/shopeasy/payment.py", "name": "payment.py", "type": "file"},
                        {"path": "log-server/shopeasy/leak_link", "name": "leak_link", "type": "symlink"},
                        {"path": "demo-controller/main.py", "name": "main.py", "type": "file"},
                    ]
                },
            }
        raise AssertionError(f"Unexpected path: {arguments}")

    monkeypatch.setattr(investigation_tools, "execute_authorized_integration_tool", fake_execute)
    scenario = SimpleNamespace(scenario_id="test", allowed_services=(), is_source_unavailable=lambda _s: True)
    built = {
        t.name: t
        for t in build_investigation_tools(
            scenario,
            investigation_id="inv-gh-dir",
            auth_context=auth,
            mcp_runtime=object(),
            mcp_integrations=[integration],
        )
    }
    assert "search_code" not in built
    res = built["get_file_contents"].invoke({"path": "log-server/shopeasy", "ref": "v2"})
    assert res["status"] == "ok"
    rec = res["output"]["records"][0]
    assert rec["metadata"]["observation_kind"] == "directory_listing"
    assert "log-server/shopeasy/checkout.py" in rec["content"]
    assert "log-server/shopeasy/payment.py" in rec["content"]
    assert "leak_link" not in rec["content"]
    assert "demo-controller" not in rec["content"]
    assert calls[1]["arguments"]["sha"] == SHA_A


def test_evidence_aggregation_prioritizes_errors_over_routine_http_logs_and_preserves_code_excerpts():
    http_ok = [
        EvidenceRecord(
            evidence_id=f"ev-info-{i}",
            source_type="log",
            source="checkout",
            summary="HTTP request completed",
            content=json.dumps({"level": "info", "event_name": "http.request.completed", "status_code": 200}),
            metadata={"severity": "INFO", "event_name": "http.request.completed"},
        )
        for i in range(8)
    ]
    err_rec = EvidenceRecord(
        evidence_id="ev-err-1",
        source_type="log",
        source="checkout",
        summary="payment reconciliation deferred while order is locked",
        content=json.dumps(
            {
                "level": "warn",
                "event_name": "payment.reconciliation.deferred",
                "error_type": "OperationalError",
                "error_code": "55P03",
                "order_id": "ord-999",
            }
        ),
        metadata={"severity": "WARNING", "event_name": "payment.reconciliation.deferred", "error_code": "55P03"},
    )
    groups = aggregate_evidence_records([*http_ok, err_rec], max_groups=5)
    assert groups[0]["event_name"] == "payment.reconciliation.deferred"

    selected, _, _, _ = select_diverse_records_for_llm(
        [r.model_dump(mode="json") for r in [*http_ok, err_rec]],
        seen_llm_ids=set(),
        max_records=2,
    )
    assert selected[0]["evidence_id"] == "ev-err-1"

    code_rec = EvidenceRecord(
        evidence_id="ev-code-1",
        source_type="code",
        source="github_mcp",
        summary="Source excerpt from checkout.py",
        content="\n".join(f"{i}: def fn_{i}(): pass" for i in range(1, 50)),
        metadata={"provider": "github_mcp", "line_numbers_included": True},
    )
    compact_code = compact_evidence_record_for_llm(code_rec)
    assert len(compact_code["content"]) > 600


def test_investigation_plan_tracks_leads_and_survives_compaction():
    inc = IncidentInput(
        incident_id="inc-1",
        project_id="proj-1",
        source="checkout",
        environment="demo",
        signature="alert:ShopEasy checkout error rate elevated",
        sample_lines=["Checkout failures exceed 5% of requests"],
    )
    ev = EvidenceRecord(
        evidence_id="ev-log-1",
        source_type="log",
        source="checkout",
        summary="payment reconciliation deferred while order is locked",
        content=json.dumps(
            {
                "event_name": "payment.reconciliation.deferred",
                "error_type": "OperationalError",
                "error_code": "55P03",
                "order_id": "ord-abc-123",
                "trace_id": "8b68257bdf42fe1db40241f0460df5b5",
                "correlation_id": "3474d738-239d-4104-b117-bd3ac7e1103b",
                "downstream": "payment",
            }
        ),
        metadata={"trace_id": "8b68257bdf42fe1db40241f0460df5b5", "error_code": "55P03"},
    )
    plan = update_investigation_plan(
        incident=inc,
        evidence=[ev],
        tool_query_cache={
            "search_logs:inv": {
                "tool_name": "search_logs",
                "norm_args": {"service": "inventory"},
                "status": "empty",
                "matches_retrieved": 0,
            }
        },
        authorized_tool_names={"search_logs", "get_metrics", "get_traces", "execute_readonly_sql", "get_file_contents"},
        allowed_services=("checkout", "payment", "inventory"),
        github_source_dirs=("log-server/shopeasy",),
        supabase_allowed_tables=("orders", "payments"),
    )
    assert "ord-abc-123" in plan["correlation_ids"]["order_ids"]
    assert "8b68257bdf42fe1db40241f0460df5b5" in plan["correlation_ids"]["trace_ids"]
    assert any("empty(0,authorized)" in a for a in plan["completed_actions"])
    assert any("get_traces" in q for q in plan["unresolved_questions"])
    assert any("execute_readonly_sql" in q for q in plan["unresolved_questions"])
    assert any("get_file_contents" in q for q in plan["unresolved_questions"])

    inferred, db_clues = _infer_relevant_capabilities_from_evidence(
        [ev],
        authorized_names={"search_logs", "get_metrics", "get_traces", "execute_readonly_sql", "inspect_schema", "get_lock_waits", "get_file_contents", "get_database_advisors"},
        unavailable_names=set(),
        current_active=["search_logs", "get_metrics"],
        incident=inc,
    )
    assert db_clues is True
    assert "get_traces" in inferred
    assert "execute_readonly_sql" in inferred
    assert "get_file_contents" in inferred
    assert "get_database_advisors" not in inferred

    # Even after compacting older ToolMessages, latest BUDGET UPDATE preserves INVESTIGATION_STATE & IDs
    msgs = [
        SystemMessage(content="sys"),
        HumanMessage(content="init"),
        AIMessage(content="", tool_calls=[{"id": "c1", "name": "search_logs", "args": {}}]),
        ToolMessage(tool_call_id="c1", content=json.dumps({"status": "ok", "output": {"records": [{"evidence_id": "ev-1", "data": {"message": "x" * 300}}]}})),
        HumanMessage(content=f"BUDGET UPDATE: remaining_model_calls=6.\nINVESTIGATION_STATE: {json.dumps(plan)}"),
    ]
    compacted = _compact_messages_for_llm(msgs, target_max_tokens=220)
    latest_budget = [m for m in compacted if isinstance(m, HumanMessage) and str(m.content).startswith("BUDGET UPDATE:")][-1]
    assert "ord-abc-123" in latest_budget.content
    assert "8b68257bdf42fe1db40241f0460df5b5" in latest_budget.content


def test_report_validator_corrects_empty_vs_unauthorized_confidence_floats_and_provenance():
    log_ev = EvidenceRecord(
        evidence_id="ev-gfm-log1",
        source_type="log",
        source="checkout",
        summary="payment dependency failed",
        content='{"message":"payment dependency failed","environment":"demo"}',
        metadata={"environment": "demo"},
    )
    db_ev = EvidenceRecord(
        evidence_id="ev-sbm-db1",
        source_type="db_record",
        source="supabase:public.orders",
        summary="public.orders (current status=awaiting_reconciliation)",
        content='{"observation_kind":"current_database_state","table":"orders","row":{"status":"awaiting_reconciliation"}}',
        metadata={"provider": "supabase-mcp", "observation_kind": "current_database_state"},
    )
    dir_ev = EvidenceRecord(
        evidence_id="ev-gh-dir",
        source_type="code",
        source="github_mcp",
        summary="Authorized source directory listing",
        content="file log-server/shopeasy/checkout.py",
        metadata={"provider": "github_mcp", "observation_kind": "directory_listing"},
    )

    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="medium",
        disposition="NEEDS_DEV",
        confidence=0.72,
        summary="Checkout p95 reached 4.7749999999999995s; payment failure observed.",
        root_cause=None,
        observed_facts=[
            "[ev-gfm-log1] payment dependency failed at 2026-12-17T00:51:43Z",
            "[ev-gfm-log1] payment dependency failed at 2026-12-17T00:51:47Z",
        ],
        hypotheses=["Transient payment issue"],
        uncertainties=["inventory service telemetry outside authorized scope"],
        supporting_evidence_ids=["ev-gfm-log1", "ev-sbm-db1", "ev-gh-dir"],
        recommended_remediation=["Inspect payment retries."],
    )
    report = validate_and_finalize_report(
        investigation_id="inv-val-p7",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-p7", source="checkout", environment="unknown"),
        candidate=candidate,
        retrieved_evidence=[log_ev, db_ev, dir_ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=4, tool_calls=3),
        allowed_services=("checkout", "payment", "inventory"),
        queried_services=("checkout", "inventory"),
    )
    assert report.confidence == 0.50
    assert "confidence_aligned_with_diagnosis" in report.guardrail_decision.tags
    assert "false_unauthorized_claim_corrected" in report.guardrail_decision.tags
    assert "4.775" in report.summary and "4.7749999999999995" not in report.summary
    assert len(report.observed_facts) == 1
    assert any("0 matching records" in u for u in report.uncertainties)
    assert any("query time" in u.lower() for u in report.uncertainties)
    assert any("deployed revision" in u.lower() for u in report.uncertainties)

    # Directory listing alone must not validate a code-level root_cause
    code_claim_candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.SUPPORTED,
        severity="medium",
        disposition="NEEDS_DEV",
        confidence=0.85,
        summary="Checkout issue observed.",
        root_cause="The implementation in checkout.py:148 caused the failure [ev-gh-dir].",
        observed_facts=["[ev-gfm-log1] payment dependency failed."],
        supporting_evidence_ids=["ev-gfm-log1", "ev-gh-dir"],
        recommended_remediation=["Review checkout."],
    )
    demoted = validate_and_finalize_report(
        investigation_id="inv-val-dir-only",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-p7", source="checkout", environment="demo"),
        candidate=code_claim_candidate,
        retrieved_evidence=[log_ev, dir_ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=2),
    )
    assert demoted.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert demoted.root_cause is None
    assert demoted.confidence <= 0.50
    assert "uncited_code_root_cause_demoted" in demoted.guardrail_decision.tags


def test_report_validator_does_not_promote_current_database_rows_when_runtime_queries_fail():
    current_row = EvidenceRecord(
        evidence_id="ev-sbm-current-order",
        source_type="db_record",
        source="supabase:public.orders",
        summary="orders status=paid",
        content='{"observation_kind":"current_database_state","row":{"status":"paid"}}',
        metadata={"provider": "supabase-mcp", "observation_kind": "current_database_state"},
    )
    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.LIKELY,
        severity="medium",
        disposition="NEEDS_DEV",
        confidence=0.72,
        summary="Current order rows suggest a processing artifact.",
        root_cause="The incident was likely a batch processing artifact.",
        observed_facts=["[ev-sbm-current-order] An order currently has status paid."],
        supporting_evidence_ids=["ev-sbm-current-order"],
        recommended_remediation=["Inspect the transaction history."],
    )
    report = validate_and_finalize_report(
        investigation_id="inv-current-db-only",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-db-only", source="checkout", environment="demo"),
        candidate=candidate,
        retrieved_evidence=[current_row],
        unavailable_signals=["search_logs execution failed; this source returned no usable result."],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=2),
    )
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert report.confidence <= 0.50
    assert "database_state_not_substituted_for_incident_cause" in report.guardrail_decision.tags
    assert any("runtime telemetry is unavailable" in item.lower() for item in report.uncertainties)


def test_report_keeps_sql_execution_failure_distinct_from_source_unavailability_and_uses_generic_impact():
    runtime = EvidenceRecord(
        evidence_id="ev-rate-error",
        source_type="log",
        source="api-gateway",
        summary="HTTP 500 error rate increased on api-gateway",
        content='{"message":"HTTP 500 error rate increased","error_code":"HTTP_500"}',
        metadata={"error_code": "HTTP_500"},
    )
    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.LIKELY,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.8,
        summary="An unobserved database queue caused checkout latency.",
        root_cause="A hidden database queue caused the incident.",
        observed_facts=["[ev-rate-error] HTTP 500 error rate increased."],
        supporting_evidence_ids=["ev-rate-error"],
        recommended_remediation=["Inspect the failing request path."],
    )
    report = validate_and_finalize_report(
        investigation_id="inv-sql-error-report",
        workflow_name="agentic_investigation",
        incident=IncidentInput(
            incident_id="inc-api-error-rate",
            source="api-gateway",
            environment="development",
            signature="alert:api-gateway elevated HTTP error rate",
        ),
        candidate=candidate,
        retrieved_evidence=[runtime],
        unavailable_signals=[],
        tool_failures=["execute_readonly_sql: PostgreSQL undefined_column (SQLSTATE 42703)"],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=4, tool_calls=3),
    )
    assert any("Diagnostic query failed" in item and "not establish that its source is unavailable" in item for item in report.uncertainties)
    assert not any("Telemetry unavailable: execute_readonly_sql" in item for item in report.uncertainties)
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert "checkout" not in report.summary.lower()
    assert "latency" not in report.summary.lower()


def test_report_adds_citation_for_omitted_downstream_error_span_without_asserting_cause():
    checkout_log = EvidenceRecord(
        evidence_id="ev-checkout-log",
        source_type="log",
        source="checkout",
        summary="Checkout request failed with HTTP 500",
        content='{"message":"request failed","error_code":"HTTP_500"}',
        metadata={"error_code": "HTTP_500"},
    )
    payment_span = EvidenceRecord(
        evidence_id="ev-payment-span",
        source_type="trace",
        source="payment",
        summary="Payment span returned HTTP 503",
        content='{"span_name":"authorize","error_code":"HTTP_503","downstream":"payment"}',
        metadata={"error_code": "HTTP_503", "downstream": "payment"},
    )
    candidate = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.45,
        summary="The available evidence confirms errors but not their initiating cause.",
        root_cause=None,
        observed_facts=["[ev-checkout-log] Checkout request failed with HTTP 500."],
        supporting_evidence_ids=["ev-checkout-log"],
        recommended_remediation=["Continue tracing the request path."],
    )
    report = validate_and_finalize_report(
        investigation_id="inv-cite-payment-span",
        workflow_name="agentic_investigation",
        incident=IncidentInput(
            incident_id="inc-cross-service-errors",
            source="checkout",
            environment="development",
            signature="elevated HTTP error rate",
        ),
        candidate=candidate,
        retrieved_evidence=[checkout_log, payment_span],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=2),
    )
    assert any("[ev-payment-span]" in fact for fact in report.observed_facts)
    assert "ev-payment-span" in report.supporting_evidence_ids
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert "material_runtime_evidence_citation_added" in report.guardrail_decision.tags


def test_schema_columns_over_12_survive_sanitization_and_compaction():
    from app.serving.agentic_investigator import _compact_tool_message_content
    from app.serving.investigation_state import format_investigation_plan_for_llm
    from app.serving.supabase_mcp_provider import normalize_supabase_response

    cols = [{"name": f"col_{i:02d}", "type": "character varying" if i % 2 else "integer"} for i in range(16)]
    records, _ = normalize_supabase_response(
        "inspect_schema",
        "list_tables",
        {
            "structured_content": [
                {"schema": "public", "name": "ledger_entries", "columns": cols},
            ],
            "text_content": [],
            "is_error": False,
            "truncated": False,
        },
        integration_config={"project_ref": "app-ref", "allowed_schemas": ["public"], "allowed_tables": ["ledger_entries"]},
    )
    assert len(records) == 1
    assert len(records[0].metadata["column_definitions"]) == 16
    assert "col_15" in json.loads(records[0].content)["column_definitions"][15]["name"]

    # Tight Pass 2/3 compaction retains compact column list instead of dropping schema columns
    raw_tool_msg = json.dumps(
        {
            "call_id": "call-schema-1",
            "tool_name": "inspect_schema",
            "success": True,
            "status": "ok",
            "output": {
                "records": [
                    {
                        "evidence_id": records[0].evidence_id,
                        "data": {
                            "observation_kind": "schema_metadata",
                            "schema": "public",
                            "table": "ledger_entries",
                            "column_definitions": records[0].metadata["column_definitions"],
                        },
                    }
                ]
            },
        }
    )
    compacted_json = json.loads(_compact_tool_message_content(raw_tool_msg, max_records=1, max_chars_per_rec=140))
    compacted_data = compacted_json["output"]["records"][0]["data"]
    assert compacted_data["table"] == "ledger_entries"
    assert "col_00:int4" in compacted_data["columns"]
    assert "col_01:varchar" in compacted_data["columns"]
    assert "col_15:varchar" in compacted_data["columns"]

    # INVESTIGATION_STATE retains discovered_schemas across Pass 3 stubbing
    inc = IncidentInput(incident_id="inc-schema", project_id="proj-1", source="billing", environment="demo")
    plan = update_investigation_plan(
        incident=inc,
        evidence=records,
        tool_query_cache={"inspect_schema": {"tool_name": "inspect_schema", "norm_args": {}, "status": "ok", "matches_retrieved": 1}},
        authorized_tool_names={"inspect_schema", "execute_readonly_sql"},
        allowed_services=("billing",),
        supabase_allowed_tables=("ledger_entries",),
    )
    assert "public.ledger_entries" in plan["discovered_schemas"]
    assert "col_15:varchar" in plan["discovered_schemas"]["public.ledger_entries"]
    formatted = format_investigation_plan_for_llm(plan)
    assert "discovered_schemas" in formatted
    assert "col_15:varchar" in formatted


def test_sql_42703_inlines_known_schema_and_duplicate_inspect_schema_resurfaces_columns(monkeypatch):
    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.outputs import ChatGeneration, ChatResult

    sb_integration = ProjectIntegration(
        id="int-sb-loop",
        project_id="proj-loop",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "project_ref": "app-ref",
            "endpoint": "https://mcp.supabase.com/mcp?project_ref=app-ref&read_only=true&features=database,debugging",
            "allowed_schemas": ["public"],
            "allowed_tables": ["ledger_entries"],
            "server_tool_names": ["list_tables", "execute_sql"],
            "authorized_mcp_tools": ["list_tables", "execute_sql"],
            "tools": [
                {"name": "list_tables", "available": True, "inputSchema": {"type": "object", "properties": {"schemas": {"type": "array"}}}},
                {"name": "execute_sql", "available": True, "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
            ],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-loop",
        integrations=[sb_integration],
        allowed_services=("billing",),
        strict_mcp_intersection=True,
    )

    def fake_execute(_runtime, *, tool_name, capability_name, arguments, **kwargs):
        activity = {"result_status": "success", "remote_tool_name": tool_name, "transport": "MCP", "arguments": dict(arguments)}
        if capability_name == "inspect_schema":
            return {
                "activity": activity,
                "result": {
                    "structured_content": [
                        {
                            "schema": "public",
                            "name": "ledger_entries",
                            "columns": [
                                {"name": "entry_id", "type": "character varying"},
                                {"name": "entry_state", "type": "character varying"},
                                {"name": "recorded_at", "type": "timestamp with time zone"},
                            ],
                        }
                    ],
                    "text_content": [],
                    "is_error": False,
                    "truncated": False,
                },
            }
        sql = str(arguments.get("query") or "")
        if "missing_col" in sql:
            return {
                "activity": {
                    **activity,
                    "result_status": "remote_tool_error",
                    "error": 'PostgreSQL error 42703: column "missing_col" does not exist',
                },
                "result": {"is_error": True, "text_content": ['column "missing_col" does not exist']},
            }
        return {
            "activity": activity,
            "result": {
                "structured_content": [
                    {"entry_id": "le-1", "entry_state": "deferred", "recorded_at": "2026-12-16T10:00:00Z"}
                ],
                "text_content": [],
                "is_error": False,
                "truncated": False,
            },
        }

    monkeypatch.setattr(investigation_tools, "execute_authorized_integration_tool", fake_execute)

    observed_prompts: list[list] = []

    class LoopRecoveryModel(BaseChatModel):
        calls: int = 0
        last_ev_id: str = ""

        @property
        def _llm_type(self) -> str:
            return "fake_loop_recovery"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.calls += 1
            observed_prompts.append(list(messages))
            if self.calls == 1:
                msg = AIMessage(
                    content="",
                    tool_calls=[{"id": "tc-1", "name": "inspect_schema", "args": {"table_filter": "ledger_entries"}}],
                    usage_metadata={"input_tokens": 1000, "output_tokens": 50, "total_tokens": 1050},
                )
            elif self.calls == 2:
                msg = AIMessage(
                    content="",
                    tool_calls=[{"id": "tc-2", "name": "execute_readonly_sql", "args": {"sql": "SELECT missing_col FROM public.ledger_entries LIMIT 5"}}],
                    usage_metadata={"input_tokens": 1200, "output_tokens": 60, "total_tokens": 1260},
                )
            elif self.calls == 3:
                # Model mistakenly repeats inspect_schema; skip must resurface cached columns
                msg = AIMessage(
                    content="",
                    tool_calls=[{"id": "tc-3", "name": "inspect_schema", "args": {"table_filter": "ledger_entries"}}],
                    usage_metadata={"input_tokens": 1300, "output_tokens": 50, "total_tokens": 1350},
                )
            elif self.calls == 4:
                msg = AIMessage(
                    content="",
                    tool_calls=[{"id": "tc-4", "name": "execute_readonly_sql", "args": {"sql": "SELECT entry_id, entry_state, recorded_at FROM public.ledger_entries LIMIT 5"}}],
                    usage_metadata={"input_tokens": 1400, "output_tokens": 60, "total_tokens": 1460},
                )
            else:
                # Grab the SQL evidence ID from the preceding tool message
                sql_msgs = [m for m in messages if isinstance(m, ToolMessage) and "entry_state" in str(m.content)]
                if sql_msgs:
                    self.last_ev_id = json.loads(sql_msgs[-1].content)["output"]["records"][0]["evidence_id"]
                ev_id = self.last_ev_id
                msg = AIMessage(
                    content=ModelInvestigationOutput(
                        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
                        severity="medium",
                        disposition="NEEDS_DEV",
                        confidence=0.45,
                        summary="Ledger entry le-1 observed in deferred state.",
                        observed_facts=[f"[{ev_id}] Ledger entry le-1 has entry_state deferred."],
                        supporting_evidence_ids=[ev_id],
                        recommended_remediation=["Inspect ledger reconciliation."],
                    ).model_dump_json(),
                    usage_metadata={"input_tokens": 1200, "output_tokens": 120, "total_tokens": 1320},
                )
            return ChatResult(generations=[ChatGeneration(message=msg)])

    scenario = SimpleNamespace(
        scenario_id="sc-loop",
        allowed_services=("billing",),
        is_source_unavailable=lambda _s: True,
        get_initial_incident=lambda: IncidentInput(
            incident_id="inc-loop",
            project_id="proj-loop",
            source="billing",
            environment="demo",
            signature="alert:database reconciliation error",
            sample_lines=["Database order reconciliation failed"],
        ),
    )
    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-loop-rec",
        settings=LLMSettings(provider="openai", model="gpt-4o-mini", api_key="sk-test"),
        chat_model=LoopRecoveryModel(),
        auth_context=auth,
        mcp_runtime=object(),
        mcp_integrations=[sb_integration],
    )
    assert report.execution_status == ExecutionStatus.COMPLETED, report.error_message
    assert report.metrics.redundant_tool_calls == 1
    assert report.metrics.failed_tool_calls == 1

    # Turn 3 prompt sees 42703 tool response with inlined columns and "Do NOT re-call inspect_schema"
    turn3_tools = [m for m in observed_prompts[2] if isinstance(m, ToolMessage)]
    sql_42703_payload = json.loads(turn3_tools[-1].content)
    assert "Do NOT re-call inspect_schema" in sql_42703_payload["error"]
    assert "entry_state:varchar" in sql_42703_payload["error"]

    # Turn 4 prompt sees skipped duplicate inspect_schema WITH resurfaced columns (not empty)
    turn4_tools = [m for m in observed_prompts[3] if isinstance(m, ToolMessage)]
    dup_payload = json.loads(turn4_tools[-1].content)
    assert dup_payload["duplicate_skipped"] is True
    assert "entry_state:varchar" in dup_payload["message"]
    assert dup_payload["output"]["count"] == 1
    assert "entry_state:varchar" in dup_payload["output"]["records"][0]["data"]["columns"]


def test_token_calibration_and_batched_multisource_flow_stay_within_30k_budget(monkeypatch):
    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.outputs import ChatGeneration, ChatResult
    from app.serving.agentic_investigator import _estimate_messages_tokens

    with investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE_LOCK:
        investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE.clear()

    gf_integration = ProjectIntegration(
        id="int-gf-ms",
        project_id="proj-ms",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={
            "mcp_endpoint": "https://mcp.example.test/grafana",
            "loki_datasource_uid": "loki",
            "prometheus_datasource_uid": "prometheus",
            "tempo_datasource_uid": "tempo",
            "server_tool_names": ["query_loki_logs", "query_prometheus", "search_tempo_traces"],
            "authorized_mcp_tools": ["query_loki_logs", "query_prometheus", "search_tempo_traces"],
            "tools": [
                {"name": "query_loki_logs", "available": True, "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "logql": {"type": "string"}, "startRfc3339": {"type": "string"}, "endRfc3339": {"type": "string"}}}},
                {"name": "query_prometheus", "available": True, "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "expr": {"type": "string"}, "startTime": {"type": "string"}, "endTime": {"type": "string"}}}},
                {"name": "search_tempo_traces", "available": True, "inputSchema": {"type": "object", "properties": {"datasourceUid": {"type": "string"}, "q": {"type": "string"}, "start": {"type": "integer"}, "end": {"type": "integer"}}}},
            ],
        },
    )
    sb_integration = ProjectIntegration(
        id="int-sb-ms",
        project_id="proj-ms",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "project_ref": "app-ref",
            "endpoint": "https://mcp.supabase.com/mcp?project_ref=app-ref&read_only=true&features=database,debugging",
            "allowed_schemas": ["public"],
            "allowed_tables": ["orders"],
            "server_tool_names": ["list_tables", "execute_sql"],
            "authorized_mcp_tools": ["list_tables", "execute_sql"],
            "tools": [
                {"name": "list_tables", "available": True, "inputSchema": {"type": "object", "properties": {"schemas": {"type": "array"}}}},
                {"name": "execute_sql", "available": True, "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
            ],
        },
    )
    gh_integration = ProjectIntegration(
        id="int-gh-ms",
        project_id="proj-ms",
        integration_type="github_mcp",
        enabled=True,
        config_json={
            "server_url": "https://api.githubcopilot.com/mcp/x/repos/readonly",
            "repository_owner": "acme",
            "repository_name": "app",
            "authorized_ref": "main",
            "authorized_refs": ["main"],
            "source_directories": ["src"],
            "server_tool_names": ["get_file_contents", "list_commits"],
            "authorized_mcp_tools": ["get_file_contents", "list_commits"],
            "tools": [
                {"name": "get_file_contents", "available": True, "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}, "path": {"type": "string"}, "ref": {"type": "string"}, "sha": {"type": "string"}}, "required": ["owner", "repo"]}},
                {"name": "list_commits", "available": True, "inputSchema": {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}, "sha": {"type": "string"}, "page": {"type": "integer"}, "perPage": {"type": "integer"}}, "required": ["owner", "repo"]}},
            ],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-ms",
        integrations=[gf_integration, sb_integration, gh_integration],
        allowed_services=("checkout", "payment"),
        strict_mcp_intersection=True,
    )

    def fake_exec(_runtime, *, tool_name, capability_name, arguments, **kwargs):
        act = {"result_status": "success", "remote_tool_name": tool_name, "transport": "MCP", "arguments": dict(arguments)}
        if capability_name == "search_logs":
            return {
                "activity": act,
                "result": {
                    "structured_content": [
                        {
                            "timestamp": "2026-12-16T10:00:00Z",
                            "line": json.dumps({
                                "level": "error",
                                "service_name": "checkout",
                                "event_name": "payment.outcome.unknown",
                                "error_type": "ReadTimeout",
                                "order_id": "ord-501",
                                "trace_id": "a" * 32,
                                "message": "payment outcome requires reconciliation " + ("x" * 200),
                            }),
                        }
                    ]
                },
            }
        if capability_name == "get_metrics":
            return {"activity": act, "result": {"structured_content": {"data": [{"metric": {}, "values": [[1797389000, "0.02"], [1797389060, "0.24"]]}]}}}
        if capability_name == "get_traces":
            return {"activity": act, "result": {"structured_content": {"traces": [{"traceID": "a" * 32, "rootServiceName": "checkout", "durationMs": 5200}]}}}
        if capability_name == "inspect_schema":
            return {"activity": act, "result": {"structured_content": [{"schema": "public", "name": "orders", "columns": [{"name": "id", "type": "varchar"}, {"name": "status", "type": "varchar"}]}]}}
        if capability_name == "execute_readonly_sql":
            return {"activity": act, "result": {"structured_content": [{"id": "ord-501", "status": "awaiting_reconciliation", "created_at": "2026-12-16T10:00:00Z"}]}}
        if capability_name == "list_commits":
            return {"activity": act, "result": {"structured_content": [{"sha": SHA_A, "commit": {"committer": {"date": "2026-12-16T00:00:00Z"}}}]}}
        if capability_name == "get_file_contents":
            if arguments.get("path") == "src":
                return {"activity": act, "result": {"structured_content": [{"path": "src/checkout.py", "name": "checkout.py", "type": "file"}]}}
            return {
                "activity": act,
                "result": {
                    "structured_content": [
                        {
                            "type": "resource",
                            "resource": {
                                "uri": f"repo://acme/app/sha/{SHA_A}/contents/src/checkout.py",
                                "text": "1: def charge():\n2:     raise TimeoutError('payment timeout')\n",
                            },
                        }
                    ]
                },
            }
        raise AssertionError(f"Unexpected tool {capability_name}")

    monkeypatch.setattr(investigation_tools, "execute_authorized_integration_tool", fake_exec)

    turn_inputs: list[tuple[list, list[str]]] = []

    class BatchedCalibratedModel(BaseChatModel):
        calls: int = 0
        bound_names: list[str] = []

        @property
        def _llm_type(self) -> str:
            return "fake_calibrated_batch"

        def bind_tools(self, tools, **kwargs):
            clone = BatchedCalibratedModel(calls=self.calls, bound_names=[t.name for t in tools])
            clone._parent = self
            return clone

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            parent = getattr(self, "_parent", self)
            parent.calls += 1
            call_no = parent.calls
            turn_inputs.append((list(messages), list(self.bound_names)))
            est_in = _estimate_messages_tokens(messages)
            # Simulate a provider reporting 2.0x input tokens relative to raw estimate
            provider_in = est_in * 2
            tr = {"start": "2026-12-16T09:55:00Z", "end": "2026-12-16T10:05:00Z"}
            if call_no == 1:
                msg = AIMessage(
                    content="",
                    tool_calls=[
                        {"id": "b1", "name": "search_logs", "args": {"service": "checkout", "time_range": tr, "severity": ["error"]}},
                        {"id": "b2", "name": "get_metrics", "args": {"service": "checkout", "metric": "error_rate", "time_range": tr}},
                    ],
                    usage_metadata={"input_tokens": provider_in, "output_tokens": 120, "total_tokens": provider_in + 120},
                )
            elif call_no == 2:
                # Evidence-driven activation exposes get_traces, inspect_schema, execute_readonly_sql, get_file_contents
                assert "get_traces" in self.bound_names
                assert "inspect_schema" in self.bound_names
                assert "get_file_contents" in self.bound_names
                msg = AIMessage(
                    content="",
                    tool_calls=[
                        {"id": "b3", "name": "get_traces", "args": {"service": "checkout", "time_range": tr, "trace_id": "a" * 32}},
                        {"id": "b4", "name": "inspect_schema", "args": {"table_filter": "orders"}},
                        {"id": "b5", "name": "get_file_contents", "args": {"path": "src", "ref": "main"}},
                    ],
                    usage_metadata={"input_tokens": provider_in, "output_tokens": 140, "total_tokens": provider_in + 140},
                )
            elif call_no == 3:
                msg = AIMessage(
                    content="",
                    tool_calls=[
                        {"id": "b6", "name": "execute_readonly_sql", "args": {"sql": "SELECT id, status, created_at FROM public.orders LIMIT 5"}},
                        {"id": "b7", "name": "get_file_contents", "args": {"path": "src/checkout.py", "ref": "main", "start_line": 1}},
                    ],
                    usage_metadata={"input_tokens": provider_in, "output_tokens": 140, "total_tokens": provider_in + 140},
                )
            else:
                ev_ids = []
                for m in messages:
                    if isinstance(m, HumanMessage) and "AGGREGATED_EVIDENCE_DIGEST" in str(m.content):
                        pass
                # Collect retrieved IDs from any tool message or state
                for m in messages:
                    if isinstance(m, ToolMessage):
                        try:
                            recs = json.loads(m.content).get("output", {}).get("records", [])
                            for r in recs:
                                if r.get("evidence_id") and r["evidence_id"] not in ev_ids:
                                    ev_ids.append(r["evidence_id"])
                        except Exception:
                            pass
                ev_id = ev_ids[0] if ev_ids else "ev-1"
                msg = AIMessage(
                    content=ModelInvestigationOutput(
                        diagnosis_status=DiagnosisStatus.LIKELY,
                        severity="high",
                        disposition="NEEDS_DEV",
                        confidence=0.78,
                        summary="Checkout errors and timeouts observed across logs, metrics, traces, DB, and source.",
                        root_cause="Payment dependency timeout triggered reconciliation deferral.",
                        observed_facts=[f"[{ev_id}] Checkout logged ReadTimeout."],
                        supporting_evidence_ids=[ev_id],
                        recommended_remediation=["Inspect payment timeout configuration."],
                    ).model_dump_json(),
                    usage_metadata={"input_tokens": provider_in, "output_tokens": 220, "total_tokens": provider_in + 220},
                )
            return ChatResult(generations=[ChatGeneration(message=msg)])

    scenario = SimpleNamespace(
        scenario_id="sc-ms",
        allowed_services=("checkout", "payment"),
        is_source_unavailable=lambda src: src not in {"logs", "metrics", "traces"},
        get_initial_incident=lambda: IncidentInput(
            incident_id="inc-ms",
            project_id="proj-ms",
            source="checkout",
            environment="demo",
            signature="alert:ShopEasy checkout error rate elevated",
            sample_lines=["Checkout failures exceed 5%"],
        ),
    )

    report = run_agentic_investigation(
        scenario,
        investigation_id="inv-calibrated-ms",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron", api_key="nv-test"),
        chat_model=BatchedCalibratedModel(),
        max_total_tokens=30_000,
        auth_context=auth,
        mcp_runtime=object(),
        mcp_integrations=[gf_integration, sb_integration, gh_integration],
    )
    assert report.execution_status == ExecutionStatus.COMPLETED, report.error_message
    assert report.metrics.model_calls == 5
    assert report.metrics.tool_calls == 7
    assert report.metrics.total_tokens < 30_000
    assert report.metrics.code_revision is not None
    # On Turn 2+, older Turn 1 ToolMessages are compacted even before hitting raw 2800 cap
    turn2_msgs = turn_inputs[1][0]
    turn3_msgs = turn_inputs[2][0]
    t3_first_tool = next(m for m in turn3_msgs if isinstance(m, ToolMessage))
    assert len(str(t3_first_tool.content)) < 450
    assert len(turn2_msgs) >= 4


def test_langsmith_trace_id_and_code_revision_persisted_for_project_integration(monkeypatch):
    from contextlib import contextmanager
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.control.models import Project
    from app.data.models import Incident
    from app.serving.live_incident_runner import run_incident_investigation_sync
    from app.shared import langsmith as langsmith_mod
    from app.shared.database import Base

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    SessionTesting = sessionmaker(bind=engine, expire_on_commit=False)
    db = SessionTesting()
    try:
        project = Project(name="trace-proj", password_hash="hash")
        db.add(project)
        db.commit()
        db.refresh(project)

        incident = Incident(
            project_id=project.id,
            source="checkout",
            environment="demo",
            signature="alert:checkout-errors",
            title="Checkout errors",
            priority="P1",
            status="open",
            sample_lines=["Checkout error occurred"],
        )
        db.add(incident)
        db.add(
            ProjectIntegration(
                project_id=project.id,
                integration_type="langsmith",
                enabled=True,
                config_json={"api_key": "ls__project_test_key", "project": "custom-proj", "endpoint": "https://api.smith.langchain.com"},
            )
        )
        db.commit()
        db.refresh(incident)

        @contextmanager
        def fake_ls_trace(**kwargs):
            yield SimpleNamespace(trace_id="ls-trace-7a-001", id="ls-run-7a-001")

        monkeypatch.setattr(langsmith_mod, "_langsmith_trace", fake_ls_trace)
        inv = run_incident_investigation_sync(
            db,
            project=project,
            incident=incident,
            workflow="deterministic",
            trigger_source="manual",
        )
        assert inv.langsmith_trace_id == "ls-trace-7a-001"
        assert isinstance(inv.metrics_json, dict)
        assert inv.metrics_json.get("code_revision")

        # When LangSmith integration is disabled and env tracing is off, langsmith_trace_id stays None cleanly
        ls_row = db.query(ProjectIntegration).filter(ProjectIntegration.project_id == project.id, ProjectIntegration.integration_type == "langsmith").first()
        ls_row.enabled = False
        db.commit()
        monkeypatch.delenv("LANGSMITH_TRACING", raising=False)
        monkeypatch.delenv("LANGCHAIN_TRACING_V2", raising=False)
        inv2 = run_incident_investigation_sync(
            db,
            project=project,
            incident=incident,
            workflow="deterministic",
            trigger_source="manual",
        )
        assert inv2.langsmith_trace_id is None
        assert inv2.metrics_json.get("code_revision")
    finally:
        db.close()
        engine.dispose()


def test_resolve_code_revision_ignores_unknown_and_accepts_explicit_build_sha(monkeypatch):
    from app.shared import langsmith as langsmith_mod

    langsmith_mod.resolve_code_revision.cache_clear()
    try:
        # "unknown" (as injected by Dockerfile ARG default) falls back cleanly to local git SHA
        monkeypatch.setenv("INCIDENTLENS_GIT_SHA", "unknown")
        monkeypatch.delenv("CODE_REVISION", raising=False)
        monkeypatch.delenv("GIT_SHA", raising=False)
        monkeypatch.delenv("GITHUB_SHA", raising=False)
        sha, _dirty = langsmith_mod.resolve_code_revision()
        assert sha and sha != "unknown"

        langsmith_mod.resolve_code_revision.cache_clear()
        monkeypatch.setenv("INCIDENTLENS_GIT_SHA", "deadbeef1234")
        monkeypatch.setenv("INCIDENTLENS_GIT_DIRTY", "false")
        sha2, dirty2 = langsmith_mod.resolve_code_revision()
        assert sha2 == "deadbeef1234"
        assert dirty2 is False
    finally:
        langsmith_mod.resolve_code_revision.cache_clear()


def test_sql_limit_rejection_is_invalid_sql_query_not_security_denial(monkeypatch):
    from app.serving.mcp_guardrails import authorize_tool_call
    from app.serving.supabase_sql_policy import validate_readonly_postgres_sql
    from app.shared.schemas import ToolOutcomeStatus

    # 1. Policy + guardrail level: missing or oversized LIMIT on authorized SELECT -> query_constraint -> invalid_sql_query
    res_unbounded = validate_readonly_postgres_sql(
        "SELECT id, status FROM public.orders WHERE id IN ('11111111-1111-4111-8111-111111111111')",
        allowed_schemas=("public",),
        allowed_tables=("orders", "payments"),
    )
    assert not res_unbounded.allowed
    assert res_unbounded.rejection_kind == "query_constraint"
    assert "LIMIT <= 50" in res_unbounded.reason

    # Disallowed/mutation queries MUST remain security violations (even if also missing LIMIT)
    for bad_sql in (
        "DELETE FROM orders WHERE id = '1'",
        "SELECT * FROM users",
        "SELECT * FROM orders CROSS JOIN payments",
        "SELECT * FROM orders FOR UPDATE",
    ):
        bad_res = validate_readonly_postgres_sql(
            bad_sql,
            allowed_schemas=("public",),
            allowed_tables=("orders", "payments"),
        )
        assert not bad_res.allowed
        assert bad_res.rejection_kind == "security"

    auth_ctx = ToolAuthorizationContext(
        project_id="proj-7c",
        workflow="investigation",
        allowed_services=("checkout",),
        strict_mcp_intersection=True,
        provider_modes={"supabase_mcp": "mcp"},
        server_tool_names={"supabase_mcp": frozenset({"execute_sql", "list_tables"})},
        project_authorized_tools={"supabase_mcp": frozenset({"execute_sql", "list_tables"})},
        allowed_supabase_refs=frozenset({"sbref123"}),
        allowed_supabase_schemas=frozenset({"public"}),
        allowed_supabase_tables=frozenset({"orders"}),
    )
    dec_limit = authorize_tool_call(
        tool_name="execute_readonly_sql",
        arguments={"sql": "SELECT id, status FROM public.orders WHERE id = '1'", "project_ref": "sbref123"},
        auth_context=auth_ctx,
        workflow="investigation",
    )
    assert not dec_limit.allowed
    assert dec_limit.event_type == "invalid_sql_query"

    dec_mut = authorize_tool_call(
        tool_name="execute_readonly_sql",
        arguments={"sql": "DELETE FROM orders", "project_ref": "sbref123"},
        auth_context=auth_ctx,
        workflow="investigation",
    )
    assert not dec_mut.allowed
    assert dec_mut.event_type == "tool_authorization_denied"

    # 2. Agentic graph level: missing LIMIT rejects as invalid_sql_query (unauthorized_tool_attempts == 0)
    # and keeps the turn open so the model retries with LIMIT 50; mutation SQL still counts as unauthorized.
    sb_row = ProjectIntegration(
        id="int-sb-7c",
        project_id="proj-7c",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "endpoint": "https://mcp.supabase.com/mcp?project_ref=sbref123&read_only=true&features=database,debugging",
            "project_ref": "sbref123",
            "allowed_schemas": ["public"],
            "allowed_tables": ["orders"],
            "server_tool_names": ["list_tables", "execute_sql"],
            "authorized_mcp_tools": ["list_tables", "execute_sql"],
            "tools": [
                {"name": "list_tables", "inputSchema": {"type": "object", "properties": {"schemas": {"type": "array"}}}},
                {"name": "execute_sql", "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}}},
            ],
        },
    )

    class _FakeSupabasePool:
        def call(self, **kwargs):
            return {
                "is_error": False,
                "structured_content": [{"id": "ord-1", "status": "awaiting_reconciliation"}],
            }

    inc = IncidentInput(
        incident_id="inc-7c-sql",
        project_id="proj-7c",
        source="checkout",
        environment="demo",
        signature="alert:checkout-db",
        count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
        sample_lines=["order_id=ord-1 payment_status=awaiting_reconciliation"],
    )

    class _SqlProvider:
        scenario_id = "sc-7c-sql"
        allowed_services = ("checkout",)

        def is_source_unavailable(self, name):
            return name != "database"

        def get_initial_incident(self):
            return inc

    final_json = json.dumps({
        "diagnosis_status": "inconclusive",
        "severity": "medium",
        "disposition": "NEEDS_DEV",
        "confidence": 0.45,
        "summary": "Unbounded SQL was rejected cleanly; retry with LIMIT 50 succeeded.",
        "root_cause": None,
        "observed_facts": [],
        "hypotheses": ["Reconciliation state mismatch"],
        "uncertainties": ["Further verification needed"],
        "supporting_evidence_ids": [],
        "recommended_remediation": ["Add LIMIT <= 50 to diagnostic queries"],
        "ticket_title": "Checkout DB diagnostic",
        "ticket_body": "See SQL retry output.",
    })

    responses = [
        AIMessage(content="", tool_calls=[{"id": "tc-1", "name": "execute_readonly_sql", "args": {"sql": "SELECT id, status FROM public.orders WHERE id IN ('11111111-1111-4111-8111-111111111111')"}}]),
        AIMessage(content="", tool_calls=[{"id": "tc-2", "name": "execute_readonly_sql", "args": {"sql": "SELECT id, status FROM public.orders WHERE id IN ('11111111-1111-4111-8111-111111111111') LIMIT 50"}}]),
        AIMessage(content=final_json),
    ]
    idx = {"i": 0}

    class _Model:
        def bind_tools(self, _tools, **_kw):
            return self

        def invoke(self, _msgs, **_kw):
            r = responses[idx["i"]]
            idx["i"] += 1
            return r

    report = run_agentic_investigation(
        _SqlProvider(),
        investigation_id="inv-7c-limit",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron-3.5-lightning-30b-a3b", api_key="test"),
        chat_model=_Model(),
        auth_context=auth_ctx,
        mcp_runtime=_FakeSupabasePool(),
        mcp_integrations=[sb_row],
    )
    assert report.metrics.unauthorized_tool_attempts == 0
    assert report.metrics.blocked_tool_calls == 1
    ev_types = [e.get("event_type") for e in report.guardrail_decision.events]
    assert "invalid_sql_query" in ev_types
    assert "tool_authorization_denied" not in ev_types
    invalid_ev = next(e for e in report.guardrail_decision.events if e.get("event_type") == "invalid_sql_query")
    assert invalid_ev.get("outcome") == "rejected"
    assert invalid_ev.get("details", {}).get("validation_error") is True


def test_inv058_compaction_and_finalization_eliminate_stale_tool_calls_and_stubs():
    from app.serving import agentic_investigator as ai
    from app.serving.evidence_aggregation import build_evidence_digest_for_llm
    from app.serving.investigation_state import create_initial_state, format_investigation_plan_for_llm

    inc = IncidentInput(
        incident_id="inc-058-shape",
        project_id="proj-1",
        source="checkout",
        environment="demo",
        signature="alert:Checkout error rate",
        count=3,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
        sample_lines=["[Firing] Checkout error rate > 5%"],
    )

    class _Provider:
        scenario_id = "sc-058"
        allowed_services = ("checkout", "payment")
        def is_source_unavailable(self, _): return False

    tools = build_investigation_tools(_Provider(), investigation_id="inv-058", workflow_name="agentic", model_name="nemotron")
    init_state = create_initial_state(inc, investigation_id="inv-058")
    init_msgs = ai._build_initial_messages(
        _Provider(), init_state, tools, authorized_tools=tools,
        max_model_calls=8, max_tool_calls=15, timeout_seconds=120.0, max_total_tokens=30000,
    )
    uuids = [f"{i}1111111-1111-4111-8111-111111111111" for i in range(1, 5)]
    in_clause = ", ".join(f"'{u}'" for u in uuids)
    cols = [{"name": n, "type": "varchar"} for n in ("id", "status", "payment_status", "created_at", "updated_at")]
    ai1 = AIMessage(content="", tool_calls=[{"id": "c1", "name": "search_logs", "args": {"service": "checkout"}}])
    t1 = ToolMessage(tool_call_id="c1", content=json.dumps({"call_id": "c1", "tool_name": "search_logs", "status": "ok", "output": {"count": 1, "records": [{"evidence_id": "E01", "data": {"order_id": uuids[0], "message": "timeout"}}] * 3}}))
    ai2 = AIMessage(content="", tool_calls=[{"id": "c2", "name": "get_file_contents", "args": {"path": "log-server/shopeasy"}}])
    t2 = ToolMessage(tool_call_id="c2", content=json.dumps({"call_id": "c2", "tool_name": "get_file_contents", "status": "ok", "output": {"count": 1, "records": [{"evidence_id": "E02", "content": "file log-server/shopeasy/orders.py"}]}}))
    ai3 = AIMessage(content="", tool_calls=[{"id": "c3", "name": "inspect_schema", "args": {}}])
    t3 = ToolMessage(tool_call_id="c3", content=json.dumps({"call_id": "c3", "tool_name": "inspect_schema", "status": "ok", "output": {"count": 1, "records": [{"evidence_id": "E03", "data": {"observation_kind": "schema_metadata", "schema": "public", "table": "orders", "column_definitions": cols}}]}}))
    ai4 = AIMessage(content="", tool_calls=[
        {"id": f"c{4+k}", "name": "execute_readonly_sql", "args": {"sql": f"SELECT id, status FROM public.orders WHERE id IN ({in_clause})"}}
        for k in range(3)
    ])
    t4s = [
        ToolMessage(tool_call_id=f"c{4+k}", content=json.dumps({"call_id": f"c{4+k}", "tool_name": "execute_readonly_sql", "status": "invalid_query", "error": "Unbounded SELECT rejected: include an explicit LIMIT <= 50."}))
        for k in range(3)
    ]

    ev_recs = [
        EvidenceRecord(evidence_id="E01", source_type="log", source="checkout", summary="timeout", content=json.dumps({"order_id": uuids[0], "error_type": "ReadTimeout"})),
        EvidenceRecord(evidence_id="E02", source_type="code", source="github_mcp", summary="dir listing", content="file log-server/shopeasy/orders.py", metadata={"observation_kind": "directory_listing", "directory_entries": [{"type": "file", "path": "log-server/shopeasy/orders.py"}]}),
        EvidenceRecord(evidence_id="E03", source_type="db_schema", source="supabase_mcp", summary="orders schema", content=json.dumps({"observation_kind": "schema_metadata", "schema": "public", "table": "orders", "column_definitions": cols})),
    ]
    plan = update_investigation_plan(incident=inc, evidence=ev_recs, tool_query_cache={}, authorized_tool_names={t.name for t in tools}, allowed_services=("checkout", "payment"))
    budget_msg = HumanMessage(content=f"BUDGET UPDATE: remaining_model_calls=4.\nINVESTIGATION_STATE: {format_investigation_plan_for_llm(plan)}")
    raw_step5 = [*init_msgs, ai1, t1, ai2, t2, ai3, t3, budget_msg, ai4, *t4s]

    # Intermediate turn compaction prunes older completed turns while preserving latest AIMessage + ToolMessage pairing
    comp_step5_tools = _compact_messages_for_llm(
        [*init_msgs, ai1, t1, ai2, t2, ai3, t3, ai4, *t4s, budget_msg],
        target_max_tokens=2000,
        tools=tools,
        compact_prior_turns=True,
    )
    ai_in_intermediate = [m for m in comp_step5_tools if isinstance(m, AIMessage)]
    assert len(ai_in_intermediate) <= 2
    assert [tc["id"] for tc in ai_in_intermediate[-1].tool_calls] == ["c4", "c5", "c6"]
    kept_tool_ids = [m.tool_call_id for m in comp_step5_tools if isinstance(m, ToolMessage)]
    assert kept_tool_ids[-3:] == ["c4", "c5", "c6"]

    # Finalization eliminates ALL tool_calls JSON and ToolMessage skeletons and preserves strict System->Human->AI->Human alternation
    digest = build_evidence_digest_for_llm(ev_recs, max_groups=6, max_chars=1200)
    fin_msg = HumanMessage(content=f"FINALIZE NOW\nINVESTIGATION_STATE: {format_investigation_plan_for_llm(plan)}\nAGGREGATED_EVIDENCE_DIGEST: {json.dumps(digest)}")
    comp_fin = ai._build_finalization_messages(raw_step5, fin_msg)
    assert [type(m) for m in comp_fin] == [SystemMessage, HumanMessage, AIMessage, HumanMessage]
    assert not any(getattr(m, "tool_calls", None) for m in comp_fin)
    assert "AGENTIC RULES:" not in comp_fin[0].content
    assert "CAPABILITY CATALOG:" not in comp_fin[1].content
    assert ai._estimate_messages_tokens(comp_fin, tools=None) < 2600


def test_github_directory_listing_and_single_call_schema_cache():
    from app.serving.agentic_investigator import _find_equivalent_cached_tool_entry

    inc = IncidentInput(
        incident_id="inc-7c-dir",
        project_id="proj-1",
        source="checkout",
        environment="demo",
        signature="alert:Checkout errors",
        count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
        sample_lines=["ReadTimeout error_type=ReadTimeout"],
    )
    dir_ev = EvidenceRecord(
        evidence_id="ev-gh-dir",
        source_type="code",
        source="github_mcp",
        summary="Authorized source directory listing",
        content="file log-server/shopeasy/orders.py\nfile log-server/shopeasy/payment.py",
        metadata={
            "observation_kind": "directory_listing",
            "directory_entries": [
                {"type": "file", "path": "log-server/shopeasy/orders.py"},
                {"type": "file", "path": "log-server/shopeasy/payment.py"},
            ],
        },
    )
    log_ev = EvidenceRecord(
        evidence_id="ev-log-1",
        source_type="log",
        source="checkout",
        summary="ReadTimeout",
        content=json.dumps({"error_type": "ReadTimeout", "message": "payment reconciliation timeout"}),
    )
    plan = update_investigation_plan(
        incident=inc,
        evidence=[log_ev, dir_ev],
        tool_query_cache={},
        authorized_tool_names={"search_logs", "get_file_contents", "inspect_schema"},
        allowed_services=("checkout",),
    )
    assert plan["listed_source_files"] == [
        "log-server/shopeasy/orders.py",
        "log-server/shopeasy/payment.py",
    ]
    assert any("get_file_contents" in q and "orders.py" in q for q in plan["unresolved_questions"])

    # Once an actual file excerpt is retrieved, listed_source_files is cleared from unresolved state
    file_ev = EvidenceRecord(
        evidence_id="ev-gh-file",
        source_type="code",
        source="github_mcp",
        summary="orders.py excerpt",
        content="1: def create_order():\n2:     pass",
        metadata={"path": "log-server/shopeasy/orders.py", "line_numbers_included": True},
    )
    plan_after_read = update_investigation_plan(
        incident=inc,
        evidence=[log_ev, dir_ev, file_ev],
        tool_query_cache={},
        authorized_tool_names={"search_logs", "get_file_contents", "inspect_schema"},
        allowed_services=("checkout",),
    )
    assert plan_after_read["listed_source_files"] == []
    assert not any("get_file_contents" in q for q in plan_after_read["unresolved_questions"])

    # inspect_schema(table_filter="inventory") returning inventory_reservations satisfies inspect_schema(table_filter="inventory_reservations"),
    # and unfiltered inspect_schema() satisfies any filtered inspect_schema() call.
    cache_filtered = {
        'inspect_schema:{"table_filter":"inventory"}': {
            "tool_name": "inspect_schema",
            "norm_args": {"table_filter": "inventory"},
            "status": "ok",
            "cached_schemas": {
                "public.inventory": ["id:uuid", "sku:varchar"],
                "public.inventory_reservations": ["id:uuid", "order_id:uuid", "status:varchar"],
            },
        }
    }
    hit = _find_equivalent_cached_tool_entry(
        tool_name="inspect_schema",
        validated_args={"table_filter": "inventory_reservations"},
        sig_key='inspect_schema:{"table_filter":"inventory_reservations"}',
        tool_query_cache=cache_filtered,
    )
    assert hit is not None

    cache_unfiltered = {
        "inspect_schema:{}": {
            "tool_name": "inspect_schema",
            "norm_args": {},
            "status": "ok",
            "cached_schemas": {"public.orders": ["id:uuid"]},
        }
    }
    hit2 = _find_equivalent_cached_tool_entry(
        tool_name="inspect_schema",
        validated_args={"table_filter": "orders"},
        sig_key='inspect_schema:{"table_filter":"orders"}',
        tool_query_cache=cache_unfiltered,
    )
    assert hit2 is not None


def test_unjustified_causal_claim_qualified_preserves_sqlstate_caps_confidence_and_aligns_status():
    db_err_log = EvidenceRecord(
        evidence_id="ev-55p03",
        source_type="log",
        source="checkout",
        summary="inventory availability query failed",
        content=json.dumps(
            {
                "level": "error",
                "error_type": "OperationalError",
                "error_code": "55P03",
                "message": "OperationalError 55P03 lock not available on inventory query",
            }
        ),
        metadata={"error_type": "OperationalError", "error_code": "55P03", "environment": "demo"},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-7d-causal",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-7d-causal", source="checkout", environment="demo", priority="P1"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.75,
            summary="Checkout failures were caused by OperationalError 55P03 during inventory checks.",
            root_cause="OperationalError 55P03 lock timeout caused checkout failures.",
            observed_facts=["[ev-55p03] OperationalError 55P03 observed on checkout inventory query."],
            supporting_evidence_ids=["ev-55p03"],
            recommended_remediation=["Inspect lock contention logs for OperationalError 55P03."],
        ),
        retrieved_evidence=[db_err_log],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=5),
    )
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert "unjustified_causal_claim_qualified" in report.guardrail_decision.tags
    assert "confidence_aligned_with_diagnosis" in report.guardrail_decision.tags
    assert report.confidence <= 0.65
    assert "downstream dependency" not in report.summary.lower()
    assert "downstream dependency" not in (report.root_cause or "").lower()
    assert "OperationalError" in report.summary and "55P03" in report.summary
    assert "OperationalError" in (report.root_cause or "") and "55P03" in (report.root_cause or "")
    assert "underlying causal trigger remains unconfirmed" in report.summary.lower()


def test_application_failure_suffix_is_retained_as_a_grounded_failure_mechanism():
    evidence = EvidenceRecord(
        evidence_id="ev-outbox-failure",
        source_type="log",
        source="order-service",
        summary="ApplicationFailure: OrderAccepted event_publish=success transaction_commit=rollback",
        content="ApplicationFailure: OrderAccepted id=ord-742 event_publish=success transaction_commit=rollback",
        metadata={"level": "error"},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-outbox-failure",
        workflow_name="agentic_investigation",
        incident=IncidentInput(
            incident_id="inc-outbox-failure",
            source="order-service",
            environment="prod",
            priority="P1",
        ),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.72,
            summary=(
                "The OrderAccepted event published while the order transaction rolled back, "
                "causing confirmations for orders that were never persisted."
            ),
            root_cause=None,
            observed_facts=[
                "[ev-outbox-failure] ApplicationFailure recorded event_publish=success and transaction_commit=rollback."
            ],
            supporting_evidence_ids=["ev-outbox-failure"],
            recommended_remediation=["Review the order event publishing transaction boundary."],
        ),
        retrieved_evidence=[evidence],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=4),
    )
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert "ApplicationFailure: OrderAccepted" in (report.root_cause or "")
    assert "event_publish=success" in (report.root_cause or "")
    assert "unjustified_causal_claim_qualified" in report.guardrail_decision.tags


def test_observed_facts_deduplicates_templated_logs_and_preserves_diverse_sources():
    logs = [
        EvidenceRecord(
            evidence_id=f"ev-log-{i}",
            source_type="log",
            source="checkout",
            summary=f"Order {i}1111111-1111-4111-8111-111111111111 checkout failed: inventory availability query failed",
            content=json.dumps({"message": "inventory availability query failed", "order_id": f"{i}1111111-1111-4111-8111-111111111111"}),
            metadata={"environment": "demo"},
        )
        for i in range(1, 5)
    ]
    metric_ev = EvidenceRecord(
        evidence_id="ev-met-1",
        source_type="metric",
        source="checkout",
        summary="error_rate: peak 0.142, latest 0",
        content=json.dumps({"metric": "error_rate", "value": 0, "series_peak": 0.142}),
        metadata={"metric_name": "error_rate", "value": 0, "series_peak": 0.142, "environment": "demo"},
    )
    trace_ev = EvidenceRecord(
        evidence_id="ev-tr-1",
        source_type="trace",
        source="checkout",
        summary="POST /checkout trace duration 5610ms",
        content=json.dumps({"trace_id": "tr-xyz", "duration_ms": 5610}),
        metadata={"trace_id": "tr-xyz", "environment": "demo"},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-7d-dedup",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-7d-dedup", source="checkout", environment="demo"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.5,
            summary="Checkout errors spiked and later recovered.",
            observed_facts=[
                "[ev-log-1] Order 11111111-1111-4111-8111-111111111111 checkout failed: inventory availability query failed",
                "[ev-log-2] Order 21111111-1111-4111-8111-111111111111 checkout failed: inventory availability query failed",
                "[ev-log-3] Order 31111111-1111-4111-8111-111111111111 checkout failed: inventory availability query failed",
                "[ev-log-4] Order 41111111-1111-4111-8111-111111111111 checkout failed: inventory availability query failed",
            ],
            supporting_evidence_ids=["ev-log-1", "ev-log-2", "ev-log-3", "ev-log-4"],
            recommended_remediation=["Inspect inventory lock timeouts."],
        ),
        retrieved_evidence=[*logs, metric_ev, trace_ev],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=4),
    )
    log_facts = [f for f in report.observed_facts if "inventory availability query failed" in f]
    assert len(log_facts) == 1
    assert any("ev-met-1" in f and "peak 0.142" in f for f in report.observed_facts)
    assert any("ev-tr-1" in f for f in report.observed_facts)


def test_metric_series_summary_surfaces_peak_and_latest_and_digest_keeps_non_log_diversity():
    from app.serving.evidence_aggregation import build_evidence_digest_for_llm

    records = normalize_grafana_response(
        "get_metrics",
        "query_prometheus",
        {
            "structured_content": [
                {"metric": {}, "values": [[1797389100, "0.02"], [1797389310, "0.142"], [1797389910, "0"]]}
            ],
            "text_content": [],
            "is_error": False,
            "truncated": False,
        },
        datasource_uid="prometheus",
        requested_service="checkout",
        request_arguments={"metric": "error_rate"},
    )
    assert len(records) == 1
    assert records[0].summary == "error_rate: peak 0.142, latest 0"

    # Digest preserves non-log source diversity even when many distinct error log groups exist
    many_logs = [
        EvidenceRecord(
            evidence_id=f"ev-err-{i}",
            source_type="log",
            source="checkout",
            summary=f"Distinct error pattern {i}",
            content=json.dumps({"level": "error", "event_name": f"evt_{i}", "message": f"pattern {i} failed"}),
            metadata={"level": "error"},
        )
        for i in range(8)
    ]
    trace_rec = EvidenceRecord(
        evidence_id="ev-trace-div",
        source_type="trace",
        source="checkout",
        summary="slow span",
        content=json.dumps({"trace_id": "tr-div-1", "duration_ms": 5100}),
    )
    schema_rec = EvidenceRecord(
        evidence_id="ev-schema-div",
        source_type="db_schema",
        source="supabase_mcp",
        summary="orders schema",
        content=json.dumps({"observation_kind": "schema_metadata", "schema": "public", "table": "orders", "column_definitions": [{"name": "id", "type": "uuid"}]}),
    )
    digest = build_evidence_digest_for_llm([*many_logs, records[0], trace_rec, schema_rec], max_groups=4, max_chars=1800)
    digest_types = {g["source_type"] for g in digest["groups"]} | {
        row["source_type"] for row in digest["evidence"]
    }
    assert "metric" in digest_types
    assert "trace" in digest_types
    assert "db_schema" in digest_types


def test_github_directory_prefetch_eliminates_listing_turn_within_30k_token_cap(monkeypatch):
    gh_row = ProjectIntegration(
        id="int-gh-7d",
        project_id="proj-7d",
        integration_type="github_mcp",
        enabled=True,
        config_json={
            "repository_owner": "acme",
            "repository_name": "shop",
            "server_url": "https://api.githubcopilot.com/mcp/x/repos/readonly",
            "authorized_refs": ["main"],
            "source_directories": ["app/checkout"],
            "server_tool_names": ["get_file_contents", "list_commits"],
            "authorized_mcp_tools": ["get_file_contents", "list_commits"],
            "tools": [
                {
                    "name": "list_commits",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "owner": {"type": "string"},
                            "repo": {"type": "string"},
                            "sha": {"type": "string"},
                            "page": {"type": "integer"},
                            "perPage": {"type": "integer"},
                        },
                    },
                },
                {
                    "name": "get_file_contents",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "owner": {"type": "string"},
                            "repo": {"type": "string"},
                            "path": {"type": "string"},
                            "ref": {"type": "string"},
                            "sha": {"type": "string"},
                        },
                    },
                },
            ],
        },
    )
    auth_ctx = ToolAuthorizationContext.from_project_integrations(
        project_id="proj-7d",
        workflow="investigation",
        integrations=[gh_row],
        allowed_services=("checkout",),
        strict_mcp_intersection=True,
    )

    gh_calls: list[str] = []

    def fake_execute(_runtime, *, tool_name, capability_name, arguments, **_kw):
        activity = {"result_status": "success", "remote_tool_name": tool_name, "transport": "MCP", "arguments": dict(arguments)}
        if capability_name == "list_commits":
            return {
                "activity": activity,
                "result": {"structured_content": [{"sha": "a" * 40, "commit": {"committer": {"date": "2026-12-16T00:00:00Z"}}}]},
            }
        if capability_name == "get_file_contents":
            path = str(arguments.get("path") or "")
            gh_calls.append(path)
            if path == "app/checkout":
                return {
                    "activity": activity,
                    "result": {
                        "is_error": False,
                        "structured_content": [
                            {"type": "file", "name": "orders.py", "path": "app/checkout/orders.py", "sha": "b" * 40},
                        ],
                    },
                }
            if path == "app/checkout/orders.py":
                return {
                    "activity": activity,
                    "result": {
                        "is_error": False,
                        "structured_content": {
                            "type": "file",
                            "path": "app/checkout/orders.py",
                            "sha": "c" * 40,
                            "content": "def reserve_inventory():\n    raise OperationalError('55P03')\n",
                        },
                    },
                }
        return {"activity": activity, "result": {"is_error": False, "structured_content": {}}}

    investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE.clear()
    monkeypatch.setattr(investigation_tools, "execute_authorized_integration_tool", fake_execute)

    inc = IncidentInput(
        incident_id="inc-7d-gh",
        project_id="proj-7d",
        source="checkout",
        environment="demo",
        signature="alert:checkout-errors",
        count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
        sample_lines=["OperationalError 55P03 in checkout"],
    )

    class _Provider:
        scenario_id = "sc-7d-gh"
        allowed_services = ("checkout",)

        def is_source_unavailable(self, name):
            return name != "logs"

        def get_initial_incident(self):
            return inc

        def query_logs(self, **_kw):
            rec = EvidenceRecord(
                evidence_id="ev-log-55p03",
                source_type="log",
                source="checkout",
                summary="OperationalError 55P03",
                content=json.dumps({"error_type": "OperationalError", "error_code": "55P03", "message": "OperationalError 55P03"}),
                metadata={"error_type": "OperationalError", "error_code": "55P03"},
            )
            return [rec], 1

    # Because Turn 1 activates get_file_contents and prefetches app/checkout,
    # Turn 2 sees listed_source_files in INVESTIGATION_STATE and reads orders.py directly!
    seen_turn2_budget: list[str] = []
    final_json = json.dumps({
        "diagnosis_status": "likely",
        "severity": "medium",
        "disposition": "NEEDS_DEV",
        "confidence": 0.65,
        "summary": "Observed OperationalError (55P03) [ev-log-55p03]; app/checkout/orders.py path inspected.",
        "root_cause": "Observed OperationalError (55P03) [ev-log-55p03]; underlying trigger remains unconfirmed.",
        "observed_facts": ["[ev-log-55p03] OperationalError 55P03 occurred."],
        "hypotheses": ["Check reserve_inventory lock behavior."],
        "supporting_evidence_ids": ["ev-log-55p03"],
        "recommended_remediation": ["Review reserve_inventory lock waits."],
    })
    scripted = [
        AIMessage(content="", tool_calls=[{"id": "tc-logs", "name": "search_logs", "args": {"service": "checkout", "time_range": {"start": "2026-12-17T06:26:00Z", "end": "2026-12-17T06:33:00Z"}}}]),
        AIMessage(content="", tool_calls=[{"id": "tc-code", "name": "get_file_contents", "args": {"path": "app/checkout/orders.py"}}]),
        AIMessage(content=final_json),
    ]
    step = {"i": 0}

    class _Model:
        def bind_tools(self, _tools, **_kw):
            return self

        def invoke(self, msgs, **_kw):
            i = step["i"]
            step["i"] += 1
            if i == 1:
                seen_turn2_budget.extend(str(m.content) for m in msgs if isinstance(m, HumanMessage) and "BUDGET UPDATE:" in str(m.content))
            return scripted[i] if i < len(scripted) else AIMessage(content=final_json)

    report = run_agentic_investigation(
        _Provider(),
        investigation_id="inv-7d-prefetch",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron-3.5-lightning-30b-a3b", api_key="test"),
        chat_model=_Model(),
        auth_context=auth_ctx,
        mcp_runtime=object(),
        mcp_integrations=[gh_row],
        max_total_tokens=30000,
    )

    # Index 0: Turn-1 bounded directory prefetch; Index 1-2: Turn-2 regular-file parent check + file read
    assert gh_calls == ["app/checkout", "app/checkout", "app/checkout/orders.py"]
    assert seen_turn2_budget and "app/checkout/orders.py" in seen_turn2_budget[0]
    assert report.metrics.model_calls == 4
    assert report.metrics.total_tokens <= 30000


def test_db_error_signals_expose_db_diagnostics_and_incident_window_logs():
    inc = IncidentInput(
        incident_id="inc-7d-db",
        project_id="proj-1",
        source="checkout",
        environment="demo",
        signature="alert:checkout-errors",
        count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
        sample_lines=["OperationalError 55P03"],
    )
    ev = EvidenceRecord(
        evidence_id="ev-db-55p03",
        source_type="log",
        source="checkout",
        summary="OperationalError 55P03 lock not available",
        content=json.dumps({"error_type": "OperationalError", "error_code": "55P03", "message": "could not obtain lock (55P03)"}),
        metadata={"error_type": "OperationalError", "error_code": "55P03"},
    )
    auth_db = {"search_logs", "get_lock_waits", "get_slow_queries", "get_connection_stats", "get_database_logs", "inspect_schema", "execute_readonly_sql"}
    inferred, db_clues = _infer_relevant_capabilities_from_evidence(
        [ev],
        authorized_names=auth_db,
        unavailable_names=set(),
        current_active=["search_logs"],
        incident=inc,
    )
    assert db_clues is True
    for tool_name in ("get_lock_waits", "get_slow_queries", "get_connection_stats", "get_database_logs"):
        assert tool_name in inferred

    plan = update_investigation_plan(
        incident=inc,
        evidence=[ev],
        tool_query_cache={},
        authorized_tool_names=auth_db,
        allowed_services=("checkout",),
    )
    joined_unresolved = " | ".join(plan["unresolved_questions"]).lower()
    assert "query-time" in joined_unresolved
    assert "get_lock_waits" in joined_unresolved
    assert "get_database_logs" in joined_unresolved


def test_github_excerpt_returns_line_metadata_symbol_map_and_end_line_navigation():
    from app.serving.github_mcp_provider import (
        MAX_GITHUB_CHARS,
        build_github_remote_arguments,
        normalize_github_response,
    )

    lines = ["# header comment" for _ in range(209)]
    lines.append("@router.post('/submit')")
    lines.append("def handle_submit(payload):")
    lines.extend(["    pass" for _ in range(25)])
    lines.append("def commit_step(order_id):")
    lines.extend(["    return order_id" for _ in range(13)])
    source_text = "\n".join(lines)  # 250 lines total
    total_expected = len(source_text.splitlines())

    cfg = {
        "repository_owner": "acme",
        "repository_name": "shop",
        "authorized_refs": ["main"],
        "source_directories": ["src/service"],
    }
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    path = "src/service/handler.py"
    uri = f"repo://acme/shop/refs/heads/main/contents/{path}"
    resp = {"resource_content": [{"type": "resource", "resource": {"uri": uri, "mimeType": "text/plain", "text": source_text}}]}

    # 1. Default initial read (start_line=1, no end_line): returns line metadata, remaining range & symbol map within 6000 chars
    _, ctx1 = build_github_remote_arguments("get_file_contents", schema, {"path": path, "ref": "main"}, cfg)
    ctx1["regular_file_confirmed"] = True
    recs1, _ = normalize_github_response("get_file_contents", "get_file_contents", resp, config=cfg, context=ctx1)
    assert len(recs1) == 1
    r1 = recs1[0]
    assert len(r1.content) <= MAX_GITHUB_CHARS
    assert r1.metadata["line_start"] == 1
    assert 1 < r1.metadata["line_end"] < total_expected
    assert r1.metadata["total_lines"] == total_expected
    assert r1.metadata["remaining_line_range"] == f"{r1.metadata['line_end'] + 1}-{total_expected}"
    sym_joined = " | ".join(r1.metadata["symbol_line_map"])
    assert "handle_submit" in sym_joined and "commit_step" in sym_joined
    assert "# Symbols outside excerpt:" in r1.content

    compact1 = compact_evidence_record_for_llm(r1)
    assert len(compact1["content"]) <= 1600
    assert "# Excerpt lines " in compact1["content"]
    assert compact1["metadata"]["total_lines"] == total_expected

    # 2. Explicit start_line + end_line jumps straight to target handler
    _, ctx2 = build_github_remote_arguments(
        "get_file_contents", schema, {"path": path, "ref": "main", "start_line": 210, "end_line": 250}, cfg
    )
    ctx2["regular_file_confirmed"] = True
    recs2, _ = normalize_github_response("get_file_contents", "get_file_contents", resp, config=cfg, context=ctx2)
    assert len(recs2) == 1
    r2 = recs2[0]
    assert r2.metadata["line_start"] == 210
    assert r2.metadata["line_end"] == 250
    assert "211: def handle_submit(payload):" in r2.content
    assert "237: def commit_step(order_id):" in r2.content


def test_unsupported_root_cause_removed_preserves_grounded_summary_and_escalation():
    ev_log = EvidenceRecord(
        evidence_id="ev-log-7e",
        source_type="log",
        source="checkout",
        summary="checkout failed with OperationalError 55P03",
        content=json.dumps({"error_type": "OperationalError", "error_code": "55P03", "message": "lock not available"}),
        metadata={"error_type": "OperationalError", "error_code": "55P03"},
    )
    ev_metric = EvidenceRecord(
        evidence_id="ev-metric-7e",
        source_type="metric",
        source="checkout",
        summary="error_rate: peak 0.2053, latest 0.0485",
        content="error_rate: peak 0.2053, latest 0.0485",
        metadata={"metric": "error_rate", "series_peak": 0.2053, "value": 0.0485},
    )
    report = validate_and_finalize_report(
        investigation_id="inv-7e-unsupported-rc",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-7e-rc", source="checkout"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.80,
            summary="Database connection pool exhaustion caused checkout failures.",
            root_cause="Database connection pool exhaustion and missing database indexes.",
            observed_facts=["[ev-log-7e] checkout: checkout failed with OperationalError 55P03"],
            hypotheses=["Connection pool exhaustion or missing index caused slow queries."],
            supporting_evidence_ids=["ev-log-7e", "ev-metric-7e"],
            recommended_remediation=["Inspect database locks and retry behavior."],
        ),
        retrieved_evidence=[ev_log, ev_metric],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=4, tool_calls=5),
    )
    assert report.root_cause is None
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.confidence == 0.50
    assert report.severity == "high"
    assert report.disposition == "NEEDS_ONCALL"
    assert "unsupported_root_cause_removed" in report.guardrail_decision.tags
    assert "does not establish the proposed cause" not in report.summary.lower()
    assert "OperationalError" in report.summary and "55P03" in report.summary
    assert "0.2053" in report.summary


def test_deduplicate_report_items_collapses_inv060_prefixed_timestamped_lines_and_keeps_metrics():
    from app.serving.report_validator import _deduplicate_report_items

    raw_items = [
        "[ev-gfm-d185ba2c55fb8dc5ba1b] checkout: checkout failed with OperationalError 55P03 at 06:29:12Z",
        "[ev-gfm-b41d333ba53b0e9ca855] checkout: checkout failed with OperationalError 55P03 at 06:29:23Z",
        "[ev-gfm-f6ee88ecbf64035dd385] checkout: checkout failed with OperationalError 55P03 at 06:29:33Z",
        "[ev-gfm-885238459f593a579463] checkout: inventory availability query failed at 06:29:15Z",
        "[ev-gfm-360a7007d66e98ba797f] checkout: inventory availability query failed at 06:29:28Z",
        "[ev-gfm-bde03eb2a9db34180ac2] inventory availability query failed",
        "[ev-gfm-5875988681c8d5785d53] checkout failed",
        "[ev-gfm-metric-err] error_rate: peak 0.2053, latest 0.0485",
        "[ev-gh-code-001] Source excerpt lines 195-235 def handle_submit",
    ]
    deduped = _deduplicate_report_items(raw_items, ignore_ids_and_ts=True)
    assert len(deduped) == 4
    joined = " | ".join(deduped)
    assert "OperationalError 55P03" in joined
    assert "inventory availability query failed" in joined
    assert "error_rate: peak 0.2053, latest 0.0485" in joined
    assert "handle_submit" in joined
    assert deduped[0].endswith("06:29:12Z")
    assert not any(line.endswith("checkout failed") for line in deduped)


def test_investigation_call_timeout_respects_budget_and_env_override(monkeypatch):
    from app.shared.llm import (
        DEFAULT_INVESTIGATION_LLM_TIMEOUT_SECONDS,
        compute_investigation_call_timeout,
    )

    monkeypatch.delenv("LLM_TIMEOUT_SECONDS", raising=False)
    default_settings = LLMSettings(provider="nvidia", model="nvidia/nemotron-test", api_key="test-key")
    # Default un-overridden timeout scales cleanly to 60s inside a 120s run budget
    assert compute_investigation_call_timeout(default_settings, remaining_seconds=120.0) == DEFAULT_INVESTIGATION_LLM_TIMEOUT_SECONDS
    # Clamped cleanly inside tight remaining wall-clock budget
    assert compute_investigation_call_timeout(default_settings, remaining_seconds=22.0) == 20.5

    # Explicit LLM_TIMEOUT_SECONDS env override takes precedence even if tighter than 60s
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "20")
    assert compute_investigation_call_timeout(default_settings, remaining_seconds=120.0, finalize_without_tools=True) == 20.0
    assert compute_investigation_call_timeout(default_settings, remaining_seconds=12.0) == 10.5


def test_invoke_with_backoff_retries_once_on_transient_timeout_and_stops_when_exhausted(monkeypatch):
    from time import perf_counter
    import app.shared.llm as llm_mod
    from app.shared.llm import invoke_with_backoff

    monkeypatch.setattr(llm_mod.time, "sleep", lambda _s: None)

    # 1. Transient timeout with generous run budget retries once using rebuilt timeout
    calls: list[float | None] = []
    rebuilt_timeouts: list[float] = []

    class _OnceTimeout:
        def __init__(self, to: float | None = None):
            self.to = to

        def invoke(self, _msgs, config=None):
            calls.append(self.to)
            if len(calls) == 1:
                raise TimeoutError("upstream read timed out")
            return AIMessage(content="ok")

    resp = invoke_with_backoff(
        _OnceTimeout(60.0),
        [],
        config={},
        timeout_seconds=120.0,
        started_at_monotonic=perf_counter(),
        rebuild_runnable=lambda next_to: (rebuilt_timeouts.append(next_to), _OnceTimeout(next_to))[1],
    )
    assert resp.content == "ok"
    assert len(calls) == 2
    assert len(rebuilt_timeouts) == 1 and rebuilt_timeouts[0] <= 120.0

    # 2. Tight remaining budget (< 15s) fails immediately with zero retries
    tight_calls = 0

    class _AlwaysTimeout:
        def invoke(self, _msgs, config=None):
            nonlocal tight_calls
            tight_calls += 1
            raise TimeoutError("still timing out")

    import pytest
    with pytest.raises(TimeoutError):
        invoke_with_backoff(
            _AlwaysTimeout(),
            [],
            config={},
            timeout_seconds=10.0,
            started_at_monotonic=perf_counter(),
        )
    assert tight_calls == 1

    # 3. Even with huge budget, a persistent timeout stops after 1 timeout retry (no runaway loop)
    persistent_calls = 0

    class _PersistentTimeout:
        def invoke(self, _msgs, config=None):
            nonlocal persistent_calls
            persistent_calls += 1
            raise TimeoutError("persistent timeout")

    with pytest.raises(TimeoutError):
        invoke_with_backoff(
            _PersistentTimeout(),
            [],
            config={},
            timeout_seconds=120.0,
            started_at_monotonic=perf_counter(),
        )
    assert persistent_calls == 2


def test_turn1_model_build_uses_single_layer_retries_and_60s_budget_cap(monkeypatch):
    import app.serving.agentic_investigator as inv_mod
    import app.shared.llm as llm_mod

    monkeypatch.delenv("LLM_TIMEOUT_SECONDS", raising=False)
    monkeypatch.setattr(llm_mod.time, "sleep", lambda _s: None)
    captured_kwargs: list[dict] = []

    final_json = json.dumps({
        "diagnosis_status": "inconclusive",
        "severity": "medium",
        "disposition": "NEEDS_DEV",
        "confidence": 0.4,
        "summary": "No diagnostic telemetry evidence was retrieved.",
        "root_cause": None,
        "observed_facts": [],
        "hypotheses": [],
        "supporting_evidence_ids": [],
        "recommended_remediation": ["Check upstream telemetry."],
    })

    attempt = {"n": 0}

    class _BoundDummy:
        def invoke(self, _msgs, config=None):
            attempt["n"] += 1
            if attempt["n"] == 1:
                raise TimeoutError("transient upstream read timeout")
            return AIMessage(content=final_json)

    class _DummyChat:
        def bind_tools(self, _tools, **_kw):
            return _BoundDummy()

        def invoke(self, _msgs, **_kw):
            return AIMessage(content=final_json)

    def _fake_get_chat_model(_settings, **kwargs):
        captured_kwargs.append(dict(kwargs))
        return _DummyChat()

    monkeypatch.setattr(inv_mod, "get_chat_model", _fake_get_chat_model)

    inc = IncidentInput(
        incident_id="inc-7f-timeout-cap",
        project_id="proj-7f",
        source="checkout",
        environment="demo",
        signature="alert:checkout",
        count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
    )

    class _Prov:
        scenario_id = "sc-7f"
        allowed_services = ("checkout",)
        def is_source_unavailable(self, _): return True
        def get_initial_incident(self): return inc

    report = run_agentic_investigation(
        _Prov(),
        investigation_id="inv-7f-cap",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron-test", api_key="test"),
        timeout_seconds=120.0,
    )
    assert len(captured_kwargs) == 3
    assert captured_kwargs[0]["max_retries"] == 0
    assert 55.0 <= captured_kwargs[0]["timeout"] <= 60.0
    assert captured_kwargs[1]["max_retries"] == 0
    assert captured_kwargs[1]["timeout"] <= 60.0
    assert captured_kwargs[2]["max_retries"] == 0
    assert captured_kwargs[2]["timeout"] <= 60.0
    assert report.execution_status == ExecutionStatus.COMPLETED


def test_zero_evidence_timed_out_fallback_produces_consistent_summary_and_single_period(monkeypatch):
    import app.shared.llm as llm_mod

    monkeypatch.setattr(llm_mod.time, "sleep", lambda _s: None)
    inc = IncidentInput(
        incident_id="inc-061",
        project_id="proj-061",
        source="checkout",
        environment="demo",
        signature="alert:checkout",
        count=1,
        first_seen=datetime(2026, 12, 17, 6, 26, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 17, 6, 33, tzinfo=timezone.utc),
    )

    class _Prov:
        scenario_id = "sc-061"
        allowed_services = ("checkout",)
        def is_source_unavailable(self, _): return True
        def get_initial_incident(self): return inc

    class _TimeoutModel:
        def bind_tools(self, _tools, **_kw):
            return self
        def invoke(self, _msgs, **_kw):
            raise TimeoutError("Request timed out.")

    report = run_agentic_investigation(
        _Prov(),
        investigation_id="inv-061-repro",
        settings=LLMSettings(provider="nvidia", model="nvidia/nemotron-3.5-super", api_key="test"),
        chat_model=_TimeoutModel(),
        timeout_seconds=120.0,
    )
    assert report.execution_status == ExecutionStatus.TIMED_OUT
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert report.root_cause is None
    assert "before collecting diagnostic evidence" in report.summary
    assert "Retrieved telemetry contains diagnostic signals" not in report.summary
    assert "unsupported_summary_claim_corrected" not in report.guardrail_decision.tags
    assert report.uncertainties
    assert not any(".." in u and "..." not in u for u in report.uncertainties)


def test_nvidia_json_only_calls_disable_thinking_and_raise_output_cap(monkeypatch):
    import app.serving.agentic_investigator as ag_mod
    import app.serving.single_call_investigator as sc_mod
    from app.shared.llm import get_chat_model

    nvidia_settings = LLMSettings(
        provider="nvidia",
        model="nvidia/nemotron-3.5-super-vl-120b-a12b",
        max_tokens=1200,
        api_key="test-key",
    )

    # Verify get_chat_model translates reasoning_budget=0 -> enable_thinking=False
    real_chat = get_chat_model(nvidia_settings, max_tokens=2200, reasoning_budget=0)
    assert getattr(real_chat, "extra_body", {}).get("chat_template_kwargs") == {"enable_thinking": False}
    assert getattr(real_chat, "extra_body", {}).get("reasoning_budget") == 0

    from app.data.scenarios import load_scenario

    sc_env = load_scenario("ecom-inc-02")

    valid_json = ModelInvestigationOutput(
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="high",
        disposition="NEEDS_ONCALL",
        confidence=0.45,
        summary="Telemetry unavailable; cannot isolate cause.",
        root_cause=None,
        uncertainties=["Telemetry unavailable."],
        recommended_remediation=["Restore telemetry collection."],
    ).model_dump_json()

    # 1. single_call_llm: reasoning_budget=0 and max_tokens >= 2000
    sc_captured: list[dict] = []

    class _SingleDummy:
        def invoke(self, _msgs, **_kw):
            return AIMessage(content=valid_json, usage_metadata={"input_tokens": 50, "output_tokens": 40, "total_tokens": 90})

    def _fake_sc_get_chat_model(_settings, **kwargs):
        sc_captured.append(dict(kwargs))
        return _SingleDummy()

    monkeypatch.setattr(sc_mod, "get_chat_model", _fake_sc_get_chat_model)
    sc_report = sc_mod.run_single_call_investigation(sc_env, settings=nvidia_settings)
    assert sc_report.execution_status == ExecutionStatus.COMPLETED
    assert len(sc_captured) == 1
    assert sc_captured[0]["reasoning_budget"] == 0
    assert sc_captured[0]["max_tokens"] >= 2000

    # 2. agentic: tool-selection turn keeps thinking, finalization & repair use reasoning_budget=0 and max_tokens >= 2000
    ag_captured: list[dict] = []
    ag_messages: list[list] = []
    call_idx = 0

    class _BoundAg:
        def invoke(self, msgs, **_kw):
            nonlocal call_idx
            call_idx += 1
            ag_messages.append(list(msgs))
            if call_idx in (1, 2):
                return AIMessage(
                    content="",
                    tool_calls=[{
                        "id": f"tc-{call_idx}",
                        "name": "search_logs",
                        "args": {
                            "service": "checkout-service",
                            "query": f"nonexistent_token_{call_idx}",
                            "time_range": {"start": "2026-11-16T10:50:00Z", "end": "2026-11-16T11:05:00Z"},
                        },
                    }],
                    usage_metadata={"input_tokens": 100, "output_tokens": 30, "total_tokens": 130},
                )
            if call_idx == 3:
                # Simulate missing required fields (ValidationError) on finalization -> triggers repair
                return AIMessage(
                    content='{"summary":"Incomplete JSON missing status"}',
                    usage_metadata={"input_tokens": 120, "output_tokens": 20, "total_tokens": 140},
                )
            return AIMessage(
                content=valid_json,
                usage_metadata={"input_tokens": 150, "output_tokens": 45, "total_tokens": 195},
            )

    class _ChatAg:
        def bind_tools(self, _tools, **_kw):
            return _BoundAg()
        def invoke(self, msgs, **kwargs):
            return _BoundAg().invoke(msgs, **kwargs)

    def _fake_ag_get_chat_model(_settings, **kwargs):
        ag_captured.append(dict(kwargs))
        return _ChatAg()

    monkeypatch.setattr(ag_mod, "get_chat_model", _fake_ag_get_chat_model)
    ag_report = run_agentic_investigation(
        sc_env,
        investigation_id="inv-nv-ag",
        settings=nvidia_settings,
        max_model_calls=5,
        max_total_tokens=30_000,
    )
    assert ag_report.execution_status == ExecutionStatus.COMPLETED
    assert len(ag_captured) == 4
    assert "reasoning_budget" not in ag_captured[0]
    assert "reasoning_budget" not in ag_captured[1]
    assert ag_captured[2]["reasoning_budget"] == 0
    assert ag_captured[2]["max_tokens"] >= 2000
    assert ag_captured[3]["reasoning_budget"] == 0
    assert ag_captured[3]["max_tokens"] >= 2000
    # Finalization prompt explicitly reminds model of diagnosis_status and confidence
    final_user_prompt = str(ag_messages[2][-1].content)
    assert "diagnosis_status" in final_user_prompt and "confidence" in final_user_prompt


def test_causal_qualification_preserves_grounded_details_and_downgrades_unconfirmed_without_error_label():
    # 1. Grounded mechanism + concrete error class preserves mechanism/evidence nouns while hedging causal verb
    pool_log = EvidenceRecord(
        evidence_id="ev-pool-1",
        source_type="log",
        source="checkout-service",
        summary="ConnectionAcquireTimeout on orders-primary",
        content="ConnectionAcquireTimeout: pool=orders-primary timeout_ms=3000 active=50/50 queued=29",
        metadata={"error_type": "ConnectionAcquireTimeout", "environment": "demo"},
    )
    rps_metric = EvidenceRecord(
        evidence_id="ev-rps-1",
        source_type="metric",
        source="checkout-service",
        summary="request_rate_rps: peak 310, latest 310",
        content='{"metric": "request_rate_rps", "value": 310, "series_peak": 310}',
        metadata={"metric_name": "request_rate_rps", "value": 310, "series_peak": 310, "environment": "demo"},
    )
    db_pool_metric = EvidenceRecord(
        evidence_id="ev-dbp-1",
        source_type="trace",
        source="checkout-service",
        summary="db.pool.acquire span 3000ms timeout",
        content='{"span": "db.pool.acquire", "duration_ms": 3000, "db": "orders-primary"}',
        metadata={"environment": "demo"},
    )
    grounded_report = validate_and_finalize_report(
        investigation_id="inv-hedge-1",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-hedge-1", source="checkout-service", environment="demo"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.9,
            summary="Elevated request demand saturated the checkout-service connection pool, causing ConnectionAcquireTimeout errors.",
            root_cause="Increased request demand on checkout-service exhausted the database connection pool, causing ConnectionAcquireTimeout failures.",
            observed_facts=["[ev-pool-1] ConnectionAcquireTimeout on orders-primary active=50/50.", "[ev-rps-1] request_rate_rps peaked at 310."],
            supporting_evidence_ids=["ev-pool-1", "ev-rps-1", "ev-dbp-1"],
            recommended_remediation=["Inspect connection pool sizing on checkout-service."],
        ),
        retrieved_evidence=[pool_log, rps_metric, db_pool_metric],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=3),
    )
    assert grounded_report.diagnosis_status == DiagnosisStatus.LIKELY
    assert grounded_report.confidence <= 0.65
    assert "unjustified_causal_claim_qualified" in grounded_report.guardrail_decision.tags
    assert "request demand" in (grounded_report.root_cause or "").lower()
    assert "connection pool" in (grounded_report.root_cause or "").lower()
    assert "connectionacquiretimeout" in (grounded_report.root_cause or "").lower()
    assert "causing" not in (grounded_report.root_cause or "").lower()
    assert "causing" not in grounded_report.summary.lower()

    # 2. No error_label (generic diagnostic failure): unconfirmed relationship downgrades to inconclusive (root_cause=None, conf<=0.50)
    generic_log = EvidenceRecord(
        evidence_id="ev-gen-1",
        source_type="log",
        source="checkout-service",
        summary="database operation failed",
        content="POST /api/v1/checkout status=500 database operation failed",
        metadata={"environment": "demo"},
    )
    unconfirmed_report = validate_and_finalize_report(
        investigation_id="inv-hedge-2",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-hedge-2", source="checkout-service", environment="demo"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.75,
            summary="Checkout failures were caused by database operation failure.",
            root_cause="Checkout failures caused by database operation failure.",
            observed_facts=["[ev-gen-1] database operation failed with status 500."],
            supporting_evidence_ids=["ev-gen-1"],
            recommended_remediation=["Inspect checkout-service logs."],
        ),
        retrieved_evidence=[generic_log],
        unavailable_signals=["checkout-service traces"],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=3),
    )
    assert unconfirmed_report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert unconfirmed_report.root_cause is None
    assert unconfirmed_report.confidence <= 0.50
    assert "relationship to the reported impact is unconfirmed" in unconfirmed_report.summary.lower()
    assert "unjustified_causal_claim_qualified" in unconfirmed_report.guardrail_decision.tags
