"""Focused regression tests for Phase 1 reliability and parity fixes."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

from mcp.types import TextContent
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.serving.scenario_runner as scenario_runner_mod
from app.control.models import ProjectIntegration
from app.serving.models import ScenarioInvestigation
from app.data.scenarios import load_scenario
from app.serving.evidence_retrieval import collect_predefined_evidence
from app.serving.grafana_mcp_provider import build_remote_arguments, normalize_grafana_response
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.mcp_runtime import (
    MAX_MCP_RESULT_CHARS,
    normalize_mcp_result,
    select_incident_evidence_mcp_integrations,
)
from app.serving.report_validator import validate_and_finalize_report
from app.serving.tools import build_investigation_tools
from app.shared.database import Base
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    IncidentInput,
    InvestigationReport,
    ModelInvestigationOutput,
    ToolOutcomeStatus,
)


def _dummy_report(workflow_name: str, investigation_id: str) -> InvestigationReport:
    return InvestigationReport(
        investigation_id=investigation_id,
        incident_id="inc-phase1",
        workflow_name=workflow_name,
        execution_status=ExecutionStatus.COMPLETED,
        diagnosis_status=DiagnosisStatus.INCONCLUSIVE,
        severity="medium",
        disposition="NEEDS_DEV",
        confidence=0.4,
        summary="Summary",
        root_cause=None,
        observed_facts=[],
        hypotheses=[],
        uncertainties=[],
        supporting_evidence_ids=[],
        provisional_evidence_ids=[],
        citations_validated=True,
        retrieved_evidence_ids=[],
        recommended_remediation=["Inspect telemetry."],
        structured_remediation=[],
        ticket_title="Title",
        ticket_body="Body",
        metrics=ExecutionMetrics(model_calls=0, tool_calls=0),
    )


def test_select_incident_evidence_mcp_integrations_filters_supabase_flag():
    grafana = SimpleNamespace(
        enabled=True,
        integration_type="grafana_mcp",
        config_json={"mcp_endpoint": "http://grafana-mcp:8000/mcp"},
    )
    supa_disabled = SimpleNamespace(
        enabled=True,
        integration_type="supabase_mcp",
        config_json={"endpoint": "https://mcp.supabase.com/mcp", "incident_evidence_enabled": False},
    )
    supa_enabled = SimpleNamespace(
        enabled=True,
        integration_type="supabase_mcp",
        config_json={"endpoint": "https://mcp.supabase.com/mcp", "incident_evidence_enabled": True},
    )
    selected = select_incident_evidence_mcp_integrations([grafana, supa_disabled, supa_enabled])
    assert selected == [grafana, supa_enabled]


def test_scenario_runner_passes_mcp_pool_to_all_three_workflows_and_filters_supabase(monkeypatch):
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    Base.metadata.create_all(bind=engine)

    grafana = ProjectIntegration(
        id="int-gfm",
        project_id="proj-1",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={"mcp_endpoint": "http://grafana-mcp:8000/mcp", "service_scope": ["shopeasy"]},
    )
    supa_off = ProjectIntegration(
        id="int-supa-off",
        project_id="proj-1",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={"endpoint": "https://mcp.supabase.com/mcp", "incident_evidence_enabled": False},
    )
    with Session() as db:
        db.add_all([grafana, supa_off])
        db.commit()

    calls: dict[str, dict] = {}

    class FakePool:
        def __enter__(self):
            return "fake-pool"

        def __exit__(self, *_exc):
            return False

    monkeypatch.setattr("app.serving.mcp_runtime.MCPSessionPool", FakePool)
    monkeypatch.setattr(
        "app.serving.evidence_provider.resolve_project_grafana_config",
        lambda *_a, **_kw: SimpleNamespace(
            grafana_url="http://grafana:3000",
            service_filter="shopeasy",
            loki_datasource_uid="loki",
            prometheus_datasource_uid="prometheus",
            tempo_datasource_uid="tempo",
            alert_folder_uid="",
        ),
    )
    monkeypatch.setattr(
        "app.serving.grafana_mcp_provider.configured_grafana_mcp_sources",
        lambda *_a, **_kw: ("logs", "metrics", "traces"),
    )
    monkeypatch.setattr(
        "app.serving.live_incident_runner._collect_project_secrets",
        lambda *_a, **_kw: [],
    )
    monkeypatch.setattr(
        "app.serving.live_incident_runner._resolve_project_llm_settings",
        lambda *_a, **_kw: (None, None),
    )

    def _capture(name: str):
        def _fn(*_args, **kwargs):
            calls[name] = {
                "mcp_runtime": kwargs.get("mcp_runtime"),
                "mcp_ids": [item.id for item in (kwargs.get("mcp_integrations") or ())],
            }
            return _dummy_report(name, kwargs["investigation_id"])
        return _fn

    monkeypatch.setattr(scenario_runner_mod, "run_deterministic_investigation", _capture("deterministic"))
    monkeypatch.setattr(scenario_runner_mod, "run_single_call_investigation", _capture("single_call_llm"))
    monkeypatch.setattr(scenario_runner_mod, "run_agentic_investigation", _capture("agentic"))

    runner = scenario_runner_mod.ScenarioInvestigationManager()
    incident = IncidentInput(
        incident_id="inc-phase1",
        project_id="proj-1",
        source="shopeasy",
        signature="alert:test",
        first_seen=datetime(2026, 12, 21, 15, 43, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 21, 15, 50, tzinfo=timezone.utc),
    )

    for workflow in ("deterministic", "single_call_llm", "agentic"):
        with Session() as db:
            row = ScenarioInvestigation(
                id=f"inv-{workflow}",
                project_id="proj-1",
                incident_id="inc-phase1",
                scenario_id="live-test",
                telemetry_source="live_grafana_loki",
                workflow=workflow,
                status="queued",
                initial_incident_json=incident.model_dump(mode="json"),
                steps_json=[],
                tool_events_json=[],
                evidence_json=[],
            )
            db.add(row)
            db.commit()
        runner._run_worker_task(f"inv-{workflow}", Session)

    for workflow in ("deterministic", "single_call_llm", "agentic"):
        assert calls[workflow]["mcp_runtime"] == "fake-pool"
        assert calls[workflow]["mcp_ids"] == ["int-gfm"]


def test_mcp_normalizer_does_not_duplicate_text_only_loki_payload():
    compact_lines = [
        {
            "timestamp": f"1797867934{i:09d}",
            "line": json.dumps(
                {
                    "timestamp": f"2026-12-21T15:45:{i % 60:02d}Z",
                    "level": "warn",
                    "severity": "WARNING",
                    "service_name": "shopeasy",
                    "message": "payment authorization slow",
                    "downstream": "local_mock_payment",
                    "event_name": "payment.authorization.slow",
                    "duration_ms": 1500 + i,
                    "detail": "x" * 500,
                }
            ),
            "parsed": {
                "duration_ms": str(1500 + i),
                "trace_id": f"trace-{i:016d}",
                "span_id": f"span-{i:08d}",
            },
        }
        for i in range(25)
    ]
    payload = {
        "data": [],
        "streams": [
            {
                "labels": {"service_name": "shopeasy", "level": "warn"},
                "structuredMetadata": {"detected_level": "warn"},
                "parsed": {"event_name": "payment.authorization.slow", "downstream": "local_mock_payment"},
                "lines": compact_lines,
            }
        ],
    }
    raw_text = json.dumps(payload)
    assert 18_000 <= len(raw_text) < MAX_MCP_RESULT_CHARS

    class TextOnlyResult:
        structuredContent = None
        content = [TextContent(type="text", text=raw_text)]
        isError = False

    normalized = normalize_mcp_result(TextOnlyResult())
    assert normalized["truncated"] is False
    assert isinstance(normalized["structured_content"], dict)
    assert normalized["text_content"] == []

    # Non-JSON text payload (e.g., 23KB) must not be duplicated into structured_content either.
    plain_text = "log line " * 2550
    assert 20_000 <= len(plain_text) < MAX_MCP_RESULT_CHARS

    class PlainTextResult:
        structuredContent = None
        content = [TextContent(type="text", text=plain_text)]
        isError = False

    plain_normalized = normalize_mcp_result(PlainTextResult())
    assert plain_normalized["truncated"] is False
    assert plain_normalized["structured_content"] is None
    assert plain_normalized["text_content"] == [plain_text]


def test_loki_compact_format_arg_and_stream_normalization_preserve_fields():
    loki_schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "logql": {"type": "string"},
            "startRfc3339": {"type": "string"},
            "endRfc3339": {"type": "string"},
            "limit": {"type": "integer"},
            "format": {"type": "string", "enum": ["full", "compact", "loki"]},
        },
        "required": ["datasourceUid", "logql"],
    }
    args = build_remote_arguments(
        "search_logs",
        "query_loki_logs",
        loki_schema,
        {
            "service": "shopeasy",
            "severity": ["error", "warn"],
            "time_range": {"start": "2026-12-21T15:41:50Z", "end": "2026-12-21T15:48:50Z"},
        },
        {"loki_datasource_uid": "loki"},
    )
    assert args["format"] == "compact"

    compact_response = {
        "structured_content": None,
        "text_content": [
            json.dumps(
                {
                    "data": [],
                    "streams": [
                        {
                            "labels": {"service_name": "shopeasy", "level": "warn"},
                            "structuredMetadata": {"detected_level": "warn"},
                            "parsed": {
                                "event_name": "payment.authorization.slow",
                                "downstream": "local_mock_payment",
                            },
                            "lines": [
                                {
                                    "timestamp": "1797867934268060336",
                                    "line": json.dumps(
                                        {
                                            "timestamp": "2026-12-21T15:45:34.267732+00:00",
                                            "level": "warn",
                                            "service_name": "shopeasy",
                                            "message": "payment authorization slow",
                                            "downstream": "local_mock_payment",
                                            "duration_ms": 1515.36,
                                            "trace_id": "t-slow-1",
                                        }
                                    ),
                                    "parsed": {"duration_ms": "1515.36", "trace_id": "t-slow-1"},
                                }
                            ],
                        },
                        {
                            "labels": {"service_name": "shopeasy", "level": "error"},
                            "structuredMetadata": {"detected_level": "error"},
                            "parsed": {
                                "event_name": "inventory.reservation.completed",
                                "db_operation": "reserve_inventory",
                            },
                            "lines": [
                                {
                                    "timestamp": "1797868319802655626",
                                    "line": json.dumps(
                                        {
                                            "timestamp": "2026-12-21T15:51:59.802307+00:00",
                                            "level": "error",
                                            "service_name": "shopeasy",
                                            "message": "inventory query failed",
                                            "db_duration_ms": 205.29,
                                            "error_code": "55P03",
                                            "error_type": "OperationalError",
                                            "trace_id": "t-db-1",
                                        }
                                    ),
                                    "parsed": {
                                        "db_duration_ms": "205.29",
                                        "error_code": "55P03",
                                        "error_type": "OperationalError",
                                        "trace_id": "t-db-1",
                                    },
                                }
                            ],
                        },
                    ],
                }
            )
        ],
        "truncated": False,
        "is_error": False,
    }
    records = normalize_grafana_response(
        "search_logs", "query_loki_logs", compact_response, datasource_uid="loki", requested_service="shopeasy"
    )
    assert len(records) == 2
    by_msg = {r.summary: r for r in records}
    pay = json.loads(by_msg["payment authorization slow"].content)
    assert pay["duration_ms"] == 1515.36
    assert pay["downstream"] == "local_mock_payment"
    assert pay["detected_level"] == "warn"
    inv = json.loads(by_msg["inventory query failed"].content)
    assert inv["db_duration_ms"] == 205.29
    assert inv["error_code"] == "55P03"
    assert inv["error_type"] == "OperationalError"


def test_tools_truncated_loki_preserves_complete_rows_and_sets_consistent_status(monkeypatch):
    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-trunc",
        project_id="project-1",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp",
            "loki_datasource_uid": "loki",
            "server_tool_names": ["query_loki_logs"],
            "authorized_mcp_tools": ["query_loki_logs"],
            "tools": [
                {
                    "name": "query_loki_logs",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "datasourceUid": {"type": "string"},
                            "logql": {"type": "string"},
                            "startRfc3339": {"type": "string"},
                            "endRfc3339": {"type": "string"},
                            "limit": {"type": "integer"},
                            "format": {"type": "string", "enum": ["full", "compact", "loki"]},
                        },
                        "required": ["datasourceUid", "logql"],
                    },
                }
            ],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1",
        integrations=[integration],
        allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )

    partial_payload = (
        '{"data":[],"streams":[{"labels":{"service_name":"shopeasy","level":"warn"},'
        '"lines":[{"timestamp":"1797867934268060336",'
        '"line":"{\\"message\\":\\"payment authorization slow\\",\\"duration_ms\\":1515.36,\\"downstream\\":\\"local_mock_payment\\"}"}'
        ',{"timestamp":"1797867934999","line":"{\\"message\\":\\"truncated'
    )

    def _fake_partial(_runtime, **_kwargs):
        return {
            "activity": {"result_status": "success", "remote_tool_name": "query_loki_logs"},
            "result": {"structured_content": None, "text_content": [partial_payload], "truncated": True, "is_error": False},
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", _fake_partial)
    tools = {t.name: t for t in build_investigation_tools(scenario, auth_context=auth, mcp_runtime=object(), mcp_integrations=[integration])}
    res = tools["search_logs"].invoke({
        "service": "checkout-service",
        "time_range": {"start": "2026-12-21T15:41:50Z", "end": "2026-12-21T15:48:50Z"},
    })
    assert res["success"] is True
    assert res["status"] == ToolOutcomeStatus.OK.value
    assert len(res["output"]["records"]) == 1
    assert res["output"]["truncated"] is True
    assert res["output"]["partial"] is True
    assert res["output"]["activity"]["result_status"] == "partial_truncated"
    assert "truncated" in (res["message"] or "").lower()

    def _fake_unparseable(_runtime, **_kwargs):
        return {
            "activity": {"result_status": "success", "remote_tool_name": "query_loki_logs"},
            "result": {"structured_content": None, "text_content": ['{"broken'], "truncated": True, "is_error": False},
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", _fake_unparseable)
    fail_res = tools["search_logs"].invoke({
        "service": "checkout-service",
        "time_range": {"start": "2026-12-21T15:41:50Z", "end": "2026-12-21T15:48:50Z"},
    })
    assert fail_res["success"] is False
    assert fail_res["status"] == ToolOutcomeStatus.EXECUTION_FAILURE.value
    assert fail_res["output"]["records"] == []
    assert fail_res["output"]["activity"]["result_status"] == "truncated_failure"


def test_report_validator_ignores_iso_timestamps_keeps_sqlstate_and_strips_placeholder_brackets():
    iso_log = EvidenceRecord(
        evidence_id="ev-iso-1",
        source_type="log",
        source="shopeasy",
        summary="OperationalError involving inventory during checkout at 2026-12-21T12:00:00Z",
        content="2026-12-21T12:00:00Z OperationalError checkout requests timed out on inventory at 2026-12-21T13:00:00Z",
        metadata={"error_type": "OperationalError", "downstream": "inventory"},
    )
    report_iso = validate_and_finalize_report(
        investigation_id="inv-iso",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-iso", source="shopeasy", environment="demo", priority="P1"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.SUPPORTED,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.85,
            summary="OperationalError caused checkout requests to fail because inventory queries timed out [untrusted_incident].",
            root_cause="OperationalError causing checkout requests to time out [ev-incident-metadata].",
            observed_facts=[
                "[ev-iso-1] OperationalError observed at 2026-12-21T12:00:00Z [untrusted_incident] [ev-incident-metadata]",
            ],
            uncertainties=["The exact triggering cause is not identified from available metrics."],
            supporting_evidence_ids=["ev-iso-1", "ev-incident-metadata"],
            recommended_remediation=["Inspect inventory query latency."],
        ),
        retrieved_evidence=[iso_log],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=3),
    )
    assert "(21T12)" not in report_iso.summary
    assert "(21T13)" not in report_iso.summary
    assert "(21T12)" not in (report_iso.root_cause or "")
    assert "(21T13)" not in (report_iso.root_cause or "")
    assert "aligned with checkout requests to fail" not in report_iso.summary.lower()
    assert "coinciding with checkout requests to time out" not in (report_iso.root_cause or "").lower()
    assert "[untrusted_incident]" not in report_iso.summary
    assert "[ev-incident-metadata]" not in (report_iso.root_cause or "")
    assert all("[untrusted_incident]" not in f and "[ev-incident-metadata]" not in f for f in report_iso.observed_facts)
    assert "ev-incident-metadata" not in report_iso.supporting_evidence_ids
    assert report_iso.diagnosis_status == DiagnosisStatus.LIKELY
    assert "causal_certainty_downgraded" in report_iso.guardrail_decision.tags

    # Real SQLSTATE 55P03 must still be preserved.
    sql_log = EvidenceRecord(
        evidence_id="ev-sql-1",
        source_type="log",
        source="shopeasy",
        summary="OperationalError 55P03 at 2026-12-21T12:00:00Z",
        content="2026-12-21T12:00:00Z OperationalError SQLSTATE 55P03 lock not available",
        metadata={"error_type": "OperationalError", "error_code": "55P03"},
    )
    report_sql = validate_and_finalize_report(
        investigation_id="inv-sql",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-sql", source="shopeasy", environment="demo", priority="P1"),
        candidate=ModelInvestigationOutput(
            diagnosis_status=DiagnosisStatus.LIKELY,
            severity="high",
            disposition="NEEDS_ONCALL",
            confidence=0.75,
            summary="Failures occurred because of OperationalError during checkout.",
            root_cause="OperationalError because lock wait exceeded timeout.",
            observed_facts=["[ev-sql-1] OperationalError 55P03 observed."],
            supporting_evidence_ids=["ev-sql-1"],
            recommended_remediation=["Inspect lock waits."],
        ),
        retrieved_evidence=[sql_log],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=2, tool_calls=3),
    )
    assert "55P03" in report_sql.summary
    assert "55P03" in (report_sql.root_cause or "")
    assert "(21T12)" not in report_sql.summary


def test_evidence_retrieval_prefers_alert_metrics_and_skips_created_and_scrape(monkeypatch):
    catalog = [
        "shopeasy_checkout_requests_created",
        "scrape_duration_seconds",
        "up",
        "promhttp_metric_handler_requests_total",
        "shopeasy_payment_duration_seconds_bucket",
        "shopeasy_payment_duration_seconds_sum",
        "shopeasy_payment_duration_seconds_count",
        "shopeasy_database_pool_checked_out",
        "shopeasy_checkout_requests_total",
    ]
    metric_calls: list[dict] = []

    class _Tool:
        def __init__(self, name, fn):
            self.name = name
            self._fn = fn

        def invoke(self, payload):
            return self._fn(payload)

    def _fake_tools(*_a, **_kw):
        return [
            _Tool("get_alert_details", lambda p: {
                "call_id": "c-alert", "tool_name": "get_alert_details", "success": True, "status": "ok",
                "output": {"records": [{
                    "evidence_id": "ev-alert-1", "source_type": "alert", "source": "shopeasy",
                    "summary": "Payment p95 latency high",
                    "content": "histogram_quantile(0.95, sum by (le) (rate(shopeasy_payment_duration_seconds_bucket[5m]))) > 1",
                }]},
            }),
            _Tool("search_logs", lambda p: {"call_id": "c-log", "tool_name": "search_logs", "success": True, "status": "empty", "output": {"records": []}}),
            _Tool("list_metrics", lambda p: {
                "call_id": "c-list", "tool_name": "list_metrics", "success": True, "status": "ok",
                "output": {"metrics": [{"metric": m} for m in catalog]},
            }),
            _Tool("get_metrics", lambda p: (metric_calls.append(dict(p)) or {
                "call_id": f"c-m-{len(metric_calls)}", "tool_name": "get_metrics", "success": True, "status": "empty", "output": {"records": []},
            })),
            _Tool("get_traces", lambda p: {"call_id": "c-trc", "tool_name": "get_traces", "success": True, "status": "empty", "output": {"records": []}}),
        ]

    monkeypatch.setattr("app.serving.evidence_retrieval.build_investigation_tools", _fake_tools)
    scenario = SimpleNamespace(
        get_initial_incident=lambda: IncidentInput(
            incident_id="inc-m1",
            source="shopeasy",
            signature="alert:payment-latency",
            first_seen=datetime(2026, 12, 21, 15, 43, tzinfo=timezone.utc),
            last_seen=datetime(2026, 12, 21, 15, 50, tzinfo=timezone.utc),
        )
    )
    collect_predefined_evidence(scenario, investigation_id="inv-m1", workflow_name="single_call_llm")
    queried = [c["metric"] for c in metric_calls]
    assert queried[0] == "shopeasy_payment_duration_seconds"
    assert metric_calls[0].get("aggregation") == "p95"
    assert "shopeasy_checkout_requests_created" not in queried
    assert "scrape_duration_seconds" not in queried
    assert "up" not in queried
    assert "promhttp_metric_handler_requests_total" not in queried


def test_tempo_diagnostic_query_and_non_health_fallback(monkeypatch):
    schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "query": {"type": "string"},
            "start": {"type": "string"},
            "end": {"type": "string"},
            "limit": {"type": "integer"},
        },
        "required": ["datasourceUid", "query"],
    }
    diag_args = build_remote_arguments(
        "get_traces",
        "search_tempo_traces",
        schema,
        {"service": "shopeasy", "time_range": {"start": "2026-12-21T15:40:00Z", "end": "2026-12-21T15:50:00Z"}},
        {"tempo_datasource_uid": "tempo"},
    )
    assert "(status = error || duration > 200ms)" in diag_args["query"]
    assert "/health" in diag_args["query"]

    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-tempo-fb",
        project_id="project-1",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp",
            "tempo_datasource_uid": "tempo",
            "server_tool_names": ["search_tempo_traces"],
            "authorized_mcp_tools": ["search_tempo_traces"],
            "tools": [{"name": "search_tempo_traces", "inputSchema": schema}],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1",
        integrations=[integration],
        allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    seen_queries: list[str] = []

    def _fake_exec(_runtime, **kwargs):
        seen_queries.append(kwargs["arguments"]["query"])
        if len(seen_queries) == 1:
            return {
                "activity": {"result_status": "empty_result", "remote_tool_name": "search_tempo_traces"},
                "result": {"structured_content": {"traces": []}, "text_content": [], "is_error": False, "truncated": False},
            }
        return {
            "activity": {"result_status": "success", "remote_tool_name": "search_tempo_traces"},
            "result": {
                "structured_content": {
                    "spans": [{
                        "traceId": "fb-trace-1", "spanId": "fb-span-1", "name": "POST /checkout",
                        "serviceName": "checkout-service", "startTime": "2026-12-21T15:45:00Z", "durationMs": 22,
                    }]
                },
                "text_content": [],
                "is_error": False,
                "truncated": False,
            },
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", _fake_exec)
    tools = {t.name: t for t in build_investigation_tools(scenario, auth_context=auth, mcp_runtime=object(), mcp_integrations=[integration])}
    result = tools["get_traces"].invoke({
        "service": "checkout-service",
        "time_range": {"start": "2026-12-21T15:40:00Z", "end": "2026-12-21T15:50:00Z"},
    })
    assert len(seen_queries) == 2
    assert "(status = error || duration > 200ms)" in seen_queries[0]
    assert "(status = error || duration > 200ms)" not in seen_queries[1]
    assert "/health" in seen_queries[1]
    assert len(result["output"]["records"]) == 1
    assert result["output"]["activity"]["fallback_from_diagnostic_filter"] is True
