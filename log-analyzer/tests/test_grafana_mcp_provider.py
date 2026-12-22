from __future__ import annotations

from app.serving.grafana_mcp_provider import (
    GrafanaMCPMappingError,
    build_remote_arguments,
    configured_grafana_mcp_sources,
    normalize_grafana_response,
    select_remote_tool,
)
from types import SimpleNamespace
from datetime import datetime, timezone

from app.data.scenarios import load_scenario
from app.control.models import ProjectIntegration
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.tools import TimeRange, _effective_live_time_range, build_investigation_tools
from app.serving.evidence_provider import GrafanaLiveProvider
from app.data.ingestion.grafana_connector import GrafanaConfig
from app.serving import mcp_discovery
from app.serving.evidence_aggregation import aggregate_evidence_records, compact_evidence_record_for_llm
from app.serving.live_incident_runner import _alert_history_context
from app.shared.schemas import IncidentInput, ToolOutcomeStatus


def test_selects_only_discovered_grafana_capability_and_prefers_trace_id_tool():
    assert select_remote_tool("search_logs", {"query_loki_logs"}) == "query_loki_logs"
    assert select_remote_tool("search_logs", {"query_prometheus"}) is None
    assert select_remote_tool("get_traces", {"search_tempo_traces", "get_tempo_trace"}, {"trace_id": "a"}) == "get_tempo_trace"
    assert select_remote_tool("get_traces", {"search_tempo_traces"}, {"trace_id": "a"}) is None


def test_saved_registered_mcp_tool_allowlist_drives_available_telemetry_sources():
    integration = SimpleNamespace(
        integration_type="grafana_mcp", enabled=True,
        config_json={
            "mcp_endpoint": "http://grafana-mcp:8000/mcp",
            "server_tool_names": ["query_loki_logs", "query_prometheus", "search_tempo_traces"],
            "authorized_mcp_tools": ["query_loki_logs", "query_prometheus", "search_tempo_traces", "alerting_rules_read"],
        },
    )
    assert configured_grafana_mcp_sources([integration]) == {"logs", "metrics", "traces"}


def test_live_provider_exposes_metrics_when_authorized_grafana_mcp_has_prometheus():
    scenario = load_scenario("ecom-inc-01")
    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="project-1"),
        incident=scenario.get_initial_incident(),
        grafana_config=GrafanaConfig("https://grafana.invalid", "token", "checkout-service"),
        allowed_services=scenario.allowed_services,
        available_sources={"logs", "metrics", "traces"},
    )
    assert not provider.is_source_unavailable("metrics")
    assert not provider.is_metric_unavailable("checkout-service", "request_rate")


def test_live_provider_preserves_an_empty_discovered_tool_allowlist():
    scenario = load_scenario("ecom-inc-01")
    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="project-1"),
        incident=scenario.get_initial_incident(),
        grafana_config=GrafanaConfig("https://grafana.invalid", "token", "checkout-service"),
        allowed_services=scenario.allowed_services,
        available_sources=set(),
    )
    assert provider.is_source_unavailable("logs")
    assert provider.is_source_unavailable("metrics")
    assert provider.is_metric_unavailable("checkout-service", "request_rate")


def test_get_metrics_rejects_unknown_name_with_close_discovered_matches():
    scenario = load_scenario("ecom-inc-01")
    scenario.list_metrics = lambda *, service: [{"metric": "request_latency_seconds"}]
    tools = {tool.name: tool for tool in build_investigation_tools(scenario)}
    service = scenario.allowed_services[0]
    tools["list_metrics"].invoke({"service": service})
    response = tools["get_metrics"].invoke({
        "service": service,
        "metric": "request_latncy_seconds",
        "time_range": {
            "start": datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc),
            "end": datetime(2026, 12, 15, 10, 5, tzinfo=timezone.utc),
        },
    })
    assert response["status"] == "invalid_query"
    assert "Unknown metric" in response["error"]
    assert "Close matches" in response["error"]


def test_loki_mapping_uses_service_literal_time_window_and_authorized_datasource():
    schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"}, "logql": {"type": "string"},
            "startRfc3339": {"type": "string"}, "endRfc3339": {"type": "string"},
            "limit": {"type": "integer"},
        },
        "required": ["datasourceUid", "logql", "startRfc3339", "endRfc3339"],
    }
    request = {
        "service": "checkout", "query": 'payment "warning',
        "time_range": {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:05:00Z"},
    }
    args = build_remote_arguments("search_logs", "query_loki_logs", schema, request, {"loki_datasource_uid": "loki"})
    assert args["datasourceUid"] == "loki"
    assert args["logql"].startswith('{service_name="shopeasy"} |= ')
    assert args["startRfc3339"] == request["time_range"]["start"]
    assert args["limit"] == 20


def test_loki_mapping_confirms_null_word_is_literal_and_omitted_query_adds_no_filter():
    schema = {
        "type": "object",
        "properties": {"datasourceUid": {}, "logql": {}, "startRfc3339": {}, "endRfc3339": {}},
        "required": ["datasourceUid", "logql", "startRfc3339", "endRfc3339"],
    }
    base = {
        "service": "checkout",
        "time_range": {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:05:00Z"},
    }
    query = build_remote_arguments(
        "search_logs", "query_loki_logs", schema, {**base, "query": "None"}, {"loki_datasource_uid": "loki"}
    )
    omitted = build_remote_arguments(
        "search_logs", "query_loki_logs", schema, base, {"loki_datasource_uid": "loki"}
    )
    assert query["logql"] == '{service_name="shopeasy"} |= "None"'
    assert omitted["logql"] == '{service_name="shopeasy"}'


def test_no_llm_tool_pipeline_sends_generated_logql_and_normalizes_remote_response(monkeypatch):
    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-1", project_id="project-1", integration_type="grafana_mcp", enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp", "loki_datasource_uid": "loki",
            "server_tool_names": ["query_loki_logs"], "authorized_mcp_tools": ["query_loki_logs"],
            "tools": [{
                "name": "query_loki_logs", "inputSchema": {
                    "type": "object", "properties": {
                        "datasourceUid": {"type": "string"}, "logql": {"type": "string"},
                        "startRfc3339": {"type": "string"}, "endRfc3339": {"type": "string"},
                    }, "required": ["datasourceUid", "logql", "startRfc3339", "endRfc3339"],
                },
            }],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1", integrations=[integration], allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    captured = {}

    def fake_execute(_runtime, **kwargs):
        captured.update(kwargs)
        return {
            "activity": {"result_status": "success", "arguments": kwargs["arguments"], "remote_tool_name": kwargs["tool_name"]},
            "result": {"structured_content": {"data": [{
                "timestamp": "2026-12-16T10:01:00Z", "line": '{"service_name":"checkout-service","level":"error","message":"payment timeout"}',
            }]}},
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", fake_execute)
    tools = {tool.name: tool for tool in build_investigation_tools(
        scenario, investigation_id="inv-contract", auth_context=auth, mcp_runtime=object(),
        mcp_integrations=[integration],
    )}
    result = tools["search_logs"].invoke({
        "service": "checkout-service",
        "time_range": {"start": datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), "end": datetime(2026, 12, 16, 10, 5, tzinfo=timezone.utc)},
        "severity": ["error", "warn"],
    })
    assert captured["arguments"]["logql"] == '{service_name="shopeasy"} | json | severity=~"(?i)(?:error|warn)" or level=~"(?i)(?:error|warn)"'
    assert captured["authorization_arguments"]["datasource_uid"] == "loki"
    assert result["status"] == "ok"
    assert result["output"]["records"][0]["summary"] == "payment timeout"


def test_remote_mcp_empty_error_and_truncated_results_keep_distinct_outcomes(monkeypatch):
    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-empty-errors",
        project_id="project-1",
        integration_type="grafana_mcp",
        enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp",
            "loki_datasource_uid": "loki",
            "server_tool_names": ["query_loki_logs"],
            "authorized_mcp_tools": ["query_loki_logs"],
            "tools": [{
                "name": "query_loki_logs",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "datasourceUid": {"type": "string"},
                        "logql": {"type": "string"},
                        "startRfc3339": {"type": "string"},
                        "endRfc3339": {"type": "string"},
                    },
                    "required": ["datasourceUid", "logql", "startRfc3339", "endRfc3339"],
                },
            }],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1",
        integrations=[integration],
        allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    remote_result: dict = {"structured_content": {"data": []}}

    def fake_execute(_runtime, **kwargs):
        return {
            "activity": {
                "result_status": "success",
                "arguments": kwargs["arguments"],
                "remote_tool_name": kwargs["tool_name"],
            },
            "result": remote_result.copy(),
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", fake_execute)
    tools = {tool.name: tool for tool in build_investigation_tools(
        scenario,
        investigation_id="inv-mcp-empty-errors",
        auth_context=auth,
        mcp_runtime=object(),
        mcp_integrations=[integration],
    )}
    arguments = {
        "service": scenario.allowed_services[0],
        "time_range": {
            "start": datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc),
            "end": datetime(2026, 12, 16, 10, 5, tzinfo=timezone.utc),
        },
    }

    empty = tools["search_logs"].invoke(arguments)
    assert empty["status"] == ToolOutcomeStatus.EMPTY.value
    assert empty["success"] is True
    assert empty["message"] == "MCP query returned 0 matching records."

    remote_result.clear()
    remote_result.update({"structured_content": {"data": []}, "is_error": True})
    errored = tools["search_logs"].invoke(arguments)
    assert errored["status"] == ToolOutcomeStatus.EXECUTION_FAILURE.value
    assert errored["success"] is False
    assert "error response" in errored["message"]

    remote_result.clear()
    remote_result.update({"structured_content": {"data": []}, "truncated": True})
    truncated = tools["search_logs"].invoke(arguments)
    assert truncated["status"] == ToolOutcomeStatus.EXECUTION_FAILURE.value
    assert truncated["success"] is False
    assert truncated["output"]["truncated"] is True
    assert "narrow the time range or filters" in truncated["message"]


def test_no_llm_tool_pipeline_sends_promql_and_normalizes_metric_response(monkeypatch):
    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-prom", project_id="project-1", integration_type="grafana_mcp", enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp", "prometheus_datasource_uid": "prom",
            "server_tool_names": ["query_prometheus"], "authorized_mcp_tools": ["query_prometheus"],
            "tools": [{
                "name": "query_prometheus", "inputSchema": {
                    "type": "object", "properties": {
                        "datasourceUid": {"type": "string"}, "expr": {"type": "string"},
                        "startTime": {"type": "string"}, "endTime": {"type": "string"}, "stepSeconds": {"type": "integer"},
                    }, "required": ["datasourceUid", "expr", "startTime", "endTime"],
                },
            }],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1", integrations=[integration], allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    captured = {}

    def fake_execute(_runtime, **kwargs):
        captured.update(kwargs)
        return {
            "activity": {"result_status": "success", "remote_tool_name": kwargs["tool_name"]},
            "result": {"structured_content": {"data": [{
                "metric": {"instance": "shopeasy:8001"},
                "values": [[1797388980, "4.8"], [1797389010, "7.3"]],
            }]}},
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", fake_execute)
    tools = {tool.name: tool for tool in build_investigation_tools(
        scenario, auth_context=auth, mcp_runtime=object(), mcp_integrations=[integration],
    )}
    result = tools["get_metrics"].invoke({
        "service": "checkout-service", "metric": "p95",
        "time_range": {"start": datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), "end": datetime(2026, 12, 16, 10, 5, tzinfo=timezone.utc)},
    })
    assert captured["tool_name"] == "query_prometheus"
    assert captured["arguments"]["datasourceUid"] == "prom"
    assert "histogram_quantile(0.95" in captured["arguments"]["expr"]
    assert captured["authorization_arguments"]["datasource_uid"] == "prom"
    record = result["output"]["records"][0]
    assert record["source_type"] == "metric"
    assert record["metadata"]["value"] == "7.3"
    assert record["timestamp"] == "2026-12-16T02:43:30Z"


def test_no_llm_tool_pipeline_sends_traceql_and_normalizes_trace_response(monkeypatch):
    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-tempo", project_id="project-1", integration_type="grafana_mcp", enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp", "tempo_datasource_uid": "tempo",
            "server_tool_names": ["search_tempo_traces"], "authorized_mcp_tools": ["search_tempo_traces"],
            "tools": [{
                "name": "search_tempo_traces", "inputSchema": {
                    "type": "object", "properties": {
                        "datasourceUid": {"type": "string"}, "query": {"type": "string"},
                        "startRfc3339": {"type": "string"}, "endRfc3339": {"type": "string"}, "limit": {"type": "integer"},
                    }, "required": ["datasourceUid", "query", "startRfc3339", "endRfc3339"],
                },
            }],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1", integrations=[integration], allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    captured = {}

    def fake_execute(_runtime, **kwargs):
        captured.update(kwargs)
        return {
            "activity": {"result_status": "success", "remote_tool_name": kwargs["tool_name"]},
            "result": {"structured_content": {"spans": [{
                "traceId": "trace-123", "spanId": "span-4", "name": "POST /checkout",
                "serviceName": "checkout-service", "startTime": "2026-12-16T10:02:00Z",
                "durationMs": 410, "status": {"code": "ERROR"},
            }]}},
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", fake_execute)
    tools = {tool.name: tool for tool in build_investigation_tools(
        scenario, auth_context=auth, mcp_runtime=object(), mcp_integrations=[integration],
    )}
    result = tools["get_traces"].invoke({
        "service": "checkout-service",
        "time_range": {"start": datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), "end": datetime(2026, 12, 16, 10, 5, tzinfo=timezone.utc)},
    })
    assert captured["tool_name"] == "search_tempo_traces"
    assert captured["arguments"]["datasourceUid"] == "tempo"
    assert 'service.name = "shopeasy"' in captured["arguments"]["query"]
    assert captured["authorization_arguments"]["datasource_uid"] == "tempo"
    record = result["output"]["records"][0]
    assert record["source_type"] == "trace"
    assert record["metadata"]["trace_id"] == "trace-123"
    assert record["metadata"]["span_id"] == "span-4"


def test_query_mapping_fails_closed_without_datasource_or_schema_scope():
    schema = {"type": "object", "properties": {"query": {"type": "string"}, "datasourceUid": {"type": "string"}}}
    request = {"service": "checkout", "metric": "request_latency_seconds", "time_range": {"start": "a", "end": "b"}}
    try:
        build_remote_arguments("get_metrics", "query_prometheus", schema, request, {})
    except GrafanaMCPMappingError as exc:
        assert "datasource UID" in str(exc)
    else:
        raise AssertionError("missing datasource scope was not rejected")


def test_metric_mapping_uses_metric_name_and_bounded_scope():
    schema = {"type": "object", "properties": {"datasourceUid": {}, "query": {}, "start": {}, "end": {}, "step": {}}}
    request = {"service": "shopeasy", "metric": "payment_latency_seconds", "time_range": {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:05:00Z"}}
    args = build_remote_arguments("get_metrics", "query_prometheus", schema, request, {"prometheus_datasource_uid": "prom"})
    assert args["query"] == 'payment_latency_seconds{instance="shopeasy:8001"}'
    assert args["datasourceUid"] == "prom"
    assert args["step"] == "30s"


def test_monolith_service_aliases_map_to_shopeasy_prometheus_and_tempo_identity():
    prom_schema = {"type": "object", "properties": {"datasourceUid": {}, "query": {}, "start": {}, "end": {}}}
    trace_schema = {"type": "object", "properties": {"datasourceUid": {}, "query": {}, "start": {}, "end": {}}}
    window = {"start": "2026-12-21T02:00:00Z", "end": "2026-12-21T02:05:00Z"}
    prom = build_remote_arguments(
        "get_metrics", "query_prometheus", prom_schema,
        {"service": "payment", "metric": "p95", "time_range": window},
        {"prometheus_datasource_uid": "prom"},
    )
    trace = build_remote_arguments(
        "get_traces", "search_tempo_traces", trace_schema,
        {"service": "checkout", "time_range": window},
        {"tempo_datasource_uid": "tempo"},
    )
    assert 'instance="shopeasy:8001"' in prom["query"]
    assert "shopeasy_payment_duration_seconds_bucket" in prom["query"]
    assert 'service.name = "shopeasy"' in trace["query"]


def test_alert_history_context_preserves_observed_values_and_recovery_state():
    events = [
        SimpleNamespace(
            alert_state="Alert",
            triggered_at=datetime(2026, 12, 21, 2, 18, 50, tzinfo=timezone.utc),
            received_at=datetime(2026, 12, 21, 2, 19, 7, tzinfo=timezone.utc),
            normalized_json={"state": "Alert", "starts_at": "2026-12-21T02:18:50Z", "ends_at": "0001-01-01T00:00:00Z", "observed_value": 2.14, "threshold": "1.0", "metric_name": "Payment p95 latency", "metric_unit": "seconds", "summary": "Observed p95 above threshold", "service": "shopeasy"},
        ),
        SimpleNamespace(
            alert_state="Recovered",
            triggered_at=datetime(2026, 12, 21, 2, 18, 50, tzinfo=timezone.utc),
            received_at=datetime(2026, 12, 21, 2, 23, 37, tzinfo=timezone.utc),
            normalized_json={"state": "Recovered", "starts_at": "2026-12-21T02:18:50Z", "ends_at": "2026-12-21T02:23:20Z", "observed_value": 0.01, "threshold": "1.0", "metric_name": "Payment p95 latency", "metric_unit": "seconds", "summary": "Alert resolved", "service": "shopeasy"},
        ),
    ]
    history = _alert_history_context(events)
    assert [row["state"] for row in history] == ["Alert", "Recovered"]
    assert history[-1]["ends_at"] == "2026-12-21T02:23:20Z"
    assert history[0]["observed_value"] == 2.14


def test_prometheus_range_mapping_sends_official_step_seconds():
    schema = {"type": "object", "properties": {
        "datasourceUid": {"type": "string"}, "expr": {"type": "string"},
        "startTime": {"type": "string"}, "endTime": {"type": "string"},
        "queryType": {"type": "string"}, "stepSeconds": {"type": "integer"},
    }, "required": ["datasourceUid", "expr"]}
    request = {
        "service": "checkout", "metric": "checkout_latency_seconds",
        "time_range": {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:05:00Z"},
    }
    args = build_remote_arguments(
        "get_metrics", "query_prometheus", schema, request,
        {"prometheus_datasource_uid": "prom"},
    )
    assert args["queryType"] == "range"
    assert args["stepSeconds"] == 30


def test_prometheus_rfc3339_bounds_drop_subsecond_precision():
    schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "expr": {"type": "string"},
            "startTime": {"type": "string"},
            "endTime": {"type": "string"},
            "stepSeconds": {"type": "integer"},
            "queryType": {"type": "string"},
        },
        "required": ["datasourceUid", "expr", "startTime", "endTime"],
    }
    args = build_remote_arguments(
        "get_metrics",
        "query_prometheus",
        schema,
        {
            "service": "shopeasy",
            "metric": "request_rate",
            "time_range": {
                "start": "2026-12-19T10:00:00.123456+00:00",
                "end": "2026-12-19T10:05:00.654321+00:00",
            },
        },
        {"prometheus_datasource_uid": "prometheus"},
    )
    assert args["startTime"] == "2026-12-19T10:00:00Z"
    assert args["endTime"] == "2026-12-19T10:05:00Z"


def test_live_grafana_query_window_is_clamped_to_alert_episode():
    first_seen = datetime(2026, 12, 15, 10, 0, tzinfo=timezone.utc)
    last_seen = datetime(2026, 12, 15, 10, 0, 20, tzinfo=timezone.utc)
    incident = IncidentInput(
        incident_id="inc-live-window",
        project_id="proj-live-window",
        source="shopeasy",
        environment="demo",
        signature="ShopEasy product search latency alert",
        first_seen=first_seen,
        last_seen=last_seen,
        metadata={"telemetry_mode": "grafana_mcp"},
    )
    scenario = SimpleNamespace(get_initial_incident=lambda: incident)
    requested = TimeRange(
        start=datetime(2026, 12, 15, 9, 45, tzinfo=timezone.utc),
        end=datetime(2026, 12, 15, 10, 15, tzinfo=timezone.utc),
    )

    actual = _effective_live_time_range(scenario, requested)

    assert actual.start == datetime(2026, 12, 15, 9, 55, tzinfo=timezone.utc)
    assert actual.end == datetime(2026, 12, 15, 10, 5, 20, tzinfo=timezone.utc)


def test_alert_rule_mapping_uses_official_service_matcher_schema():
    schema = {"type": "object", "properties": {
        "operation": {"type": "string"}, "folder_uid": {"type": "string"},
        "matchers": {"type": "array", "items": {"type": "string"}},
    }, "required": ["operation"]}
    args = build_remote_arguments(
        "get_alert_details", "alerting_rules_read", schema,
        {"service": "checkout"},
        {"alert_folder_uid": "shopeasy"},
    )
    assert args == {
        "operation": "list", "folder_uid": "shopeasy",
        "matchers": ['{service="shopeasy"}'],
    }
    without_folder = build_remote_arguments(
        "get_alert_details", "alerting_rules_read", schema,
        {"service": "checkout"}, {},
    )
    assert without_folder == {"operation": "list", "matchers": ['{service="shopeasy"}']}


def test_normalization_is_deterministic_deduplicated_and_provenance_bearing():
    response = {"structured_content": {"data": [{"timestamp": "2026-12-16T10:00:00Z", "message": "checkout warning", "service": "checkout", "trace_id": "abc"}]}}
    first = normalize_grafana_response("search_logs", "query_loki_logs", response, datasource_uid="loki")
    again = normalize_grafana_response("search_logs", "query_loki_logs", response, datasource_uid="loki")
    assert len(first) == 1
    assert first[0].evidence_id == again[0].evidence_id
    assert first[0].metadata["provider"] == "grafana-mcp"
    assert first[0].metadata["remote_tool"] == "query_loki_logs"
    assert first[0].timestamp is not None


def test_empty_malformed_and_truncated_responses_do_not_create_evidence():
    assert normalize_grafana_response("get_metrics", "query_prometheus", {"structured_content": None}) == []
    assert normalize_grafana_response("get_metrics", "query_prometheus", {"structured_content": {"unexpected": "shape"}}) == []
    assert normalize_grafana_response("search_logs", "query_loki_logs", {"structured_content": {"message": "bad"}, "truncated": True}) == []


def test_tempo_trace_detail_normalizes_spans():
    response = {"structured_content": {"traceId": "a" * 32, "spans": [
        {"spanId": "1234", "name": "POST /checkout", "serviceName": "checkout", "startTimeMs": 1_797_389_305_781},
        {"spanId": "5678", "name": "POST /payment", "serviceName": "payment", "startTimeMs": 1_797_389_305_782},
    ]}}
    records = normalize_grafana_response(
        "get_traces", "get_tempo_trace", response,
        allowed_services={"checkout", "payment"}, requested_service="checkout",
    )
    assert len(records) == 2
    assert {record.summary for record in records} == {"POST /checkout", "POST /payment"}
    assert records[0].timestamp is not None


def test_tempo_trace_detail_flattens_service_groups_and_preserves_scope():
    response = {"structured_content": {"traceId": "a" * 32, "services": [
        {"serviceName": "checkout", "spans": [{"spanId": "1", "name": "POST /checkout"}]},
        {"serviceName": "payment", "spans": [{"spanId": "2", "name": "POST /payment"}]},
        {"serviceName": "unauthorized", "spans": [{"spanId": "3", "name": "external"}]},
    ]}}
    records = normalize_grafana_response(
        "get_traces", "get_tempo_trace", response,
        allowed_services={"checkout", "payment"}, requested_service="checkout",
    )
    assert [record.summary for record in records] == ["POST /checkout", "POST /payment"]


def test_loki_nanosecond_timestamp_is_normalized():
    records = normalize_grafana_response(
        "search_logs", "query_loki_logs",
        {"structured_content": {"data": [{
            "timestamp": "1797389313091490964", "line": "checkout warning",
        }]}},
        requested_service="checkout",
    )
    assert len(records) == 1
    assert records[0].timestamp is not None


def test_real_loki_mcp_envelope_preserves_structured_diagnostic_fields():
    log = {
        "timestamp": "2026-12-16T02:48:33.090703+00:00", "level": "warn",
        "severity": "WARNING", "service_name": "checkout", "environment": "demo",
        "message": "payment outcome requires reconciliation", "trace_id": "eaa7b3062867f8ece1ada5cee44f18e3",
        "span_id": "461dd8530e449ae1", "request_id": "fc52ef74-db7a-4826-8158-65cf4102def4",
        "correlation_id": "06ec1508-2db7-4c9d-8e3e-adaeb0815aa6", "error_type": "ReadTimeout",
        "configured_timeout_ms": 5000.0, "event_name": "payment.outcome.unknown",
        "downstream": "payment", "elapsed_ms": 5644.53, "timeout_phase": "read",
    }
    response = {"structured_content": {"data": [{
        "timestamp": "1797389313091490964", "line": __import__("json").dumps(log, separators=(",", ":")),
        "labels": {"container": "incident-lens-checkout-1", "level": "warn", "service": "checkout"},
        "structuredMetadata": {"detected_level": "warn"},
    }]}}
    record = normalize_grafana_response(
        "search_logs", "query_loki_logs", response, datasource_uid="loki", requested_service="checkout"
    )[0]
    import json
    content = json.loads(record.content)
    assert record.source_type == "log"
    assert record.summary == log["message"]
    assert {key: content[key] for key in log} == log
    assert record.metadata["severity"] == "warn"
    assert record.metadata["level"] == "warn"
    assert record.metadata["error_type"] == "ReadTimeout"
    assert record.metadata["event_name"] == "payment.outcome.unknown"
    assert record.metadata["downstream"] == "payment"
    assert record.metadata["duration_ms"] == 5644.53
    assert record.metadata["environment"] == "demo"
    assert record.metadata["trace_id"] == log["trace_id"]
    assert record.metadata["correlation_id"] == log["correlation_id"]
    assert record.timestamp.isoformat().startswith("2026-12-16T02:48:33")
    compact = compact_evidence_record_for_llm(record)
    for key in ("message", "severity", "error_type", "event_name", "downstream", "elapsed_ms", "trace_id", "correlation_id", "environment"):
        assert compact["data"][key] == log[key]
    aggregated = aggregate_evidence_records([record])[0]
    assert aggregated["message"] == log["message"]
    assert aggregated["error_type"] == log["error_type"]
    assert aggregated["event_name"] == log["event_name"]
    assert aggregated["trace_ids"] == [log["trace_id"]]
    assert aggregated["correlation_ids"] == [log["correlation_id"]]


def test_metric_mapping_computes_latency_percentile_from_histogram_buckets():
    schema = {"type": "object", "properties": {
        "datasourceUid": {}, "expr": {}, "startTime": {}, "endTime": {}, "stepSeconds": {},
    }, "required": ["datasourceUid", "expr"]}
    args = build_remote_arguments(
        "get_metrics", "query_prometheus", schema,
        {"service": "checkout", "metric": "p95", "time_range": {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:05:00Z"}},
        {"prometheus_datasource_uid": "prom"},
    )
    assert args["expr"] == 'histogram_quantile(0.95, sum by (le) (rate(shopeasy_checkout_duration_seconds_bucket{instance="shopeasy:8001"}[5m])))'


def test_prometheus_range_response_keeps_computed_percentile_and_latest_value():
    record = normalize_grafana_response(
        "get_metrics", "query_prometheus",
        {"structured_content": {"data": [{"metric": {}, "values": [[1797388980, "4.8"], [1797389010, "7.3"], [1797389040, "NaN"]]}]}},
        datasource_uid="prometheus", requested_service="checkout", request_arguments={"metric": "p95"},
    )[0]
    assert record.source_type == "metric"
    assert record.summary == "p95: 7.3"
    assert record.metadata["metric_name"] == "p95"
    assert record.metadata["value"] == "7.3"
    assert record.metadata["series_sample_count"] == 2
    assert record.metadata["series_first_value"] == 4.8
    assert record.metadata["series_change"] == 2.5
    assert record.metadata["series_direction"] == "increased"
    assert record.timestamp.timestamp() == 1797389010
    compact = compact_evidence_record_for_llm(record)
    assert compact["data"]["metric"] == "p95"
    assert compact["data"]["value"] == 7.3
    assert compact["data"]["series_sample_count"] == 2
    assert compact["data"]["series_direction"] == "increased"
    digest = aggregate_evidence_records([record])[0]
    assert digest["metric"] == "p95"
    assert digest["latest_value"] == 7.3
    assert digest["series_first_value"] == 4.8
    assert digest["series_change"] == 2.5
    assert digest["series_direction"] == "increased"
    assert digest["numeric_stats"]["value"]["avg"] == 7.3


def test_large_trace_normalization_prioritizes_error_and_slow_spans():
    response = {"structured_content": {"spans": [
        {"spanId": "fast", "name": "GET /health", "serviceName": "checkout", "durationMs": 2},
        {"spanId": "slow", "name": "POST /payment", "serviceName": "payment", "durationMs": 5800},
        {"spanId": "error", "name": "payment request failed", "serviceName": "checkout", "durationMs": 30},
    ]}}
    records = normalize_grafana_response(
        "get_traces", "get_tempo_trace", response, allowed_services={"checkout", "payment"}, max_records=2
    )
    assert {record.summary for record in records} == {"POST /payment", "payment request failed"}


def test_datasource_discovery_returns_only_uid_name_and_type(monkeypatch):
    class Pool:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def discover(self, **_kwargs):
            return [{"name": "list_datasources", "inputSchema": {"type": "object"}}]

        def call(self, **_kwargs):
            return {"structured_content": {"datasources": [
                {"uid": "loki", "name": "Logs", "type": "loki", "url": "http://private"},
                {"uid": "prom", "name": "Metrics", "type": "prometheus", "secureJsonData": {"token": "secret"}},
            ]}}

    monkeypatch.setattr(mcp_discovery, "_validate_endpoint", lambda endpoint: endpoint)
    monkeypatch.setattr(mcp_discovery, "MCPSessionPool", Pool)
    tools, datasources = mcp_discovery.discover_grafana_tools_and_datasources("http://grafana-mcp/mcp")
    assert tools[0]["name"] == "list_datasources"
    assert datasources == [
        {"uid": "loki", "type": "loki", "name": "Logs"},
        {"uid": "prom", "type": "prometheus", "name": "Metrics"},
    ]


def test_list_metrics_extracts_all_metric_names_from_raw_prometheus_mcp_response(monkeypatch):
    scenario = load_scenario("ecom-inc-01")
    integration = ProjectIntegration(
        id="grafana-prom-list", project_id="project-1", integration_type="grafana_mcp", enabled=True,
        config_json={
            "mcp_endpoint": "https://grafana.invalid/mcp", "prometheus_datasource_uid": "prom",
            "server_tool_names": ["query_prometheus"], "authorized_mcp_tools": ["query_prometheus"],
            "tools": [{
                "name": "query_prometheus", "inputSchema": {
                    "type": "object", "properties": {
                        "datasourceUid": {"type": "string"}, "expr": {"type": "string"},
                        "startTime": {"type": "string"}, "endTime": {"type": "string"},
                        "stepSeconds": {"type": "integer"}, "queryType": {"type": "string"},
                    }, "required": ["datasourceUid", "expr"],
                },
            }],
        },
    )
    auth = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1", integrations=[integration], allowed_services=scenario.allowed_services,
        strict_mcp_intersection=True,
    )
    raw_series = [
        {"metric": {"__name__": f"metric_{i:02d}", "instance": "shopeasy:8001"}, "value": [1797389010, "1"]}
        for i in range(30)
    ]

    def fake_execute(_runtime, **kwargs):
        return {
            "activity": {"result_status": "success", "remote_tool_name": kwargs["tool_name"]},
            "result": {"structured_content": {"data": raw_series}, "truncated": False, "is_error": False},
        }

    monkeypatch.setattr("app.serving.tools.execute_authorized_integration_tool", fake_execute)
    tools = {tool.name: tool for tool in build_investigation_tools(
        scenario, auth_context=auth, mcp_runtime=object(), mcp_integrations=[integration],
    )}
    result = tools["list_metrics"].invoke({"service": "checkout-service"})
    assert result["status"] == "ok"
    assert result["output"]["count"] == 30
    names = {row["metric"] for row in result["output"]["metrics"]}
    assert "metric_00" in names
    assert "metric_29" in names


def test_get_metrics_rejects_display_label_with_actionable_guidance():
    scenario = load_scenario("ecom-inc-01")
    tools = {tool.name: tool for tool in build_investigation_tools(scenario)}
    result = tools["get_metrics"].invoke({
        "service": "checkout-service",
        "metric": "Payment p95 latency",
        "time_range": {"start": datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc), "end": datetime(2026, 12, 16, 10, 5, tzinfo=timezone.utc)},
    })
    assert result["status"] == "invalid_query"
    assert "list_metrics" in (result["error"] or "")


def test_traceql_mapping_supports_min_duration_ms_filter():
    schema = {
        "type": "object", "properties": {
            "datasourceUid": {"type": "string"}, "query": {"type": "string"},
            "start": {"type": "string"}, "end": {"type": "string"}, "limit": {"type": "integer"},
        }, "required": ["datasourceUid", "query"],
    }
    args = build_remote_arguments(
        "get_traces", "search_tempo_traces", schema,
        {
            "service": "shopeasy",
            "min_duration_ms": 500,
            "time_range": {"start": "2026-12-21T02:17:00Z", "end": "2026-12-21T02:25:00Z"},
        },
        {"tempo_datasource_uid": "tempo"},
    )
    assert args["query"] == '{ resource.service.name = "shopeasy" && duration > 500ms }'


def test_loki_envelope_drops_duplicate_raw_line_and_preserves_metadata():
    import json

    log = {
        "timestamp": "2026-12-21T02:18:23.936520+00:00", "level": "warn",
        "severity": "WARNING", "service_name": "shopeasy", "environment": "demo",
        "message": "authorization slow", "trace_id": "f0316ab85a74ba059a5fffb3f05aab92",
        "span_id": "f43025f78a0145ba", "request_id": "085b3409-5660-4401-bf9f-0dd8e977b698",
        "order_id": "4116c907-c556-421a-ad5e-d99092f50f71",
        "payment_id": "d19b188b-b248-4731-a64a-cb34447ceb64",
        "result": "success", "downstream": "mock_gateway",
        "event_name": "gateway.authorization.slow", "duration_ms": 1507.59,
    }
    record = normalize_grafana_response(
        "search_logs", "query_loki_logs",
        {"structured_content": {"data": [{
            "timestamp": "1797819503936710917",
            "line": json.dumps(log, separators=(",", ":")),
            "labels": {"level": "warn", "service_name": "shopeasy"},
        }]}},
        datasource_uid="loki", requested_service="shopeasy",
    )[0]
    parsed = json.loads(record.content)
    assert "line" not in parsed
    assert parsed["duration_ms"] == 1507.59
    assert record.metadata["order_id"] == log["order_id"]
    assert record.metadata["payment_id"] == log["payment_id"]
    assert record.metadata["result"] == "success"
    assert record.metadata["downstream"] == "mock_gateway"
    assert record.metadata["duration_ms"] == 1507.59


def test_sanitize_preserves_all_digit_otel_parent_and_span_ids():
    from app.shared.langsmith import sanitize_sensitive_text

    payload = '{"id":"1234567890123456","parentId":"2345678901234567","spanID":"3456789012345678","card":"4111-2222-3333-4444"}'
    cleaned = sanitize_sensitive_text(payload)
    assert '"parentId":"2345678901234567"' in cleaned
    assert '"spanID":"3456789012345678"' in cleaned
    assert "4111-2222-3333-4444" not in cleaned
    assert "[REDACTED_PAN]" in cleaned


def test_tempo_get_trace_propagates_outer_trace_id_parent_and_attributes():
    import json
    from app.shared.langsmith import sanitize_payload

    payload = {
        "traceId": "fbb3772eb6a85cd66434870cb1016eda",
        "spans": [
            {
                "id": "d5c4950c9f63bfeb",
                "parentId": "0000000000000000",
                "name": "POST /orders",
                "serviceName": "orders-api",
                "startTimeMs": 1797819491055.2,
                "durationMs": 1537.54,
                "status": "unset",
                "attributes": {
                    "http.status_code": 200,
                    "http.route": "/orders",
                    "resource.deployment.environment": "staging",
                    "resource.service.name": "orders-api",
                    "scope.name": "opentelemetry.instrumentation.fastapi",
                },
                "events": [],
            },
            {
                "id": "fe1ca67635857510",
                "parentId": "d5c4950c9f63bfeb",
                "name": "gateway.call",
                "serviceName": "orders-api",
                "startTimeMs": 1797819491071.9,
                "durationMs": 1519.0,
                "status": "error",
                "attributes": {"error.type": "TimeoutError"},
                "events": [],
            },
        ],
    }
    records = normalize_grafana_response(
        "get_traces",
        "get_tempo_trace",
        {"structured_content": payload},
        datasource_uid="tempo",
        requested_service="orders-api",
    )
    assert len(records) == 2
    by_op = {r.metadata["operation_name"]: r for r in records}
    # Error span sorts ahead of HTTP 200 root span.
    assert records[0].metadata["operation_name"] == "gateway.call"
    root = by_op["POST /orders"]
    assert root.metadata["trace_id"] == "fbb3772eb6a85cd66434870cb1016eda"
    assert root.metadata["span_id"] == "d5c4950c9f63bfeb"
    assert root.metadata["parent_span_id"] == "0000000000000000"
    assert root.metadata["duration_ms"] == 1537.54
    assert root.metadata["environment"] == "staging"
    assert root.metadata["result"] == 200
    assert json.loads(root.content)["parentId"] == "0000000000000000"

    # Dict-mode sanitize_payload also preserves all-zero parentId while still redacting card PANs.
    sanitized = sanitize_payload({"parentId": "0000000000000000", "card": "4111-2222-3333-4444"})
    assert sanitized["parentId"] == "0000000000000000"
    assert sanitized["card"] == "[REDACTED_PAN]"


def test_tempo_search_prefers_root_trace_name_and_converts_duration_nanos():
    payload = {
        "traces": [
            {
                "traceID": "14d49f453d2ac8feea950dba8c1cf14",
                "rootServiceName": "orders-api",
                "rootTraceName": "POST /orders",
                "startTimeUnixNano": "1797819541292187671",
                "spanSets": [{
                    "spans": [{
                        "spanID": "3efbb7037c031748",
                        "durationNanos": "7132291",
                        "startTimeUnixNano": "1797819541292187671",
                        "attributes": {"service.name": "orders-api"},
                    }]
                }],
            }
        ]
    }
    rec = normalize_grafana_response(
        "get_traces", "search_tempo_traces", {"structured_content": payload},
        datasource_uid="tempo", requested_service="orders-api",
    )[0]
    assert rec.summary == "POST /orders"
    assert rec.metadata["trace_id"] == "14d49f453d2ac8feea950dba8c1cf14"
    assert rec.metadata["span_id"] == "3efbb7037c031748"
    assert rec.metadata["duration_ms"] == 7.1323


def test_prometheus_classification_and_derived_queries_are_generic():
    from app.serving.grafana_mcp_provider import classify_prometheus_metric_names

    families = classify_prometheus_metric_names([
        "billing_request_duration_seconds_bucket",
        "billing_request_duration_seconds_sum",
        "billing_request_duration_seconds_count",
        "billing_request_duration_seconds_created",
        "billing_errors_total",
        "billing_requests_total",
        "billing_queue_depth",
    ])
    by_name = {f["metric"]: f for f in families}
    assert by_name["billing_request_duration_seconds"]["kind"] == "histogram"
    assert "p95" in by_name["billing_request_duration_seconds"]["recommended_aggregations"]
    assert by_name["billing_errors_total"]["kind"] == "counter"
    assert by_name["billing_queue_depth"]["kind"] == "gauge"
    assert "billing_request_duration_seconds_created" not in by_name

    schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "expr": {"type": "string"},
            "startTime": {"type": "string"},
            "endTime": {"type": "string"},
            "stepSeconds": {"type": "integer"},
            "queryType": {"type": "string"},
        },
        "required": ["datasourceUid", "expr"],
    }
    base_req = {
        "service": "shopeasy",
        "time_range": {"start": "2026-12-21T02:17:00Z", "end": "2026-12-21T02:25:00Z"},
    }
    p95_args = build_remote_arguments(
        "get_metrics", "query_prometheus", schema,
        {**base_req, "metric": "billing_request_duration_seconds_sum", "aggregation": "p95", "window": "2m"},
        {"prometheus_datasource_uid": "prom"},
    )
    assert p95_args["expr"] == (
        'histogram_quantile(0.95, sum by (le) (rate(billing_request_duration_seconds_bucket{instance="shopeasy:8001"}[2m])))'
    )
    avg_args = build_remote_arguments(
        "get_metrics", "query_prometheus", schema,
        {**base_req, "metric": "billing_request_duration_seconds", "aggregation": "avg"},
        {"prometheus_datasource_uid": "prom"},
    )
    assert "billing_request_duration_seconds_sum" in avg_args["expr"]
    assert "billing_request_duration_seconds_count" in avg_args["expr"]
    ratio_args = build_remote_arguments(
        "get_metrics", "query_prometheus", schema,
        {**base_req, "metric": "billing_errors_total", "denominator_metric": "billing_requests_total", "aggregation": "ratio"},
        {"prometheus_datasource_uid": "prom"},
    )
    assert "rate(billing_errors_total" in ratio_args["expr"]
    assert "rate(billing_requests_total" in ratio_args["expr"]

    # Raw cumulative sum gets annotated with an interpretation warning.
    raw_sum_rec = normalize_grafana_response(
        "get_metrics", "query_prometheus",
        {"structured_content": {"data": {"result": [{"metric": {"__name__": "billing_request_duration_seconds_sum"}, "values": [[1797819500, "10.0"], [1797819530, "96.0"]]}]}}},
        datasource_uid="prom", requested_service="shopeasy",
        request_arguments={**base_req, "metric": "billing_request_duration_seconds_sum"},
    )[0]
    assert raw_sum_rec.metadata["metric_kind"] == "cumulative_histogram_sum"
    assert "cumulative" in (raw_sum_rec.metadata["interpretation_note"] or "").lower()

    derived_rec = normalize_grafana_response(
        "get_metrics", "query_prometheus",
        {"structured_content": {"data": {"result": [{"metric": {}, "values": [[1797819500, "1.2"], [1797819530, "2.4"]]}]}}},
        datasource_uid="prom", requested_service="shopeasy",
        request_arguments={**base_req, "metric": "billing_request_duration_seconds", "aggregation": "p95", "window": "2m"},
    )[0]
    assert derived_rec.metadata["metric_kind"] == "histogram_quantile_p95"
    assert derived_rec.metadata["unit"] == "s"
    assert "(p95, 2m)" in derived_rec.summary
    assert derived_rec.metadata["interpretation_note"] is None


def test_loki_direction_prometheus_group_by_timeline_and_underflow_duration_guard():
    import json

    loki_schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "logql": {"type": "string"},
            "startRfc3339": {"type": "string"},
            "endRfc3339": {"type": "string"},
            "direction": {"type": "string"},
            "limit": {"type": "integer"},
        },
        "required": ["datasourceUid", "logql"],
    }
    fwd_args = build_remote_arguments(
        "search_logs", "query_loki_logs", loki_schema,
        {
            "service": "shopeasy",
            "severity": ["error"],
            "direction": "forward",
            "time_range": {"start": "2026-12-21T02:13:00Z", "end": "2026-12-21T02:17:00Z"},
        },
        {"loki_datasource_uid": "loki"},
    )
    assert fwd_args["direction"] == "forward"

    prom_schema = {
        "type": "object",
        "properties": {
            "datasourceUid": {"type": "string"},
            "expr": {"type": "string"},
            "startTime": {"type": "string"},
            "endTime": {"type": "string"},
            "stepSeconds": {"type": "integer"},
            "queryType": {"type": "string"},
        },
        "required": ["datasourceUid", "expr"],
    }
    gb_args = build_remote_arguments(
        "get_metrics", "query_prometheus", prom_schema,
        {
            "service": "shopeasy",
            "metric": "orders_requests_total",
            "aggregation": "rate",
            "window": "1m",
            "group_by": ["result"],
            "time_range": {"start": "2026-12-21T02:13:00Z", "end": "2026-12-21T02:23:00Z"},
        },
        {"prometheus_datasource_uid": "prom"},
    )
    assert gb_args["expr"] == 'sum by (result)(rate(orders_requests_total{instance="shopeasy:8001"}[1m]))'

    metric_rec = normalize_grafana_response(
        "get_metrics", "query_prometheus",
        {"structured_content": {"data": [{"metric": {"result": "error"}, "values": [
            [1797819240, "0"], [1797819420, "0.795"], [1797819450, "1.291"], [1797819480, "0"],
        ]}]}},
        datasource_uid="prom", requested_service="shopeasy",
        request_arguments={"service": "shopeasy", "metric": "orders_requests_total", "aggregation": "rate", "window": "1m"},
    )[0]
    assert 'result="error"' in metric_rec.summary
    assert metric_rec.metadata["labels"] == {"result": "error"}
    assert metric_rec.metadata["series_peak_at"] == "2026-12-21T02:17:30Z"
    assert metric_rec.metadata["series_nonzero_first_at"] == "2026-12-21T02:17:00Z"
    assert isinstance(metric_rec.metadata["series_timeline"], list) and len(metric_rec.metadata["series_timeline"]) == 4

    # Bogus uint64 negative-duration underflow must not sort ahead or pollute metadata.
    trace_recs = normalize_grafana_response(
        "get_traces", "get_tempo_trace",
        {"structured_content": {
            "traceId": "aaaa1111bbbb2222cccc3333dddd4444",
            "spans": [
                {"id": "1111111111111111", "parentId": "0000000000000000", "name": "POST /x", "serviceName": "orders-api", "durationMs": 1520.0},
                {"id": "2222222222222222", "parentId": "1111111111111111", "name": "INSERT x", "serviceName": "orders-api", "durationMs": 18446744073709.082},
            ],
        }},
        datasource_uid="tempo", requested_service="orders-api",
    )
    assert trace_recs[0].metadata["operation_name"] == "POST /x"
    bad_span = next(r for r in trace_recs if r.metadata["operation_name"] == "INSERT x")
    assert bad_span.metadata["duration_ms"] is None
    assert bad_span.metadata["span_duration_ms"] is None
    assert json.loads(bad_span.content)["durationMs"] == 18446744073709.082


