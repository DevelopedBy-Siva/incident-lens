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
from app.serving import mcp_discovery
from app.serving.evidence_aggregation import aggregate_evidence_records, compact_evidence_record_for_llm
from app.shared.schemas import IncidentInput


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
    assert args["logql"].startswith('{service_name="checkout"} |= ')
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
    assert query["logql"] == '{service_name="checkout"} |= "None"'
    assert omitted["logql"] == '{service_name="checkout"}'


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
    assert captured["arguments"]["logql"] == '{service_name="checkout-service"} |~ "(?i)(error|warn)"'
    assert captured["authorization_arguments"]["datasource_uid"] == "loki"
    assert result["status"] == "ok"
    assert result["output"]["records"][0]["summary"] == "payment timeout"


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

    assert actual.start == datetime(2026, 12, 15, 9, 59, tzinfo=timezone.utc)
    assert actual.end == datetime(2026, 12, 15, 10, 1, 20, tzinfo=timezone.utc)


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
        "matchers": ['{service="checkout"}'],
    }
    without_folder = build_remote_arguments(
        "get_alert_details", "alerting_rules_read", schema,
        {"service": "checkout"}, {},
    )
    assert without_folder == {"operation": "list", "matchers": ['{service="checkout"}']}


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

