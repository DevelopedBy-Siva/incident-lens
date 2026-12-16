from __future__ import annotations

from app.serving.grafana_mcp_provider import (
    GrafanaMCPMappingError,
    build_remote_arguments,
    normalize_grafana_response,
    select_remote_tool,
)
from app.serving import mcp_discovery


def test_selects_only_discovered_grafana_capability_and_prefers_trace_id_tool():
    assert select_remote_tool("search_logs", {"query_loki_logs"}) == "query_loki_logs"
    assert select_remote_tool("search_logs", {"query_prometheus"}) is None
    assert select_remote_tool("get_traces", {"search_tempo_traces", "get_tempo_trace"}, {"trace_id": "a"}) == "get_tempo_trace"
    assert select_remote_tool("get_traces", {"search_tempo_traces"}, {"trace_id": "a"}) is None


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
    request = {"service": "payment", "metric": "payment_latency_seconds", "time_range": {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T10:05:00Z"}}
    args = build_remote_arguments("get_metrics", "query_prometheus", schema, request, {"prometheus_datasource_uid": "prom"})
    assert args["query"] == 'payment_latency_seconds{instance="payment:8002"}'
    assert args["datasourceUid"] == "prom"
    assert args["step"] == "30s"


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

