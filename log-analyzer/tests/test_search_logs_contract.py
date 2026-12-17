from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
from pydantic import ValidationError

from app.data.ingestion.grafana_connector import GrafanaConfig, GrafanaLogConnector
from app.data.ingestion.log_source import LogEnvelope
from app.serving.evidence_provider import GrafanaLiveProvider
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.tools import SearchLogsInput, build_investigation_tools
from app.shared.gemini_interactions import _tool_to_interaction_function
from langchain_core.utils.function_calling import convert_to_openai_tool
from app.shared.schemas import IncidentInput


START = datetime(2026, 12, 16, 2, 40, tzinfo=timezone.utc)
END = datetime(2026, 12, 16, 3, 10, tzinfo=timezone.utc)


def _incident() -> IncidentInput:
    return IncidentInput(
        incident_id="inc-checkout-latency",
        project_id="project-1",
        source="checkout",
        environment="prod",
        signature="latency-elevated",
        first_seen=START,
        last_seen=datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc),
    )


def _log(service: str, index: int, level: str, timestamp: datetime, **fields) -> LogEnvelope:
    message = json.dumps({"severity": level.upper(), "level": level, **fields})
    return LogEnvelope(
        provider_id=f"{service}-{index}",
        timestamp=timestamp,
        message=message,
        source=service,
        environment="prod",
    )


def test_search_logs_contract_accepts_omitted_null_sentinels_and_valid_level_filters():
    args = {
        "service": "checkout",
        "time_range": {"start": START.isoformat(), "end": END.isoformat()},
    }
    assert SearchLogsInput.model_validate(args).severity is None
    assert SearchLogsInput.model_validate({**args, "severity": None}).severity is None
    assert SearchLogsInput.model_validate({**args, "severity": "None"}).severity is None
    assert SearchLogsInput.model_validate({**args, "severity": "null"}).severity is None
    assert SearchLogsInput.model_validate({**args, "severity": []}).severity is None
    assert SearchLogsInput.model_validate({**args, "severity": "WARN"}).severity == ["warn"]
    assert SearchLogsInput.model_validate({**args, "severity": ["WARNING", "ERROR"]}).severity == ["warn", "error"]
    for malformed in (["error", 2], {"level": "error"}, 4):
        with pytest.raises(ValidationError):
            SearchLogsInput.model_validate({**args, "severity": malformed})


def test_search_query_keeps_null_like_words_as_legitimate_literal_terms():
    args = {"service": "checkout", "time_range": {"start": START, "end": END}}
    for query in ("None", "null", "checkout error"):
        assert SearchLogsInput.model_validate({**args, "query": query}).query == query


def test_provider_tool_schemas_preserve_optional_types_defaults_and_required_arguments():
    openai = convert_to_openai_tool(SearchLogsInput)["function"]["parameters"]
    gemini = _tool_to_interaction_function(SearchLogsInput)["parameters"]
    for schema in (SearchLogsInput.model_json_schema(), openai, gemini):
        assert schema["required"] == ["service", "time_range"]
        assert schema["properties"]["query"]["default"] is None
        assert schema["properties"]["severity"]["default"] is None
        assert {item.get("type") for item in schema["properties"]["query"]["anyOf"]} == {"string", "null"}
        assert {item.get("type") for item in schema["properties"]["severity"]["anyOf"]} == {"string", "array", "null"}


def test_live_search_prioritizes_incident_warnings_and_errors_and_reports_unknown_total():
    checkout_logs = [
        _log("checkout", i, "INFO", datetime(2026, 12, 16, 2, 54, tzinfo=timezone.utc), message=f"healthy {i}")
        for i in range(30)
    ]
    checkout_logs += [
        _log("checkout", i, "WARN", datetime(2026, 12, 16, 2, 56, tzinfo=timezone.utc), message=f"queue warning {i}")
        for i in range(20)
    ]
    checkout_logs += [
        _log("checkout", i, "ERROR", datetime(2026, 12, 16, 2, 57, tzinfo=timezone.utc), message=f"pool error {i}")
        for i in range(15)
    ]
    checkout_logs.append(
        _log("checkout", 99, "ERROR", datetime(2026, 12, 16, 2, 39, tzinfo=timezone.utc), message="outside requested window")
    )
    payment_log = _log(
        "payment", 1, "WARNING", datetime(2026, 12, 16, 2, 56, tzinfo=timezone.utc),
        message="payment timeout", correlation_id="corr-7", trace_id="trace-9",
    )
    calls: list[dict] = []

    class StubConnector:
        def __init__(self, _config):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def fetch(self, _start, _end, *, service, query, severity=None, correlation_id=None, trace_id=None):
            calls.append({
                "service": service,
                "query": query,
                "severity": severity,
                "correlation_id": correlation_id,
                "trace_id": trace_id,
            })
            return checkout_logs if service == "checkout" else [payment_log]

    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="project-1"),
        incident=_incident(),
        grafana_config=GrafanaConfig("https://grafana.invalid", "test-token", service_filter="checkout"),
        allowed_services=("checkout", "payment"),
        connector_factory=StubConnector,
    )
    tools = {tool.name: tool for tool in build_investigation_tools(provider)}
    time_range = {"start": START.isoformat(), "end": END.isoformat()}

    result = tools["search_logs"].invoke({
        "service": "checkout",
        "time_range": time_range,
        "severity": None,
    })
    assert result["status"] == "ok"
    output = result["output"]
    assert output["returned_count"] == 20
    assert output["matches_retrieved"] == 65
    assert output["result_limit"] == 20
    assert output["matching_total"] is None
    assert output["total_matches"] is None
    assert output["truncated"] is True
    assert all('"severity": "ERROR"' in row["content"] for row in output["records"][:15])
    assert all('"severity": "WARN"' in row["content"] for row in output["records"][15:])

    cross_service = tools["search_logs"].invoke({
        "service": "payment",
        "time_range": time_range,
        "severity": "WARNING",
        "correlation_id": "corr-7",
        "trace_id": "trace-9",
    })
    assert cross_service["status"] == "ok"
    assert cross_service["output"]["returned_count"] == 1
    evidence = cross_service["output"]["records"][0]
    assert evidence["source"] == "payment"
    assert evidence["metadata"]["correlation_id"] == "corr-7"
    assert evidence["metadata"]["trace_id"] == "trace-9"
    assert calls[-1] == {
        "service": "payment",
        "query": "",
        "severity": ["warn"],
        "correlation_id": "corr-7",
        "trace_id": "trace-9",
    }


def test_search_logs_empty_results_are_success_and_connector_errors_are_failures():
    class StubConnector:
        def __init__(self, _config):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def fetch(self, *_args, **_kwargs):
            return []

    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="project-1"),
        incident=_incident(),
        grafana_config=GrafanaConfig("https://grafana.invalid", "test-token", service_filter="checkout"),
        connector_factory=StubConnector,
    )
    tools = {tool.name: tool for tool in build_investigation_tools(provider)}
    result = tools["search_logs"].invoke({
        "service": "checkout",
        "time_range": {"start": START.isoformat(), "end": END.isoformat()},
        "severity": ["error"],
    })
    assert result["success"] is True
    assert result["status"] == "empty"
    assert result["output"]["matching_total"] is None

    class FailingConnector(StubConnector):
        def fetch(self, *_args, **_kwargs):
            raise RuntimeError("Loki unavailable")

    failed_provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="project-1"),
        incident=_incident(),
        grafana_config=GrafanaConfig("https://grafana.invalid", "test-token", service_filter="checkout"),
        connector_factory=FailingConnector,
    )
    failed_tool = {tool.name: tool for tool in build_investigation_tools(failed_provider)}["search_logs"]
    failed = failed_tool.invoke({
        "service": "checkout",
        "time_range": {"start": START.isoformat(), "end": END.isoformat()},
        "severity": ["error"],
    })
    assert failed["success"] is False
    assert failed["status"] == "execution_failure"


def test_search_logs_http_logql_roundtrip_checkout_payment_correlation_and_unauth():
    captured_queries: list[str] = []
    checkout_ts_ns = str(int(datetime(2026, 12, 16, 2, 48, 33, tzinfo=timezone.utc).timestamp() * 1_000_000_000))
    payment_ts_ns = str(int(datetime(2026, 12, 16, 2, 48, 35, tzinfo=timezone.utc).timestamp() * 1_000_000_000))

    checkout_warn_line = json.dumps({
        "timestamp": "2026-12-16T02:48:33+00:00",
        "level": "warn",
        "severity": "WARNING",
        "service_name": "checkout",
        "environment": "demo",
        "message": "payment outcome requires reconciliation",
        "correlation_id": "corr-live-42",
        "trace_id": "trace-live-42",
    })
    payment_info_line = json.dumps({
        "timestamp": "2026-12-16T02:48:35+00:00",
        "level": "info",
        "severity": "INFO",
        "service_name": "payment",
        "environment": "demo",
        "message": "payment authorized",
        "correlation_id": "corr-live-42",
        "trace_id": "trace-live-42",
        "duration_ms": 6501.2,
    })

    def handler(request):
        q = request.url.params.get("query", "")
        captured_queries.append(q)
        if 'service_name="checkout"' in q:
            return httpx.Response(200, json={
                "status": "success",
                "data": {"result": [{
                    "stream": {"service_name": "checkout", "environment": "demo", "severity": "WARNING", "level": "warn"},
                    "values": [[checkout_ts_ns, checkout_warn_line]],
                }]},
            })
        if 'service_name="payment"' in q and "severity=~" in q:
            return httpx.Response(200, json={"status": "success", "data": {"result": []}})
        if 'service_name="payment"' in q:
            return httpx.Response(200, json={
                "status": "success",
                "data": {"result": [{
                    "stream": {"service_name": "payment", "environment": "demo", "severity": "INFO", "level": "info"},
                    "values": [[payment_ts_ns, payment_info_line]],
                }]},
            })
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    client = httpx.Client(transport=httpx.MockTransport(handler))

    class TransportConnector(GrafanaLogConnector):
        def __init__(self, config):
            super().__init__(config, client=client)

    cfg = GrafanaConfig(
        grafana_url="http://grafana:3000",
        auth_token="gf-tok-1",
        service_filter="checkout",
        loki_url="http://grafana:3000/api/datasources/proxy/uid/loki",
    )
    auth_ctx = ToolAuthorizationContext.from_project_integrations(
        project_id="project-1",
        workflow="investigation",
        integrations=[{
            "integration_type": "grafana_mcp",
            "enabled": True,
            "config_json": {"grafana_url": "http://grafana:3000", "loki_url": cfg.loki_url, "auth_token": "gf-tok-1"},
        }],
        allowed_services=("checkout", "payment"),
        strict_mcp_intersection=True,
    )
    provider = GrafanaLiveProvider(
        project=SimpleNamespace(id="project-1"),
        incident=IncidentInput(
            incident_id="inc-033",
            project_id="project-1",
            source="checkout",
            environment="unknown",
            signature="alert:latency",
            first_seen=datetime(2026, 12, 16, 2, 48, 10, tzinfo=timezone.utc),
            last_seen=datetime(2026, 12, 16, 2, 48, 10, tzinfo=timezone.utc),
        ),
        grafana_config=cfg,
        allowed_services=("checkout", "payment"),
        connector_factory=TransportConnector,
    )
    search_logs = {t.name: t for t in build_investigation_tools(provider, auth_context=auth_ctx)}["search_logs"]
    win = {"start": "2026-12-16T02:45:00Z", "end": "2026-12-16T02:55:00Z"}

    co_res = search_logs.invoke({"service": "checkout", "time_range": win, "severity": ["warn", "error"]})
    assert co_res["status"] == "ok"
    assert co_res["output"]["returned_count"] == 1
    assert co_res["output"]["records"][0]["metadata"]["environment"] == "demo"
    assert "payment outcome requires reconciliation" in co_res["output"]["records"][0]["content"]
    assert "line_format" not in captured_queries[0]
    assert 'environment="prod"' not in captured_queries[0]

    pay_sev_res = search_logs.invoke({"service": "payment", "time_range": win, "severity": ["warn", "error"]})
    assert pay_sev_res["status"] == "empty"
    assert pay_sev_res["success"] is True

    pay_all_res = search_logs.invoke({"service": "payment", "time_range": win})
    assert pay_all_res["status"] == "ok"
    assert pay_all_res["output"]["returned_count"] == 1
    assert pay_all_res["output"]["records"][0]["metadata"]["correlation_id"] == "corr-live-42"

    unauth_res = search_logs.invoke({"service": "inventory", "time_range": win})
    assert unauth_res["success"] is False
    assert unauth_res["status"] == "invalid_query"
    assert "outside allowed scope" in (unauth_res.get("error") or "")
