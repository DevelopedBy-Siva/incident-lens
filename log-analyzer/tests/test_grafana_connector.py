"""Tests for Grafana Loki & Grafana Alerting connectors."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.data.ingestion.grafana_connector import (
    GrafanaAlertConnector,
    GrafanaConfig,
    GrafanaLogConnector,
    normalize_log_severity_filter,
)


def test_grafana_log_connector_parses_loki_streams():
    def handler(request):
        assert request.headers["Authorization"] == "Bearer gf-tok-1"
        assert "query_range" in str(request.url)
        return httpx.Response(
            200,
            json={
                "status": "success",
                "data": {
                    "result": [
                        {
                            "stream": {"service_name": "checkout-service", "env": "prod"},
                            "values": [
                                ["1734134400000000000", "ERROR ConnectionAcquisitionTimeout"],
                            ],
                        }
                    ]
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = GrafanaConfig(
        grafana_url="https://shopeasy.grafana.net",
        auth_token="gf-tok-1",
        service_filter="checkout-service",
    )
    with GrafanaLogConnector(cfg, client=client) as conn:
        envelopes = conn.fetch(
            datetime(2026, 12, 13, 0, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 14, 0, 0, tzinfo=timezone.utc),
        )
    assert len(envelopes) == 1
    assert envelopes[0].source == "checkout-service"
    assert "ConnectionAcquisitionTimeout" in envelopes[0].message


def test_grafana_log_connector_uses_requested_service_and_safe_historical_filters():
    captured = {}

    def handler(request):
        captured.update(dict(request.url.params))
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = GrafanaConfig(
        grafana_url="https://shopeasy.grafana.net",
        auth_token="gf-tok-1",
        service_filter="checkout",
    )
    with GrafanaLogConnector(cfg, client=client) as conn:
        conn.fetch(
            datetime(2026, 12, 13, 0, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 13, 0, 15, tzinfo=timezone.utc),
            service="payment",
            query='timeout.*" OR',
            severity=["WARNING", "ERROR"],
            correlation_id="corr-12345",
            trace_id="trace-abc123",
        )
    assert '{service_name="payment"}' in captured["query"]
    assert '|= "timeout.*\\" OR"' in captured["query"]
    assert '| json | severity=~"(?i)(?:warn|warning|error)" or level=~"(?i)(?:warn|warning|error)"' in captured["query"]
    assert "line_format" not in captured["query"]
    assert "\\b" not in captured["query"]
    assert "corr-12345" in captured["query"]
    assert "trace-abc123" in captured["query"]


def test_log_severity_normalization_and_rejection():
    assert normalize_log_severity_filter(None) == ()
    assert normalize_log_severity_filter("WARN") == ("warn",)
    assert normalize_log_severity_filter(["WARNING", "error", "WARN"]) == ("warn", "error")
    try:
        normalize_log_severity_filter("None")
    except ValueError as exc:
        assert "recognized log levels" in str(exc)
    else:
        raise AssertionError("the string 'None' must not be accepted as a severity")


def test_grafana_log_connector_omits_optional_filters_when_not_requested():
    captured = {}

    def handler(request):
        captured.update(dict(request.url.params))
        return httpx.Response(200, json={"status": "success", "data": {"result": []}})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = GrafanaConfig(
        grafana_url="https://shopeasy.grafana.net",
        auth_token="gf-tok-1",
        service_filter="checkout",
    )
    with GrafanaLogConnector(cfg, client=client) as conn:
        conn.fetch(
            datetime(2026, 12, 16, 2, 40, tzinfo=timezone.utc),
            datetime(2026, 12, 16, 3, 10, tzinfo=timezone.utc),
            service="checkout",
            query="WARN",
        )

    assert captured["query"] == '{service_name="checkout"} |= "WARN"'
    assert captured["direction"] == "backward"
    assert captured["start"] == str(int(datetime(2026, 12, 16, 2, 40, tzinfo=timezone.utc).timestamp() * 1_000_000_000))
    assert captured["end"] == str(int(datetime(2026, 12, 16, 3, 10, tzinfo=timezone.utc).timestamp() * 1_000_000_000))


def test_grafana_log_connector_preserves_demo_environment_and_never_infers_prod():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "status": "success",
                "data": {
                    "result": [
                        {
                            "stream": {"service_name": "checkout", "environment": "demo"},
                            "values": [
                                [
                                    "1797389313090703000",
                                    '{"level":"warn","severity":"WARNING","service_name":"checkout","environment":"demo","message":"payment outcome requires reconciliation","correlation_id":"corr-demo-1"}',
                                ]
                            ],
                        },
                        {
                            "stream": {"service_name": "payment"},
                            "values": [
                                [
                                    "1797389314869370000",
                                    '{"level":"info","severity":"INFO","service_name":"payment","message":"payment authorized"}',
                                ]
                            ],
                        },
                    ]
                },
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    cfg = GrafanaConfig(
        grafana_url="https://shopeasy.grafana.net",
        auth_token="gf-tok-1",
        service_filter="checkout",
    )
    with GrafanaLogConnector(cfg, client=client) as conn:
        envelopes = conn.fetch(
            datetime(2026, 12, 16, 2, 45, tzinfo=timezone.utc),
            datetime(2026, 12, 16, 2, 55, tzinfo=timezone.utc),
            service="checkout",
            severity=["warn", "error"],
        )
    assert len(envelopes) == 2
    assert envelopes[0].environment == "demo"
    assert "payment outcome requires reconciliation" in envelopes[0].message
    assert "corr-demo-1" in envelopes[0].message
    # Unlabeled stream without env/environment must not default to "prod"
    assert envelopes[1].environment == "unknown"


def test_grafana_alert_connector_normalizes_rules():
    def handler(request):
        assert "alert-rules" in str(request.url)
        return httpx.Response(
            200,
            json=[
                {
                    "uid": "gf-9001",
                    "title": "Checkout errors",
                    "condition": "HTTP 500 > 5%",
                    "state": "Alert",
                    "labels": {"service": "checkout-service", "priority": "P1"},
                    "annotations": {"summary": "HTTP 500 rate exceeds 5% for 5m"},
                }
            ],
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with GrafanaAlertConnector(
        grafana_url="https://shopeasy.grafana.net",
        auth_token="gf-tok-1",
        client=client,
    ) as conn:
        monitors = conn.list_monitors()

    assert len(monitors) == 1
    assert monitors[0]["external_monitor_id"] == "gf-9001"
    assert monitors[0]["priority"] == "P1"
    assert monitors[0]["service"] == "checkout-service"
