"""Tests for Grafana Loki & Grafana Alerting connectors."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.data.ingestion.grafana_connector import (
    GrafanaAlertConnector,
    GrafanaConfig,
    GrafanaLogConnector,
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
