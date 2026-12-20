import json
import logging

from fastapi import FastAPI
from fastapi.testclient import TestClient

from shopeasy import common


def test_request_context_is_returned_and_propagated():
    app = FastAPI()
    app.add_middleware(common.RequestContextMiddleware)

    @app.get("/example")
    def example():
        return {"headers": common.context_headers()}

    client = TestClient(app)
    response = client.get(
        "/example",
        headers={"X-Request-ID": "demo-request-17", "X-Correlation-ID": "checkout-transaction-9"},
    )

    assert response.status_code == 200
    assert response.headers["x-request-id"] == "demo-request-17"
    assert response.headers["x-correlation-id"] == "checkout-transaction-9"
    assert response.json()["headers"] == {
        "X-Request-ID": "demo-request-17",
        "X-Correlation-ID": "checkout-transaction-9",
    }


def test_json_formatter_includes_safe_business_fields_without_secrets():
    request_token = common._request_id.set("request-1")
    correlation_token = common._correlation_id.set("order-flow-1")
    try:
        record = logging.LogRecord(
            "test", logging.INFO, __file__, 1, "checkout completed", (), None
        )
        record.event_name = "checkout.completed"
        record.order_id = "synthetic-order-1"
        record.query_mode = "bounded_catalog_scan"
        record.authorization = "must-not-appear"
        payload = json.loads(common.JsonFormatter("shopeasy").format(record))
    finally:
        common._request_id.reset(request_token)
        common._correlation_id.reset(correlation_token)

    assert payload["service_name"] == "shopeasy"
    assert payload["event_name"] == "checkout.completed"
    assert payload["order_id"] == "synthetic-order-1"
    assert payload["request_id"] == "request-1"
    assert payload["correlation_id"] == "order-flow-1"
    assert payload["query_mode"] == "bounded_catalog_scan"
    assert "authorization" not in payload
