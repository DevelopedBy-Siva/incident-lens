from shopeasy.checkout import app as shopeasy_app


def test_business_routes_run_in_one_fastapi_app_and_share_metrics():
    # Prometheus' ASGI app is mounted, so /metrics is intentionally absent from
    # the generated OpenAPI document.
    openapi_paths = set(shopeasy_app.openapi()["paths"])
    mounted_paths = {
        route_path
        for route in shopeasy_app.routes
        if (route_path := getattr(route, "path", None)) is not None
    }
    assert {
        "/health",
        "/checkout",
        "/products",
        "/products/{sku}",
        "/inventory/reserve",
        "/inventory/release",
        "/payments/charge",
    }.issubset(openapi_paths)
    assert "/metrics" in mounted_paths
    assert shopeasy_app.version == "1.0.0"
