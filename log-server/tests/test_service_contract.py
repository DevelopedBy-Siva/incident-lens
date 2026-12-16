from shopeasy.checkout import app as checkout_app
from shopeasy.inventory import app as inventory_app
from shopeasy.payment import app as payment_app


def test_services_expose_health_and_prometheus_metrics():
    expected = {
        checkout_app: {"/health", "/checkout", "/metrics"},
        payment_app: {"/health", "/charge", "/metrics"},
        inventory_app: {"/health", "/products/{sku}", "/reserve", "/release", "/metrics"},
    }
    for app, paths in expected.items():
        # Prometheus' ASGI app is mounted, so /metrics is intentionally absent
        # from FastAPI's generated OpenAPI document.
        openapi_paths = set(app.openapi()["paths"])
        mounted_paths = {route.path for route in app.routes}
        assert (paths - {"/metrics"}).issubset(openapi_paths)
        assert "/metrics" in mounted_paths
        assert app.version == "1.0.0"
