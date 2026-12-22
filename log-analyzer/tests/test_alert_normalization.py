from datetime import datetime, timezone

from app.data.alert_normalization import normalize_alert_metadata, safe_grafana_link
from app.data.models import Incident, UTCDateTime
from sqlalchemy.dialects import postgresql


def test_grafana_alert_normalizes_labels_annotations_metric_and_times_without_losing_precision():
    received = datetime(2026, 12, 16, 2, 50, tzinfo=timezone.utc)
    notification = {
        "title": "[FIRING:1] noisy notification title",
        "commonLabels": {"alertname": "ShopEasy checkout latency elevated", "severity": "warning"},
        "commonAnnotations": {"summary": "Checkout p95 exceeds 5.5s", "condition": "Checkout p95 exceeds 5.5 seconds"},
        "alerts": [],
    }
    alert = {
        "status": "firing",
        "labels": {"service": "checkout", "grafana_folder": "ShopEasy"},
        "annotations": {"metric_name": "Checkout p95 latency", "metric_unit": "seconds", "metric_ref": "A", "comparator": ">", "threshold": "5.5"},
        "values": {"A": 8.083333333333332, "B": 8.08, "C": 1},
        "startsAt": "2026-12-16T02:48:10Z",
        "generatorURL": "http://localhost:3000/alerting/grafana/alert/view?orgId=1",
        "fingerprint": "fp-123",
    }
    result = normalize_alert_metadata(
        notification, alert, provider="grafana", integration_service=None, received_at=received
    )
    assert result["alert_name"] == "ShopEasy checkout latency elevated"
    assert result["service"] == "shopeasy"
    assert result["alert_service_label"] == "checkout"
    assert result["application_operation"] == "checkout"
    assert result["telemetry_service"] == "shopeasy"
    assert result["state"] == "Alert"
    assert result["folder"] == "ShopEasy"
    assert result["condition"] == "Checkout p95 exceeds 5.5 seconds"
    assert result["observed_value"] == 8.083333333333332
    assert result["observed_value"] != alert["values"]["C"]
    assert result["threshold"] == "5.5"
    assert result["starts_at"] == "2026-12-16T02:48:10+00:00"
    assert result["received_at"] == "2026-12-16T02:50:00+00:00"
    assert result["fingerprint"] == "fp-123"


def test_normalizer_handles_resolved_and_incomplete_provider_payloads():
    result = normalize_alert_metadata(
        {"title": "Fallback title", "service": "orders", "message": "Latency exceeds 2.5s"},
        {"status": "resolved", "values": {"A": 2.75}, "endsAt": "bad timestamp"},
        provider="other-provider",
        integration_service=None,
        received_at=datetime(2026, 12, 16, tzinfo=timezone.utc),
    )
    assert result["alert_name"] == "Fallback title"
    assert result["service"] == "orders"
    assert result["state"] == "Recovered"
    assert result["condition"] == "Latency exceeds 2.5s"
    assert result["comparator"] == ">"
    assert result["metric_unit"] == "seconds"
    assert result["threshold"] == 2.5
    assert result["observed_value"] == 2.75
    assert result["ends_at"] is None


def test_grafana_link_rewrites_only_known_origins_and_rejects_untrusted_origins():
    safe = safe_grafana_link(
        "http://localhost:3000/alerting/grafana/rule/view?orgId=1",
        internal_url="http://grafana:3000",
        public_url="http://localhost:3001",
    )
    assert safe == "http://localhost:3001/alerting/grafana/rule/view?orgId=1"
    assert safe_grafana_link(
        "https://attacker.example/alerting", internal_url="http://grafana:3000", public_url="http://localhost:3001"
    ) is None
    assert safe_grafana_link(
        "javascript:alert(1)", internal_url="http://grafana:3000", public_url="http://localhost:3001"
    ) is None


def test_alert_timestamps_use_utc_database_type():
    assert isinstance(Incident.__table__.c.first_seen.type, UTCDateTime)
    assert Incident.__table__.c.first_seen.type.dialect_impl(postgresql.dialect()).timezone
