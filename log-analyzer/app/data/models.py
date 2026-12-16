from datetime import datetime, timezone
import uuid

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.types import TypeDecorator
from sqlalchemy.dialects.postgresql import JSONB

from app.shared.database import Base

FLEX_JSON = JSON().with_variant(JSONB(), "postgresql")


class UTCDateTime(TypeDecorator):
    """Store UTC as timestamptz while keeping legacy application reads naive UTC."""

    impl = DateTime
    cache_ok = True

    def load_dialect_impl(self, dialect):
        return dialect.type_descriptor(DateTime(timezone=dialect.name == "postgresql"))

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        value = value.astimezone(timezone.utc)
        return value if dialect.name == "postgresql" else value.replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        return value


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String, nullable=False, index=True)
    source = Column(String, nullable=False, index=True)
    environment = Column(String, default="unknown")
    signature = Column(String, nullable=False, index=True)
    title = Column(String, nullable=True)
    priority = Column(String, nullable=True)
    monitor_id = Column(String, nullable=True, index=True)
    monitor_name = Column(String, nullable=True)
    detection_rule = Column(Text, nullable=True)
    first_seen = Column(UTCDateTime(), default=lambda: datetime.now(timezone.utc), index=True)
    last_seen = Column(UTCDateTime(), default=lambda: datetime.now(timezone.utc), index=True)
    count = Column(Integer, default=1)
    sample_lines = Column(JSON)
    status = Column(String, default="open", index=True)
    root_cause_incident_id = Column(String, nullable=True, index=True)
    cause_explanation = Column(Text, nullable=True)
    last_actioned_at = Column(DateTime, nullable=True)
    auto_tags = Column(JSON, nullable=True)
    linked_prs_json = Column(FLEX_JSON, nullable=True)


class AlertMonitor(Base):
    """Synced monitor/alert rule definition and latest state for a project."""

    __tablename__ = "alert_monitors"
    __table_args__ = (
        UniqueConstraint("project_id", "external_monitor_id", name="uq_project_alert_monitor"),
    )

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String, nullable=False, index=True)
    provider = Column(String, nullable=False, default="grafana")
    external_monitor_id = Column(String, nullable=False, index=True)
    name = Column(String, nullable=False)
    monitor_type = Column(String, nullable=True)
    query = Column(Text, nullable=True)
    priority = Column(String, nullable=True)
    overall_state = Column(String, nullable=False, default="OK")
    service = Column(String, nullable=True, index=True)
    tags_json = Column(FLEX_JSON, nullable=False, default=list)
    group_states_json = Column(FLEX_JSON, nullable=False, default=dict)
    message = Column(Text, nullable=True)
    last_synced_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class IncidentAlertEvent(Base):
    """Chronological alert timeline event attached to an incident."""

    __tablename__ = "incident_alert_events"

    id = Column(String, primary_key=True, default=lambda: f"evt-{uuid.uuid4().hex[:12]}")
    incident_id = Column(String, nullable=False, index=True)
    project_id = Column(String, nullable=False, index=True)
    source_system = Column(String, nullable=False, default="grafana")
    monitor_id = Column(String, nullable=True)
    monitor_name = Column(String, nullable=True)
    alert_state = Column(String, nullable=False, default="Alert")
    priority = Column(String, nullable=True)
    message = Column(Text, nullable=True)
    raw_payload_json = Column(FLEX_JSON, nullable=True)
    normalized_json = Column(FLEX_JSON, nullable=True)
    triggered_at = Column(UTCDateTime(), nullable=False, default=lambda: datetime.now(timezone.utc), index=True)
    received_at = Column(UTCDateTime(), nullable=True, index=True)


class IngestedLog(Base):
    """Durable idempotency ledger for provider event identifiers."""

    __tablename__ = "ingested_logs"
    __table_args__ = (
        UniqueConstraint("project_id", "provider_id", name="uq_ingested_log_provider"),
    )

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String, nullable=False, index=True)
    provider_id = Column(String, nullable=False)
    observed_at = Column(DateTime, nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
