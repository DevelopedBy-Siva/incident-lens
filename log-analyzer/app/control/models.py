import uuid
from datetime import datetime

from sqlalchemy import Boolean, Column, DateTime, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB

from app.shared.database import Base

FLEX_JSON = JSON().with_variant(JSONB(), "postgresql")


class Project(Base):
    __tablename__ = "projects"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, unique=True, nullable=False, index=True)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    is_active = Column(Boolean, default=True)
    is_test = Column(Boolean, default=False)
    user_email = Column(String, nullable=True)
    auto_create_draft_prs = Column(Boolean, nullable=False, default=False)
    max_daily_investigations = Column(Integer, nullable=False, default=20)


class ProjectIntegration(Base):
    """Per-project integration credentials and tool configuration."""

    __tablename__ = "project_integrations"
    __table_args__ = (
        UniqueConstraint("project_id", "integration_type", name="uq_project_integration_type"),
    )

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    project_id = Column(String, nullable=False, index=True)
    integration_type = Column(String, nullable=False, index=True)
    enabled = Column(Boolean, nullable=False, default=True)
    status = Column(String, nullable=False, default="not_connected")
    config_json = Column(FLEX_JSON, nullable=False, default=dict)
    last_verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class InvestigationRule(Base):
    """IncidentLens rule controlling how incoming monitor alerts trigger investigations."""

    __tablename__ = "investigation_rules"

    id = Column(String, primary_key=True, default=lambda: f"rule-{uuid.uuid4().hex[:10]}")
    project_id = Column(String, nullable=False, index=True)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    auto_investigate = Column(Boolean, nullable=False, default=True)
    priorities_json = Column(FLEX_JSON, nullable=False, default=list)
    services_json = Column(FLEX_JSON, nullable=False, default=list)
    monitor_ids_json = Column(FLEX_JSON, nullable=False, default=list)
    tags_json = Column(FLEX_JSON, nullable=False, default=list)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)


class AgentSafetyPolicy(Base):
    """IncidentLens safety policy constraining what investigation agents may do."""

    __tablename__ = "agent_safety_policies"

    id = Column(String, primary_key=True, default=lambda: f"pol-{uuid.uuid4().hex[:10]}")
    project_id = Column(String, nullable=False, index=True)
    policy_key = Column(String, nullable=False, index=True)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    rule_type = Column(String, nullable=False, default="system_enforced")
    action_scope = Column(String, nullable=False, default="prohibit_mutation")
    enabled = Column(Boolean, nullable=False, default=True)
    locked = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at = Column(DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)
