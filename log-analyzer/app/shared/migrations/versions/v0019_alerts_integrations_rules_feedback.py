from sqlalchemy import inspect, text

VERSION = "0019_alerts_integrations_rules_feedback"


def _add_column_if_missing(connection, table: str, column: str, ddl: str) -> None:
    inspector = inspect(connection)
    if not inspector.has_table(table):
        return
    cols = {c["name"] for c in inspector.get_columns(table)}
    if column not in cols:
        connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}"))


def upgrade(connection) -> None:
    """Add tables/columns for integrations, monitors, investigation rules, safety policies, alert timeline, and feedback."""
    inspector = inspect(connection)
    json_type = "JSONB" if connection.dialect.name == "postgresql" else "JSON"

    if not inspector.has_table("project_integrations"):
        connection.execute(
            text(
                f"""
                CREATE TABLE project_integrations (
                    id VARCHAR PRIMARY KEY,
                    project_id VARCHAR NOT NULL,
                    integration_type VARCHAR NOT NULL,
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    status VARCHAR NOT NULL DEFAULT 'not_connected',
                    config_json {json_type} NOT NULL,
                    last_verified_at TIMESTAMP,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP NOT NULL,
                    CONSTRAINT uq_project_integration_type UNIQUE (project_id, integration_type)
                )
                """
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_project_integrations_project_id "
                "ON project_integrations (project_id)"
            )
        )

    if not inspector.has_table("investigation_rules"):
        connection.execute(
            text(
                f"""
                CREATE TABLE investigation_rules (
                    id VARCHAR PRIMARY KEY,
                    project_id VARCHAR NOT NULL,
                    name VARCHAR NOT NULL,
                    description TEXT,
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    auto_investigate BOOLEAN NOT NULL DEFAULT TRUE,
                    priorities_json {json_type} NOT NULL,
                    services_json {json_type} NOT NULL,
                    monitor_ids_json {json_type} NOT NULL,
                    tags_json {json_type} NOT NULL,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_investigation_rules_project_id "
                "ON investigation_rules (project_id)"
            )
        )

    if not inspector.has_table("agent_safety_policies"):
        connection.execute(
            text(
                """
                CREATE TABLE agent_safety_policies (
                    id VARCHAR PRIMARY KEY,
                    project_id VARCHAR NOT NULL,
                    policy_key VARCHAR NOT NULL,
                    title VARCHAR NOT NULL,
                    description TEXT NOT NULL,
                    rule_type VARCHAR NOT NULL DEFAULT 'system_enforced',
                    action_scope VARCHAR NOT NULL DEFAULT 'prohibit_mutation',
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    locked BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_agent_safety_policies_project_id "
                "ON agent_safety_policies (project_id)"
            )
        )

    if not inspector.has_table("datadog_monitors"):
        connection.execute(
            text(
                f"""
                CREATE TABLE datadog_monitors (
                    id VARCHAR PRIMARY KEY,
                    project_id VARCHAR NOT NULL,
                    datadog_monitor_id VARCHAR NOT NULL,
                    name VARCHAR NOT NULL,
                    monitor_type VARCHAR,
                    query TEXT,
                    priority VARCHAR,
                    overall_state VARCHAR NOT NULL DEFAULT 'OK',
                    service VARCHAR,
                    tags_json {json_type} NOT NULL,
                    group_states_json {json_type} NOT NULL,
                    message TEXT,
                    last_synced_at TIMESTAMP NOT NULL,
                    created_at TIMESTAMP NOT NULL,
                    CONSTRAINT uq_project_dd_monitor UNIQUE (project_id, datadog_monitor_id)
                )
                """
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_datadog_monitors_project_id "
                "ON datadog_monitors (project_id)"
            )
        )

    if not inspector.has_table("incident_alert_events"):
        connection.execute(
            text(
                f"""
                CREATE TABLE incident_alert_events (
                    id VARCHAR PRIMARY KEY,
                    incident_id VARCHAR NOT NULL,
                    project_id VARCHAR NOT NULL,
                    source_system VARCHAR NOT NULL DEFAULT 'datadog',
                    monitor_id VARCHAR,
                    monitor_name VARCHAR,
                    alert_state VARCHAR NOT NULL DEFAULT 'Alert',
                    priority VARCHAR,
                    message TEXT,
                    raw_payload_json {json_type},
                    triggered_at TIMESTAMP NOT NULL
                )
                """
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_incident_alert_events_incident_id "
                "ON incident_alert_events (incident_id)"
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_incident_alert_events_project_id "
                "ON incident_alert_events (project_id)"
            )
        )

    _add_column_if_missing(connection, "incidents", "title", "VARCHAR")
    _add_column_if_missing(connection, "incidents", "priority", "VARCHAR")
    _add_column_if_missing(connection, "incidents", "monitor_id", "VARCHAR")
    _add_column_if_missing(connection, "incidents", "monitor_name", "VARCHAR")
    _add_column_if_missing(connection, "incidents", "detection_rule", "TEXT")
    _add_column_if_missing(connection, "incidents", "linked_prs_json", json_type)

    _add_column_if_missing(connection, "scenario_investigations", "project_id", "VARCHAR")
    _add_column_if_missing(connection, "scenario_investigations", "incident_id", "VARCHAR")
    _add_column_if_missing(connection, "scenario_investigations", "display_id", "VARCHAR")
    _add_column_if_missing(connection, "scenario_investigations", "linked_pr_json", json_type)
    _add_column_if_missing(connection, "scenario_investigations", "human_feedback", "VARCHAR")
    _add_column_if_missing(connection, "scenario_investigations", "confirmed_root_cause", "TEXT")
    _add_column_if_missing(connection, "scenario_investigations", "feedback_updated_at", "TIMESTAMP")
