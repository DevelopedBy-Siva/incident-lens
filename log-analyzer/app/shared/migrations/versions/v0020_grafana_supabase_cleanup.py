from sqlalchemy import inspect, text

VERSION = "0020_grafana_supabase_cleanup"


def upgrade(connection) -> None:
    """Replace datadog_monitors with provider-neutral alert_monitors and drop retired columns."""
    inspector = inspect(connection)
    json_type = "JSONB" if connection.dialect.name == "postgresql" else "JSON"

    if inspector.has_table("datadog_monitors") and not inspector.has_table("alert_monitors"):
        connection.execute(text("DROP TABLE datadog_monitors"))

    if not inspector.has_table("alert_monitors"):
        connection.execute(
            text(
                f"""
                CREATE TABLE alert_monitors (
                    id VARCHAR PRIMARY KEY,
                    project_id VARCHAR NOT NULL,
                    provider VARCHAR NOT NULL DEFAULT 'grafana',
                    external_monitor_id VARCHAR NOT NULL,
                    name VARCHAR NOT NULL,
                    monitor_type VARCHAR,
                    query TEXT,
                    priority VARCHAR,
                    overall_state VARCHAR NOT NULL DEFAULT 'OK',
                    service VARCHAR,
                    tags_json {json_type} NOT NULL,
                    group_states_json {json_type} NOT NULL,
                    auto_investigate BOOLEAN NOT NULL DEFAULT FALSE,
                    message TEXT,
                    last_synced_at TIMESTAMP NOT NULL,
                    created_at TIMESTAMP NOT NULL,
                    CONSTRAINT uq_project_alert_monitor UNIQUE (project_id, external_monitor_id)
                )
                """
            )
        )
        connection.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_alert_monitors_project_id "
                "ON alert_monitors (project_id)"
            )
        )
    else:
        mon_cols = {c["name"] for c in inspector.get_columns("alert_monitors")}
        if "auto_investigate" not in mon_cols:
            connection.execute(
                text(
                    "ALTER TABLE alert_monitors "
                    "ADD COLUMN auto_investigate BOOLEAN NOT NULL DEFAULT FALSE"
                )
            )

    if inspector.has_table("projects"):
        cols = {c["name"] for c in inspector.get_columns("projects")}
        for col in (
            "datadog_api_key",
            "datadog_app_key",
            "datadog_site",
            "datadog_query",
            "datadog_service",
            "discord_webhook_escalate",
            "discord_webhook_dev",
        ):
            if col in cols:
                connection.execute(text(f"ALTER TABLE projects DROP COLUMN {col}"))
