from sqlalchemy import inspect, text

VERSION = "0016_phase7_scenario_investigations"


def upgrade(connection) -> None:
    """Create the scenario_investigations table using JSONB on PostgreSQL."""
    inspector = inspect(connection)
    if inspector.has_table("scenario_investigations"):
        return

    json_type = "JSONB" if connection.dialect.name == "postgresql" else "JSON"
    connection.execute(
        text(
            f"""
            CREATE TABLE scenario_investigations (
                id VARCHAR PRIMARY KEY,
                scenario_id VARCHAR NOT NULL,
                workflow VARCHAR NOT NULL,
                status VARCHAR NOT NULL,
                diagnosis_status VARCHAR,
                retry_count INTEGER NOT NULL DEFAULT 0,
                parent_investigation_id VARCHAR,
                langsmith_trace_id VARCHAR,
                initial_incident_json {json_type} NOT NULL,
                steps_json {json_type} NOT NULL,
                tool_events_json {json_type} NOT NULL,
                evidence_json {json_type} NOT NULL,
                guardrail_json {json_type},
                report_json {json_type},
                metrics_json {json_type},
                error_message TEXT,
                created_at TIMESTAMP NOT NULL,
                started_at TIMESTAMP,
                finished_at TIMESTAMP,
                updated_at TIMESTAMP NOT NULL
            )
            """
        )
    )
    connection.execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_scenario_investigations_scenario_id "
            "ON scenario_investigations (scenario_id)"
        )
    )
    connection.execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_scenario_investigations_status "
            "ON scenario_investigations (status)"
        )
    )
    connection.execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_scenario_investigations_created_at "
            "ON scenario_investigations (created_at)"
        )
    )
