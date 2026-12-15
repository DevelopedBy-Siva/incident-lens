from sqlalchemy import inspect, text

VERSION = "0018_scenario_telemetry_source"


def upgrade(connection) -> None:
    """Record telemetry_source and optional log_server_run_id on scenario_investigations."""
    inspector = inspect(connection)
    if not inspector.has_table("scenario_investigations"):
        return

    columns = {col["name"] for col in inspector.get_columns("scenario_investigations")}
    if "telemetry_source" not in columns:
        connection.execute(
            text(
                "ALTER TABLE scenario_investigations "
                "ADD COLUMN telemetry_source VARCHAR NOT NULL DEFAULT 'fixture_replay'"
            )
        )
    if "log_server_run_id" not in columns:
        connection.execute(
            text(
                "ALTER TABLE scenario_investigations "
                "ADD COLUMN log_server_run_id VARCHAR"
            )
        )
