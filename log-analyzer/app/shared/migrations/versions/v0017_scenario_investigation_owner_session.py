from sqlalchemy import inspect, text

VERSION = "0017_scenario_investigation_owner_session"


def upgrade(connection) -> None:
    """Add owner_session_hash column to scenario_investigations for private visitor history."""
    inspector = inspect(connection)
    if not inspector.has_table("scenario_investigations"):
        return

    columns = {col["name"] for col in inspector.get_columns("scenario_investigations")}
    if "owner_session_hash" not in columns:
        connection.execute(
            text(
                "ALTER TABLE scenario_investigations "
                "ADD COLUMN owner_session_hash VARCHAR"
            )
        )
    connection.execute(
        text(
            "CREATE INDEX IF NOT EXISTS ix_scenario_investigations_owner_session_hash "
            "ON scenario_investigations (owner_session_hash)"
        )
    )
