from sqlalchemy import inspect, text

VERSION = "0022_normalized_alert_events_and_utc_timestamps"


def _columns(connection, table: str) -> dict[str, dict]:
    inspector = inspect(connection)
    if not inspector.has_table(table):
        return {}
    return {column["name"]: column for column in inspector.get_columns(table)}


def _make_utc_column(connection, table: str, column: str) -> None:
    columns = _columns(connection, table)
    current = columns.get(column)
    if current is None:
        return
    if connection.dialect.name == "postgresql" and not getattr(current["type"], "timezone", False):
        connection.execute(
            text(
                f'ALTER TABLE "{table}" ALTER COLUMN "{column}" '
                "TYPE TIMESTAMP WITH TIME ZONE "
                f' USING "{column}" AT TIME ZONE \'UTC\''
            )
        )


def upgrade(connection) -> None:
    """Add normalized event metadata and make incident event times explicitly UTC."""
    json_type = "JSONB" if connection.dialect.name == "postgresql" else "JSON"
    event_columns = _columns(connection, "incident_alert_events")
    if event_columns and "normalized_json" not in event_columns:
        connection.execute(
            text(f"ALTER TABLE incident_alert_events ADD COLUMN normalized_json {json_type}")
        )
    event_columns = _columns(connection, "incident_alert_events")
    if event_columns and "received_at" not in event_columns:
        timestamp_type = (
            "TIMESTAMP WITH TIME ZONE"
            if connection.dialect.name == "postgresql"
            else "TIMESTAMP"
        )
        connection.execute(
            text(f"ALTER TABLE incident_alert_events ADD COLUMN received_at {timestamp_type}")
        )

    for table, columns in (
        ("incidents", ("first_seen", "last_seen")),
        ("incident_alert_events", ("triggered_at", "received_at")),
    ):
        for column in columns:
            _make_utc_column(connection, table, column)
