from sqlalchemy import inspect, text

VERSION = "0021_guardrails_and_remediation_settings"


def upgrade(connection) -> None:
    """Add per-project draft PR opt-in and daily investigation cap columns."""
    inspector = inspect(connection)
    if inspector.has_table("projects"):
        cols = {c["name"] for c in inspector.get_columns("projects")}
        if "auto_create_draft_prs" not in cols:
            connection.execute(
                text(
                    "ALTER TABLE projects "
                    "ADD COLUMN auto_create_draft_prs BOOLEAN NOT NULL DEFAULT FALSE"
                )
            )
        if "max_daily_investigations" not in cols:
            connection.execute(
                text(
                    "ALTER TABLE projects "
                    "ADD COLUMN max_daily_investigations INTEGER NOT NULL DEFAULT 20"
                )
            )
