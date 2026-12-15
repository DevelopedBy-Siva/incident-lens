from sqlalchemy import inspect, text

VERSION = "0015_remove_training_and_local_models"

RETIRED_TABLES = (
    "training_jobs",
    "model_artifacts",
    "datasets",
)

RETIRED_PROJECT_COLUMNS = (
    "active_artifact_id",
    "base_model",
)


def upgrade(connection) -> None:
    """Drop retired training tables and local model/adapter columns on projects."""
    inspector = inspect(connection)

    for table_name in RETIRED_TABLES:
        if inspector.has_table(table_name):
            connection.execute(text(f"DROP TABLE {table_name}"))

    if not inspector.has_table("projects"):
        return

    columns = {column["name"] for column in inspector.get_columns("projects")}
    for column_name in RETIRED_PROJECT_COLUMNS:
        if column_name in columns:
            connection.execute(text(f"ALTER TABLE projects DROP COLUMN {column_name}"))
