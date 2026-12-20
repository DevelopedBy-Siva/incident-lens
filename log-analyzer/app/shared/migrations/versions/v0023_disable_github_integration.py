from sqlalchemy import inspect, text

VERSION = "0023_disable_github_integration"


def upgrade(connection) -> None:
    """Disable legacy source-control integrations and erase their stored credentials."""
    inspector = inspect(connection)
    if inspector.has_table("project_integrations"):
        connection.execute(
            text(
                "UPDATE project_integrations "
                "SET enabled = FALSE, status = 'not_connected', config_json = '{}' "
                "WHERE integration_type = 'github_mcp'"
            )
        )
    if inspector.has_table("projects"):
        columns = {item["name"] for item in inspector.get_columns("projects")}
        if "auto_create_draft_prs" in columns:
            connection.execute(text("UPDATE projects SET auto_create_draft_prs = FALSE"))
            connection.execute(text("ALTER TABLE projects DROP COLUMN auto_create_draft_prs"))
