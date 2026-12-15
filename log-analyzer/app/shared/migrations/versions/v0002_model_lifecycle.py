from sqlalchemy import inspect

from app.control.models import Project

VERSION = "0002_model_lifecycle"


def upgrade(connection) -> None:
    """Historical model-lifecycle migration; tables/columns are retired in v0015."""
    inspector = inspect(connection)

    if not inspector.has_table(Project.__tablename__):
        Project.__table__.create(connection, checkfirst=True)
