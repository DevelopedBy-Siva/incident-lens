import unittest

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import routes_auth, routes_incidents, routes_investigation
from app.api.routes_auth import get_current_project
from app.control.models import Project
from app.data.models import Incident
from app.main import app
from app.shared.database import Base, get_db
from app.shared.migrations.runner import run_migrations


class Phase0MigrationAndCleanupTests(unittest.TestCase):
    def test_v0015_migration_removes_retired_training_tables_and_project_columns(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        with engine.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE projects ("
                    "id VARCHAR PRIMARY KEY, "
                    "name VARCHAR NOT NULL, "
                    "password_hash VARCHAR NOT NULL, "
                    "base_model VARCHAR NOT NULL DEFAULT 'Qwen/Qwen3.5-4B', "
                    "active_artifact_id VARCHAR, "
                    "created_at TIMESTAMP, "
                    "is_active BOOLEAN, "
                    "is_test BOOLEAN)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE datasets ("
                    "id VARCHAR PRIMARY KEY, project_id VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE model_artifacts ("
                    "id VARCHAR PRIMARY KEY, project_id VARCHAR NOT NULL, dataset_id VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE training_jobs ("
                    "id VARCHAR PRIMARY KEY, project_id VARCHAR NOT NULL, dataset_id VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE schema_migrations ("
                    "version VARCHAR PRIMARY KEY, "
                    "applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)"
                )
            )
            for version in (
                "0002_model_lifecycle",
                "0003_dataset_record_count",
                "0004_shared_base_model",
                "0005_remove_remote_model_config",
                "0006_datadog_log_source",
                "0007_remove_datadog_environment",
                "0008_training_job_record_selection",
                "0009_dataset_record_selection",
                "0010_trained_dataset_status",
                "0011_training_job_progress",
                "0012_qwen35_base_model",
                "0013_ingested_log_ledger",
                "0014_analysis_root_cause",
            ):
                conn.execute(
                    text("INSERT INTO schema_migrations (version) VALUES (:version)"),
                    {"version": version},
                )

        run_migrations(engine)
        inspector = inspect(engine)
        self.assertFalse(inspector.has_table("training_jobs"))
        self.assertFalse(inspector.has_table("model_artifacts"))
        self.assertFalse(inspector.has_table("datasets"))
        project_columns = {c["name"] for c in inspector.get_columns("projects")}
        self.assertNotIn("base_model", project_columns)
        self.assertNotIn("active_artifact_id", project_columns)
        engine.dispose()

    def test_removed_model_lifecycle_routes_are_not_reachable(self):
        client = TestClient(app)
        for path in (
            "/api/datasets",
            "/api/training-jobs",
            "/api/model-artifacts",
            "/api/model-runtime",
        ):
            response = client.get(path)
            self.assertEqual(response.status_code, 404, f"Expected 404 for {path}")

    def test_on_demand_analyze_runs_without_local_model_runtime(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        db = Session()
        project = Project(name="migration-alpha", password_hash="hash")
        db.add(project)
        db.commit()
        db.refresh(project)

        incident = Incident(
            project_id=project.id,
            source="checkout-api",
            signature="db-pool",
            count=6,
            sample_lines=["ERROR ConnectionPoolExhaustedError: pool exhausted"],
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)

        from fastapi import FastAPI

        test_app = FastAPI()
        test_app.include_router(routes_auth.router, prefix="/api/auth")
        test_app.include_router(routes_incidents.router, prefix="/api")
        test_app.include_router(routes_investigation.router, prefix="/api")
        test_app.dependency_overrides[get_current_project] = lambda: project

        def override_db():
            yield db

        test_app.dependency_overrides[get_db] = override_db
        test_app.dependency_overrides[routes_auth.get_db] = override_db
        test_app.dependency_overrides[routes_incidents.get_db] = override_db
        test_app.dependency_overrides[routes_investigation.get_db] = override_db

        client = TestClient(test_app)
        from app.serving import orchestrator
        from app.shared import database

        with (
            unittest.mock.patch.object(orchestrator, "SessionLocal", Session),
            unittest.mock.patch.object(database, "SessionLocal", Session),
        ):
            response = client.post(f"/api/incidents/{incident.id}/analyze")

        self.assertEqual(response.status_code, 200)
        payload = response.json()["analysis"]
        self.assertEqual(payload["severity"], "high")
        self.assertEqual(payload["disposition"], "NEEDS_ONCALL")
        self.assertEqual(payload["analysis_source"], "rules")

        db.close()
        engine.dispose()


if __name__ == "__main__":
    unittest.main()
