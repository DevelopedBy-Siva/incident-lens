import unittest
from unittest.mock import patch

from app.api import routes_auth, routes_incidents
from app.api.routes_auth import get_current_project
from app.control.models import Project
from app.data.models import Incident
from app.serving.models import ActionLog, Analysis, InvestigationRun
from app.shared.database import Base, get_db
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


class ProjectConfigurationApiTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.db = self.Session()
        self.project = Project(name="alpha", password_hash="hash")
        self.other_project = Project(name="beta", password_hash="hash")
        self.db.add_all([self.project, self.other_project])
        self.db.commit()
        self.db.refresh(self.project)
        self.db.refresh(self.other_project)

        app = FastAPI()
        app.include_router(routes_auth.router, prefix="/api/auth")
        app.include_router(routes_incidents.router, prefix="/api")
        app.dependency_overrides[get_current_project] = lambda: self.project

        def override_db():
            yield self.db

        app.dependency_overrides[get_db] = override_db
        app.dependency_overrides[routes_auth.get_db] = override_db
        app.dependency_overrides[routes_incidents.get_db] = override_db
        self.client = TestClient(app)

    def tearDown(self):
        self.db.close()
        self.engine.dispose()

    def test_default_observability_provider_is_grafana_and_unconfigured_by_default(self):
        response = self.client.get("/api/auth/settings/status")
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["observability"]["provider"], "grafana")
        self.assertFalse(body["observability"]["configured"])

    def test_update_settings_email_only(self):
        response = self.client.put(
            "/api/auth/settings",
            json={"user_email": "oncall@shopeasy.io"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["project"]["user_email"], "oncall@shopeasy.io")

    def test_update_settings_groq_llm_provider(self):
        bad = self.client.put(
            "/api/auth/settings",
            json={"llm_provider": "openai", "llm_model": "gpt-4o-mini"},
        )
        self.assertEqual(bad.status_code, 422)

        ok = self.client.put(
            "/api/auth/settings",
            json={
                "llm_provider": "groq",
                "llm_model": "llama-3.3-70b-versatile",
                "llm_api_key": "gsk_test_groq_secret_key_123456",
            },
        )
        self.assertEqual(ok.status_code, 200)
        proj = ok.json()["project"]
        self.assertEqual(proj["llm_provider"], "groq")
        self.assertEqual(proj["llm_model"], "llama-3.3-70b-versatile")
        self.assertTrue(proj["llm_api_key_configured"])
        self.assertEqual(proj["llm_api_key"], "••••••")

    def test_clear_deletes_only_current_project_incident_data(self):
        incident = Incident(
            project_id=self.project.id,
            source="checkout",
            signature="current",
            sample_lines=["ERROR current"],
        )
        other_incident = Incident(
            project_id=self.other_project.id,
            source="billing",
            signature="other",
            sample_lines=["ERROR other"],
        )
        self.db.add_all([incident, other_incident])
        self.db.flush()
        self.db.add_all(
            [
                Analysis(incident_id=incident.id, summary="current"),
                Analysis(incident_id=other_incident.id, summary="other"),
                ActionLog(project_id=self.project.id, incident_id=incident.id),
                ActionLog(
                    project_id=self.other_project.id, incident_id=other_incident.id
                ),
                InvestigationRun(project_id=self.project.id, incident_id=incident.id),
                InvestigationRun(
                    project_id=self.other_project.id, incident_id=other_incident.id
                ),
            ]
        )
        self.db.commit()

        response = self.client.delete("/api/incidents")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["deleted"]["incidents"], 1)
        self.assertEqual(
            self.db.query(Incident)
            .filter(Incident.project_id == self.project.id)
            .count(),
            0,
        )
        self.assertEqual(
            self.db.query(Incident)
            .filter(Incident.project_id == self.other_project.id)
            .count(),
            1,
        )
        self.assertEqual(self.db.query(Analysis).count(), 1)
        self.assertEqual(self.db.query(ActionLog).count(), 1)
        self.assertEqual(self.db.query(InvestigationRun).count(), 1)

    def test_incident_list_accepts_multiple_severities(self):
        incidents = [
            Incident(
                project_id=self.project.id,
                source="checkout",
                signature=f"severity-{severity}",
                sample_lines=[f"ERROR {severity}"],
            )
            for severity in ("low", "medium", "high", "critical")
        ]
        self.db.add_all(incidents)
        self.db.flush()
        self.db.add_all(
            [
                Analysis(
                    incident_id=incident.id,
                    severity=severity,
                    summary=severity,
                )
                for incident, severity in zip(
                    incidents, ("low", "medium", "high", "critical")
                )
            ]
        )
        self.db.add(
            Incident(
                project_id=self.project.id,
                source="checkout",
                signature="severity-fallback-low",
                sample_lines=["ERROR fallback low"],
                count=1,
            )
        )
        self.db.commit()

        response = self.client.get(
            "/api/incidents", params={"severity": "medium,high,critical"}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            {item["analysis"]["severity"] for item in response.json()["items"]},
            {"medium", "high", "critical"},
        )
        self.assertEqual(response.json()["total"], 3)

        low_response = self.client.get(
            "/api/incidents", params={"severity": "low", "page_size": 5}
        )

        self.assertEqual(low_response.status_code, 200)
        self.assertEqual(low_response.json()["total"], 2)
        self.assertEqual(low_response.json()["total_pages"], 1)
        self.assertEqual(len(low_response.json()["items"]), 2)

    def test_delete_project_removes_only_authenticated_project(self):
        incident = Incident(
            project_id=self.project.id,
            source="checkout",
            signature="delete-me",
            sample_lines=["ERROR delete me"],
        )
        self.db.add(incident)
        self.db.commit()

        response = self.client.delete("/api/auth/project")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "deleted")
        self.assertIsNone(
            self.db.query(Project).filter(Project.id == self.project.id).first()
        )
        self.assertIsNotNone(
            self.db.query(Project).filter(Project.id == self.other_project.id).first()
        )
        self.assertEqual(
            self.db.query(Incident)
            .filter(Incident.project_id == self.project.id)
            .count(),
            0,
        )


if __name__ == "__main__":
    unittest.main()
