"""Deployment readiness, packaging isolation, and CI/CD configuration tests."""

from __future__ import annotations

import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "log-analyzer"
FRONTEND_DIR = REPO_ROOT / "log-analyzer-frontend"


def test_dockerfile_and_dockerignore_isolate_eval_references_and_gpu_deps():
    dockerfile = (BACKEND_DIR / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY fixtures/scenarios/ ./fixtures/scenarios/" in dockerfile
    assert "fixtures/evaluations" not in dockerfile
    assert '"--workers", "1"' in dockerfile
    assert "/health" in dockerfile

    dockerignore = {
        line.strip()
        for line in (BACKEND_DIR / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert "fixtures/evaluations/" in dockerignore
    assert "app/evaluation/" in dockerignore
    assert ".env" in dockerignore
    assert "evals/" in dockerignore

    requirements = (BACKEND_DIR / "requirements.txt").read_text(encoding="utf-8").lower()
    for retired in ("torch", "transformers", "peft", "bitsandbytes", "accelerate", "trl", "vllm", "cuda", "ddtrace"):
        assert retired not in requirements

    compose_prod = (REPO_ROOT / "compose.prod.yaml").read_text(encoding="utf-8")
    assert "127.0.0.1:${APP_PORT:-8000}:8000" in compose_prod
    assert "log-server:" not in compose_prod
    assert "LOG_SERVER_URL" not in compose_prod

    ls_dockerfile = (REPO_ROOT / "log-server" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY shopeasy ./shopeasy" in ls_dockerfile
    assert "fixtures" not in ls_dockerfile
    controller_dockerfile = (REPO_ROOT / "demo-controller" / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY main.py ." in controller_dockerfile


def test_log_analyzer_workflow_runs_backend_tests_and_builds_image_without_deploying():
    ci_wf = (REPO_ROOT / ".github" / "workflows" / "log-analyzer-ci.yml").read_text(
        encoding="utf-8"
    )
    assert "Run backend tests" in ci_wf
    assert "python -m pytest -v" in ci_wf
    assert "docker build" in ci_wf
    assert "Verify image contents" in ci_wf
    assert "deploy:" not in ci_wf
    assert "EC2_" not in ci_wf
    assert not (REPO_ROOT / ".github" / "workflows" / "deploy-log-analyzer.yml").exists()
    assert not (REPO_ROOT / ".github" / "workflows" / "shopeasy-ci.yml").exists()


def test_vercel_spa_rewrites_and_readme_sections_present():
    vercel_cfg = json.loads((FRONTEND_DIR / "vercel.json").read_text(encoding="utf-8"))
    rewrites = vercel_cfg.get("rewrites") or []
    assert any(r.get("destination") == "/index.html" for r in rewrites)

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for heading in (
        "## Why IncidentLens",
        "## What It Does",
        "## Tech Stack",
        "## How the Agent Works",
        "## Evaluation",
        "## Run Locally",
        "## Use and Verify",
    ):
        assert heading in readme
