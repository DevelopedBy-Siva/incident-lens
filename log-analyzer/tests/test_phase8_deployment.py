"""Phase 8 deployment readiness, packaging isolation, and CI/CD configuration tests."""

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


def test_ci_cd_and_manual_eval_workflows_enforce_safety_and_rollback():
    deploy_wf = (REPO_ROOT / ".github" / "workflows" / "deploy-log-analyzer.yml").read_text(
        encoding="utf-8"
    )
    assert "backend-ci:" in deploy_wf
    assert "frontend-ci:" in deploy_wf
    assert "docker-build:" in deploy_wf
    assert "needs: [backend-ci, frontend-ci, docker-build]" in deploy_wf
    assert "--exclude='log-analyzer/fixtures/evaluations'" in deploy_wf
    assert "--exclude='log-analyzer/app/evaluation'" in deploy_wf
    assert "http://localhost:8000/ready" in deploy_wf
    assert "http://localhost:8000/scenarios" in deploy_wf
    assert "Rolled back to" in deploy_wf
    assert "MAX_CONCURRENT_INVESTIGATIONS" in deploy_wf
    assert "GLOBAL_INVESTIGATION_RATE_LIMIT_PER_MINUTE" in deploy_wf
    assert "TRUST_PROXY_HEADERS" in deploy_wf
    assert "DATADOG" not in deploy_wf.upper()
    assert "LANGSMITH_API_KEY" in deploy_wf

    shopeasy_wf = (REPO_ROOT / ".github" / "workflows" / "shopeasy-ci.yml").read_text(encoding="utf-8")
    assert "log-server/tests" in shopeasy_wf
    assert "demo-controller" in shopeasy_wf

    eval_wf = (REPO_ROOT / ".github" / "workflows" / "evaluate-phase6.yml").read_text(
        encoding="utf-8"
    )
    assert "workflow_dispatch:" in eval_wf
    assert "confirm_paid_run:" in eval_wf
    assert "scripts/run_phase6_eval.py" in eval_wf


def test_vercel_spa_rewrites_and_readme_sections_present():
    vercel_cfg = json.loads((FRONTEND_DIR / "vercel.json").read_text(encoding="utf-8"))
    rewrites = vercel_cfg.get("rewrites") or []
    assert any(r.get("destination") == "/index.html" for r in rewrites)

    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    for heading in (
        "## Architecture",
        "## Investigation approaches",
        "## Offline evaluation",
        "## Live ShopEasy scenarios",
        "## Guardrails and security",
        "## Local development",
        "## Deployment",
        "## Known limitations",
    ):
        assert heading in readme
    assert "log-analyzer/fixtures/evaluations/" in readme
