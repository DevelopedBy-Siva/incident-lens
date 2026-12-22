# FastAPI backend - LogAnalyzer

The backend is a FastAPI modular monolith. `app/api` exposes the HTTP API; `app/control` handles projects, auth, and persistence; `app/data` handles incidents and evidence; `app/serving` contains investigation workflows, tool authorization, and MCP adapters; `app/evaluation` contains the offline runners and scoring code.

The service stores its own operational data in the PostgreSQL database configured by `DATABASE_URL`. ShopEasy business data uses the separate `SHOP_DATABASE_URL`. Database credentials and platform data are not passed to Grafana, ShopEasy, or incident-investigation tools.

## Development

From this directory:

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pip install pytest
.venv/bin/uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Set `DATABASE_URL`, `SECRET_KEY`, and allowed `CORS_ORIGINS` in the environment. The integrated Compose configuration supplies these values from the repository-root `.env` file. The API readiness endpoint is `/ready`; OpenAPI documentation is at `/docs` when enabled.

Run backend tests with `.venv/bin/python -m pytest -q`. Run the comparative evaluation with `scripts/run_comparative_eval.py`; use `--dry-run` for local verification and explicit `--real --confirm-paid-run` flags for hosted model calls. See [`evals/README.md`](evals/README.md) for reproducible commands and metric definitions.

The production image includes synthetic scenario telemetry but excludes evaluation references and runner code. See `Dockerfile` and `.dockerignore` for that boundary.
