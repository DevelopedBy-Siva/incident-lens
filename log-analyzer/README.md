# Log Analyzer (Backend)

FastAPI modular monolith for IncidentLens organized into Control, Data, Serving, Evaluation (offline/CI only), and Shared layers.

## Key Runtime Capabilities

- **Scenario Investigations (`app/api/routes_phase7.py`, `app/serving/scenario_runner.py`)**: Exposes `GET /health`, `GET /scenarios`, `POST /investigations`, `POST /investigations/{id}/retry`, `GET /investigations/{id}`, `GET /investigations/{id}/steps`, and `GET /evaluations`.
- **Bounded In-Process Worker**: Uses one `ThreadPoolExecutor(max_workers=1)` worker, persists incremental steps/evidence/reports to `scenario_investigations` (`JSONB` on PostgreSQL), marks stale tasks `interrupted` on startup, and enforces rate, concurrency, and daily LLM usage limits.
- **Datadog Ingestion (`app/data/ingestion/datadog_connector.py`)**: Authenticated projects can also ingest Datadog v2 logs and view live incidents on `/dashboard`.

## Local PostgreSQL

From the repository root:

```bash
cp .env.example .env
docker compose up -d postgres
```

The default `DATABASE_URL` connects to `postgresql://incidentlens:incidentlens@localhost:5432/incidentlens`.

## Production Container Verification

```bash
docker build -t incident-lens-backend:local ./log-analyzer
```

`log-analyzer/.dockerignore` and `log-analyzer/Dockerfile` include `fixtures/scenarios/` while excluding `fixtures/evaluations/` and `app/evaluation/` from production images.
