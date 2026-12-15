# Log Analyzer (Backend)

FastAPI modular monolith for IncidentLens organized into Control, Data, Serving, Evaluation (offline/CI only), and Shared layers.

## Key Runtime Capabilities

- **Scenario Investigations (`app/api/routes_phase7.py`, `app/serving/scenario_runner.py`)**: Exposes `GET /health`, `GET /scenarios`, `POST /investigations`, `POST /investigations/{id}/retry`, `GET /investigations/{id}`, `GET /investigations/{id}/steps`, and `GET /evaluations`.
- **Bounded In-Process Worker**: Uses one `ThreadPoolExecutor(max_workers=1)` worker, persists incremental steps/evidence/reports to `scenario_investigations` (`JSONB` on PostgreSQL), marks stale tasks `interrupted` on startup, and enforces rate, concurrency, and daily LLM usage limits.
- **Live integrations**: Grafana supplies actual alert and telemetry evidence. The ShopEasy live application is maintained separately under the repository's `log-server/` directory and is not used for offline fixture replay.

## Local PostgreSQL

From the repository root:

```bash
cp .env.example .env
docker compose up -d postgres
```

The default `DATABASE_URL` connects to `postgresql://incidentlens:incidentlens@localhost:5432/incidentlens`. This is the IncidentLens operational database. Customer application data belongs in a separate Supabase PostgreSQL project and is reached through its own per-project Supabase MCP integration using read-only tools.

## Production Container Verification

```bash
docker build -t incident-lens-backend:local ./log-analyzer
```

`log-analyzer/.dockerignore` and `log-analyzer/Dockerfile` include `fixtures/scenarios/` while excluding `fixtures/evaluations/` and `app/evaluation/` from production images.
