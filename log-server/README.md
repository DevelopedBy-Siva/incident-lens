# Synthetic Telemetry Server (`log-server`)

Standalone FastAPI telemetry and scenario replay server used by IncidentLens in controlled testbed runs and demos.

## What It Does
- Loads bounded scenario packs from `fixtures/scenarios/` (never evaluation ground-truth files).
- Manages isolated, reproducible scenario replay runs (`MAX_ACTIVE_RUNS = 20`) with `POST /runs`, `POST /runs/{run_id}/advance`, `POST /runs/{run_id}/reset`, and `DELETE /runs/{run_id}`.
- Serves normalized read-only observability and database telemetry endpoints:
  - `POST /runs/{run_id}/tools/search_logs`
  - `POST /runs/{run_id}/tools/get_metrics` (and `/query_metrics`)
  - `POST /runs/{run_id}/tools/get_deployments`
  - `POST /runs/{run_id}/tools/get_traces`
  - `POST /runs/{run_id}/tools/get_connection_stats` (Supabase controlled testbed)
  - `POST /runs/{run_id}/tools/get_lock_waits` (Supabase controlled testbed)
  - `POST /runs/{run_id}/tools/get_slow_queries` (Supabase controlled testbed)
- Optionally pushes released scenario logs or `data/data.log` lines to Grafana Loki HTTP intake (`POST /runs/{run_id}/ship-grafana`, `POST /api/start`, `POST /api/stop`).

## Running Tests
```bash
cd log-server
../log-analyzer/.venv/bin/python -m pytest tests/test_scenarios.py -v
```
