# IncidentLens

IncidentLens investigates ShopEasy incidents with a bounded LangGraph agent. It retrieves evidence through project-scoped Grafana and Supabase MCP integrations, validates citations and read-only SQL, and records optional LangSmith traces. Reports describe evidence and uncertainty for an engineer to review.

## Architecture

```mermaid
flowchart LR
  UI[React workbench] --> API[IncidentLens FastAPI + LangGraph]
  API -->|read-only MCP| G[Grafana MCP]
  G --> L[Loki]
  G --> P[Prometheus]
  G --> T[Tempo]
  API -->|read-only SQL MCP| S[Supabase MCP]
  S --> D[(Configured PostgreSQL project)]
  M[ShopEasy monolith] --> DB
  M -->|OTel| A[Alloy]
  A --> L
  A --> P
  A --> T
  API --> IL[(Separate IncidentLens PostgreSQL)]
  API -. optional traces and evals .-> LS[LangSmith]
```

The React workbench and FastAPI backend use a separate PostgreSQL database from ShopEasy. The local demo is a **single ShopEasy FastAPI process** with in-process checkout, inventory and mock payment routes. ShopEasy writes to its own PostgreSQL database and emits logs, metrics and traces to Loki, Prometheus and Tempo through Alloy. Grafana MCP exposes the observed telemetry; Supabase MCP provides read-only diagnostics against its configured PostgreSQL project. The live setup recorded below points Supabase MCP at a project unrelated to the local ShopEasy database, so those returned rows are not used to claim a local root cause. The demo controller and benchmark files are not connected to the investigator.

## Investigation approaches

The existing LangGraph workflow plans bounded tool calls, reads approved evidence, revises hypotheses and returns a structured report. A fixed-retrieval workflow is included only for the comparative synthetic evaluation. Both workflows use the same configured investigator model and common Grafana/Supabase MCP dispatcher. Evaluation uses a separate semantic grader model.

## Evidence and security

- Project authorization intersects the supported tool catalog, discovered MCP tools and configured permissions.
- Supabase queries are parsed with a PostgreSQL AST policy, restricted to read-only query shapes and bounded results. Live access also requires a read-only database role and restricted schema/function grants.
- Retrieved log, metric, trace and database text is untrusted evidence. It cannot change authorization or tool policy.
- IncidentLens has no source-code investigation or automated pull-request remediation integration.
- LangSmith is optional tracing/evaluation infrastructure, not an incident evidence source.

## Local application and demo

Copy `.env.example` to `.env`, set a model key and local Grafana MCP tokens, then run:

```sh
docker compose up --build -d
```

Compose starts separate local PostgreSQL databases for IncidentLens and ShopEasy. ShopEasy is exposed on port `8001`; the loopback-only demo controller is on `5010`; Grafana is on `3001`; Locust is on `8089`. Run the React workbench with `cd log-analyzer-frontend && npm ci && npm start`.

The five live demo faults are database row-lock contention, a bounded product-search catalog scan, database connection-pool pressure, a controlled application exception, and mock-payment latency. See [the scenario guide](demo-controller/SCENARIOS.md), [runbook](demo-controller/RUNBOOK.md), and [measured live results](demo-controller/LIVE_RESULTS.md). Reset and recovery instructions are in the runbook.

To configure integrations, connect Grafana MCP at `http://grafana-mcp:8000/mcp`. Configure Supabase MCP with read-only credentials for the monitored ShopEasy database if you need live database evidence. Keep it separate from the IncidentLens database.

## Tests and evaluation

The supplied `diagnostic_scenarios.csv` and `prompt_injection_scenarios.csv` are the only active benchmark catalogs. The runner in `log-analyzer/evals/` validates and freezes the catalogs, performs fixture-backed comparisons of the agentic and fixed-retrieval workflows, and evaluates the 50 attacks with their matched clean controls. These are curated synthetic MCP replays, not live integration results or an independent held-out benchmark. Live demos are recorded separately.

Reproduce the backend, ShopEasy, and frontend checks with:

```sh
cd log-analyzer && .venv/bin/python -m pytest -q
cd ../log-server && ../log-analyzer/.venv/bin/python -m pytest -q
cd ../log-analyzer-frontend && npm test -- --watchAll=false --runInBand
```

The ShopEasy integration tests need `SHOPEASY_TEST_DATABASE_URL` set to a dedicated disposable PostgreSQL database whose name contains `test`; they drop and recreate their tables in that database. Set `OTEL_SDK_DISABLED=true` for this isolated run. They skip the database cases when the dedicated URL is not configured.

Freeze the two supplied catalogs and verify fixture dispatch/policy behavior with `cd log-analyzer && .venv/bin/python evals/run_benchmark.py --mode validate`. Run model-backed comparisons and injection controls with `--mode all --no-langsmith` to keep prompts, private references and results local. The measured results and limitations are recorded in [the current results](log-analyzer/evals/RESULTS.md). The former 100-case benchmark guide is retained as historical context only in [the evaluation archive](log-analyzer/evals/README.md).

## Technology

| Layer | Components |
| --- | --- |
| Workbench | React |
| API and investigator | FastAPI, LangGraph, LangChain |
| Diagnostics | Grafana MCP, Supabase MCP |
| Optional tracing and evaluation | LangSmith |
| Demo telemetry | OpenTelemetry, Alloy, Prometheus, Loki, Tempo, Grafana |
| Persistence | Separate PostgreSQL databases |
| Traffic | Locust |
