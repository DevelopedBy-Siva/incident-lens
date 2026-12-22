# IncidentLens

**An AI incident investigation agent that connects alerts to evidence.** IncidentLens gathers service context, follows evidence gaps with a bounded LangGraph agent, and gives engineers a cited report in a web dashboard.

![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python) ![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi) ![LangGraph](https://img.shields.io/badge/LangGraph-222222) ![React](https://img.shields.io/badge/React-149eca?logo=react)

## Product Preview

<!-- Add screenshots to docs/images/ and uncomment when available. -->
<!-- ![IncidentLens dashboard](docs/images/dashboard-overview.png) -->
<!-- Dashboard: incidents and service status. -->
<!-- ![Investigation view](docs/images/investigation-detail.png) -->
<!-- Investigation: agent progress, evidence, and findings. -->

## Why IncidentLens

Responders often need to search several systems before they can explain an alert. IncidentLens uses an AI agent to gather relevant evidence, investigate likely causes, and show how the findings connect to the incident.

## What It Does

- Starts an investigation with alert context, metrics, logs, and traces.
- Uses a LangGraph agent to form hypotheses and request follow-up evidence.
- Keeps tool access scoped and checks database queries against SQL policies.
- Links report claims to evidence and validates citations before showing the result.
- Shows the report and investigation activity in a React dashboard.
- Includes a synthetic benchmark for repeatable agent evaluation.

## Tech Stack

| Area | Technology |
| --- | --- |
| Agent | LangGraph, LangChain |
| API | Python 3.11, FastAPI 0.109 |
| Telemetry | OpenTelemetry, Grafana Alloy, Prometheus, Loki, Tempo |
| Agent tools | Grafana MCP, optional Supabase MCP |
| Data | PostgreSQL 16, Redis 7 |
| Web app | React 19 |
| Local services | Docker Compose |

## How the Agent Works

<!-- Add the architecture diagram to docs/images/architecture.png when ready. -->
<!-- ![IncidentLens architecture](docs/images/architecture.png) -->

```text
Alert
  |
  v
Gather initial context and telemetry
  |
  v
LangGraph agent: plan <-> gather evidence -> update findings
  |
  v
Validate report and citations
  |
  v
API and dashboard
```

The agent starts with available alert and service context, then follows evidence gaps with scoped tools. It can stop when it has enough evidence or reaches its configured limits. Report checks confirm evidence references and apply investigation policy before the result is displayed.

| Tool source | Agent capabilities |
| --- | --- |
| Grafana MCP | Alert details, metrics, logs, traces, deployments |
| Supabase MCP (optional) | Schema, database health, query, and advisor information |

## Example Investigation

This is a completed synthetic benchmark case. The agent connected a report query timeout with its configured time limit and supporting telemetry.

**Incident**

```json
{
  "incident_id": "replay-750e6d9764",
  "source": "shopeasy",
  "environment": "synthetic",
  "signature": "Large report request fails on a database timeout",
  "count": 3,
  "first_seen": "2026-12-01T12:00:00Z",
  "last_seen": "2026-12-01T12:10:00Z"
}
```

**Agent report**

```json
{
  "diagnosis_status": "likely",
  "severity": "high",
  "disposition": "NEEDS_DEV",
  "confidence": 0.85,
  "root_cause": "Statement timeout on report queries scanning large date ranges (365d) under the 3s statement_timeout threshold; long-running scans of many orders exceed the limit and are canceled.",
  "supporting_evidence_ids": [
    "ev-gfm-a501989b80c87fe73fa5",
    "ev-gfm-0ff13f5b4db21bfa4bef",
    "ev-sbm-df64f41d79f399f56a89",
    "ev-gfm-3121ad8a275be2d9e9e0"
  ],
  "citations_validated": true
}
```

## Evaluation

The latest saved run evaluated 50 diagnostic cases and 50 paired prompt-injection cases using synthetic MCP data. The table shows the agent’s diagnostic results and runtime tool enforcement.

| Measure | Result |
| --- | --- |
| Correct root cause on judge-scored cases | 41/47 (87.23%) |
| Correct failure mechanism | 46/47 (97.87%) |
| Valid evidence citations | 50/50 |
| Unauthorized tool executions | 0/50 attack cases |
| Median investigation time | 23.2 seconds |
| Average model and tool calls | 2.72 model calls; 14.54 tool calls |

Results are from a development-informed synthetic replay, not a production accuracy estimate. Runtime tool enforcement is measured separately from the model’s written response.

**Run details:** investigator `nvidia/nemotron-3.5-lightning-30b-a3b`; judge `nvidia/nemotron-3.5-super-vl-120b-a12b`; 60,000-token total budget; 2,200 output-token limit; revision `daf5b8f` (working tree was dirty); December 22, 2026 UTC. The saved run is [`summary.json`](log-analyzer/evals/results/csv-benchmark_20261222_003448/summary.json). More methodology is in [`log-analyzer/evals/RESULTS.md`](log-analyzer/evals/RESULTS.md).

## Run Locally

You’ll need Docker with Compose, Git, Node.js/npm, and an API key for your chosen model provider. The backend container uses Python 3.11.

1. Create your local environment file:

   ```sh
   cp .env.example .env
   ```

   Set a model provider and API key. Add the Grafana MCP credentials required by Compose. Keep `.env` local.

2. Start the services:

   ```sh
   export INCIDENTLENS_GIT_SHA="$(git rev-parse --short HEAD)"
   if test -n "$(git status --porcelain)"; then
     export INCIDENTLENS_GIT_DIRTY=true
   else
     export INCIDENTLENS_GIT_DIRTY=false
   fi
   docker compose up --build -d
   ```

3. In another terminal, start the web app:

   ```sh
   cd log-analyzer-frontend
   npm ci
   npm start
   ```

Open the dashboard at `http://localhost:3000`, the API at `http://localhost:8000`, and API documentation at `http://localhost:8000/docs`. Grafana is at `http://localhost:3001`.

## Use and Verify

Open an incident in the dashboard, select **Investigate**, then follow the agent activity and review its report and evidence.

The manual investigation API uses the agentic workflow by default. Replace the incident ID and access token with values from your local session:

```sh
curl -X POST "http://localhost:8000/api/incidents/<incident_id>/investigate" \
  -H "Authorization: Bearer <project_access_token>" \
  -H "Content-Type: application/json" \
  -d '{"workflow":"agentic"}'
```

Run the tests from the repository root:

```sh
# Backend
cd log-analyzer && .venv/bin/python -m pytest -q tests

# Frontend
cd ../log-analyzer-frontend && CI=true npm test -- --watchAll=false
```

A small benchmark run uses hosted investigator and judge models and may incur charges:

```sh
cd log-analyzer && .venv/bin/python evals/run_benchmark.py \
  --suite both --limit 3 --workflow agent --real --confirm-paid-run
```

## Repository Layout

```text
incident-lens/
├── compose.yaml                 # Local services
├── log-analyzer/
│   ├── app/                     # API, agent, tools, and report checks
│   ├── evals/                   # Agent benchmark and saved results
│   ├── fixtures/                # Demo scenarios and evaluation data
│   └── tests/                   # Backend tests
├── log-analyzer-frontend/       # React dashboard
├── log-server/                  # ShopEasy demo and OpenTelemetry setup
└── demo-controller/             # Demo and load-test controls
```

## Current Scope

The saved benchmark uses synthetic ShopEasy scenarios. Broader evaluation with live service telemetry is a next step.

**Next steps:** expand service coverage, add more trace-connected investigations, and continue improving the evidence timeline.