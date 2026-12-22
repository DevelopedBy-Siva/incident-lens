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
- Runs manual investigations asynchronously through SQS and a Lambda worker, so the API can return while the investigation continues.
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
| Deployment | AWS ECS/Fargate, Lambda, SQS, ECR, ALB; Vercel |

## How the Agent Works

```mermaid
flowchart LR
    Alerts[Grafana alerts / webhooks] -->|ingest| API[FastAPI on ECS]
    API -->|store incidents and investigations| DB[(IncidentLens PostgreSQL)]

    Engineer[Engineer] --> Dashboard[Vercel dashboard]
    Dashboard -->|POST /api/incidents/id/investigate| API
    API -->|IDs and workflow| Queue[(SQS main queue)]
    Queue --> Worker[Lambda worker]
    Queue -->|after max receives| DLQ[(SQS DLQ)]

    Worker -->|load incident and project config| DB
    Worker --> Agent[LangGraph agent]
    Agent <-->|request evidence| Tools[Grafana MCP / optional Supabase MCP]
    Worker -->|progress and validated report| DB
    Dashboard -->|read investigation state through API| API
    API -->|investigation state| Dashboard
```

The agent starts with available alert and service context, then follows evidence gaps with scoped tools. It can stop when it has enough evidence or reaches its configured limits. Report checks confirm evidence references and apply investigation policy before the result is displayed.

In production, a manual **Investigate** request creates a queued record and publishes its IDs and workflow to SQS. A Lambda worker consumes the message, runs the investigation, and saves progress and results in PostgreSQL; the dashboard reads the updated state through the API. See the [production deployment guide](DEPLOYMENT.md) for the queue, retry, and DLQ configuration.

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

You’ll need Docker with Compose. The root Compose stack runs the **ShopEasy demo app**, **demo controller**, **Locust traffic generator**, **telemetry pipeline** (Alloy, Prometheus, Loki, Tempo), **Grafana**, **`grafana-mcp`**, and the unified **Caddy gateway**. It does **not** run `log-analyzer` or `log-analyzer-frontend` — those run separately (or on AWS + Vercel).

1. Create your local environment file:

   ```sh
   cp .env.example .env
   ```

   Keep `.env` local. Set `GRAFANA_ADMIN_PASSWORD`, `GRAFANA_SERVICE_ACCOUNT_TOKEN`, `MCP_GRAFANA_SERVER_TOKEN`, and (if sending alerts to a deployed IncidentLens instance) `INCIDENTLENS_WEBHOOK_URL`.

2. Start the local demo and telemetry stack:

   ```sh
   docker compose up --build -d
   ```

| Service | Local URL |
| --- | --- |
| ShopEasy demo app | `http://localhost:8001` |
| Demo controller | `http://localhost:5010` |
| Locust load generator | `http://localhost:8089` |
| Grafana UI | `http://localhost:3001` |
| Grafana MCP (direct) | `http://localhost:8002` |
| Unified gateway (Grafana + `/mcp`) | `http://localhost:8080` |

To connect a hosted IncidentLens instance to this local stack, expose the gateway through **one** Cloudflare Tunnel:

```sh
cloudflared tunnel --url http://localhost:8080
```

Configure IncidentLens with `https://<tunnel-host>` as **Grafana URL** and `https://<tunnel-host>/mcp` as **Grafana MCP Endpoint**. For named tunnels and full fault-injection steps, see [demo-controller/RUNBOOK.md](demo-controller/RUNBOOK.md).

`log-analyzer` and `log-analyzer-frontend` are run separately outside the root Compose stack (see [Deployment](#deployment) for the AWS/Vercel setup).

## Deployment

The production setup runs the FastAPI service on ECS Fargate, queues investigations through SQS, and processes them with a Lambda worker. The React frontend is hosted on Vercel and proxies `/api/*` requests to the API. GitHub Actions tests changes and publishes API and worker images to ECR; ECS and Lambda releases are selected separately after publication.

See [DEPLOYMENT.md](DEPLOYMENT.md) for the AWS resources, runtime configuration, queue and retry behavior, GitHub Actions release flow, Vercel routing, and troubleshooting steps. The deployment guide also documents the current ALB TLS limitation.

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
├── DEPLOYMENT.md                # AWS, queue, image release, and Vercel deployment guide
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
