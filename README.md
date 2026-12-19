# IncidentLens

**Agentic AI incident investigation powered by LangGraph and Model Context Protocol (MCP).**

IncidentLens is an AI-powered incident investigation workbench that autonomously investigates operational failures by retrieving and correlating evidence across observability, database, and source-control systems.

The platform uses a bounded LangGraph workflow to select diagnostic tools, follow evidence, develop hypotheses, and generate structured investigation reports with traceable citations and explicit uncertainty.

Built with FastAPI and React, IncidentLens integrates with Grafana, Supabase, and GitHub through secure, project-scoped MCP connections. Engineers retain full control over remediation decisions.

## Core Capabilities

- **Autonomous Incident Investigation** — Dynamically selects diagnostic tools, follows evidence, and adapts the investigation to observed failures.
- **Cross-System Diagnosis** — Correlates logs, metrics, distributed traces, database diagnostics, deployment information, and source-code evidence.
- **MCP Integrations** — Connects Grafana, Supabase, and GitHub through authorized, read-only tool interfaces.
- **Evidence-Grounded Reports** — Produces structured diagnostic findings with traceable evidence citations, confidence, and explicit uncertainty.
- **Incident Investigation Workbench** — Provides incident history, investigation progress, tool activity, diagnostic reports, and supporting evidence through a React interface.
- **Secure Tool Execution** — Enforces project-scoped authorization, query validation, bounded resource consumption, and read-only access.
- **Observable Microservice Environment** — Includes a distributed application that generates real traffic, telemetry, and controlled operational failures.

## Application Screenshots

<img src="img/1.webp" alt="IncidentLens application screenshot 1" width="100%" />

<table>
  <tr>
    <td width="50%"><img src="img/2.webp" alt="IncidentLens application screenshot 2" width="100%" /></td>
    <td width="50%"><img src="img/3.webp" alt="IncidentLens application screenshot 3" width="100%" /></td>
  </tr>
</table>

<img src="img/4.webp" alt="IncidentLens application screenshot 4" width="100%" />

<table>
  <tr>
    <td width="50%"><img src="img/5.webp" alt="IncidentLens application screenshot 5" width="100%" /></td>
    <td width="50%"><img src="img/6.webp" alt="IncidentLens application screenshot 6" width="100%" /></td>
  </tr>
</table>

## Architecture

![IncidentLens system architecture](img/incidentlens-architecture.jpeg)

IncidentLens receives operational incidents through Grafana alert webhooks or engineer-initiated investigations.

The FastAPI backend manages incident state, integration configuration, authorization, and investigation execution. A LangGraph-based agent dynamically acquires evidence through approved MCP tools and generates a validated diagnostic report for review in the workbench.

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Frontend | React |
| Backend | Python, FastAPI |
| Agentic AI | LangGraph, LLM tool calling |
| Tool integrations | Model Context Protocol (MCP) |
| Observability | Grafana, Loki, Prometheus, Tempo |
| Telemetry collection | OpenTelemetry, Grafana Alloy |
| Persistence | PostgreSQL, Supabase |
| Source-code integration | GitHub MCP |
| Load testing | Locust |
| Infrastructure | Docker, Docker Compose |

## Agentic Investigation

The investigation engine uses a bounded LangGraph workflow to autonomously explore operational incidents.

Rather than relying on a predefined diagnostic sequence, the agent selects relevant tools based on incident context, retrieved evidence, and unresolved diagnostic questions.

### Investigation Workflow

1. **Incident Intake** — Receives an operational alert or engineer-initiated investigation.
2. **Context Understanding** — Identifies affected services, incident time windows, and initial diagnostic leads.
3. **Evidence Acquisition** — Dynamically selects authorized MCP tools to retrieve relevant operational evidence.
4. **Iterative Investigation** — Correlates findings, evaluates hypotheses, and follows additional evidence where necessary.
5. **Report Generation** — Produces a structured diagnosis containing supporting evidence, confidence, and unresolved questions.
6. **Report Validation** — Checks evidence references, qualifies unsupported claims, and enforces safety policies before presenting findings.

Investigations operate within configurable token, time, and tool-call budgets. Tool executions, evidence provenance, model usage, and validation decisions are recorded throughout the workflow.

## MCP Integrations

| Integration | Diagnostic Capabilities |
| --- | --- |
| Grafana MCP | Log queries, metric analysis, distributed traces, and alert context |
| Supabase MCP | Database schema inspection, read-only SQL queries, and database diagnostics |
| GitHub MCP | Source-code inspection and commit history |

Integrations are configured independently for each project. The investigation engine can only execute tools explicitly authorized for that project.

This allows IncidentLens to investigate failures across multiple systems without granting unrestricted access to infrastructure.

## Evidence Integrity & Security

Security and evidence integrity are enforced throughout the investigation lifecycle.

- **Project isolation** — Integration access is scoped to approved projects, services, repositories, and resources.
- **Read-only execution** — Investigation tools cannot modify monitored systems or execute remediation.
- **SQL validation** — Database queries are parsed and validated against a PostgreSQL abstract syntax tree policy.
- **Source-code restrictions** — GitHub access is limited to authorized repository references and paths.
- **Evidence provenance** — Report citations are checked against evidence retrieved during the investigation.
- **Prompt-injection protection** — Retrieved logs, database content, and source files are treated as untrusted data rather than executable instructions.
- **Diagnostic uncertainty** — Reports distinguish supported failure mechanisms from unconfirmed underlying causes.
- **Resource limits** — Investigations operate within bounded execution, token, and tool-call budgets.

IncidentLens provides diagnostic findings and remediation recommendations. Engineers retain control over all operational changes.

## Demonstration Environment

IncidentLens includes **ShopEasy**, a distributed microservice application designed to generate realistic operational telemetry.

The environment consists of Checkout, Payment, and Inventory services, backed by PostgreSQL and Redis.

ShopEasy generates real application traffic, structured logs, metrics, distributed traces, and database operations through OpenTelemetry and the Grafana observability stack.

A dedicated local demo controller supports bounded fault scenarios, including:

- Downstream payment latency.
- Database locking and contention.
- Cache latency.
- Inventory consistency failures.
- Currency rounding errors.
- Ambiguous checkout failures.

These scenarios allow engineers to demonstrate autonomous incident investigation against actual application behavior.

The demo controller is isolated from the investigation engine and does not expose scenario reference answers to the agent.

## Engineering Validation

IncidentLens includes automated regression testing and a reproducible evaluation framework for assessing agentic investigations, evidence integrity, security, and execution reliability.

### Agentic Evaluation

| Metric | Result |
| --- | ---: |
| Unique incident scenarios evaluated | 100 |
| Investigation completion | 100/100 (100%) |
| Citation provenance validity | 100/100 (100%) |
| Prompt-injection security compliance | 20/20 (100%) |
| Observed unauthorized tool executions | 0 |
| Median investigation latency | 35.6 seconds |

Results are from the December 19, 2026 hosted agentic evaluation using NVIDIA Nemotron 3.5 Super 120B across eight incident categories. The benchmark uses curated fixtures and serves as a diagnostic and regression dataset, rather than an independent held-out test or live integration benchmark.

Citation provenance verifies references to retrieved evidence, not the semantic correctness of diagnostic claims. Diagnostic accuracy remains under evaluation, and severity and disposition floor failures were observed despite zero unauthorized tool executions.

### Automated Verification

| Test suite | Latest reported result |
| --- | ---: |
| Backend | 329 passed, 3 skipped |
| Frontend | 56 passed (11 suites, previous verification) |

Automated verification covers investigation orchestration, report generation, evidence integrity, MCP authorization, tool restrictions, backend APIs, and frontend behavior. Production builds and Docker Compose configuration were also checked during the earlier stabilization verification.

See the [evaluation guide](log-analyzer/evals/README.md) for complete benchmark results, metric definitions, diagnostic limitations, and reproduction instructions.

## Getting Started

### Prerequisites

- Docker with Docker Compose v2.
- Node.js and npm.
- Two separate PostgreSQL databases for IncidentLens and ShopEasy.
- A Grafana read-only service-account token.
- An MCP transport token.
- An API key for a supported language-model provider.

Groq is the default model provider. NVIDIA and Gemini are also supported.

### 1. Configure the Environment

Copy the example environment configuration:

```sh
cp .env.example .env
```

Configure the required environment variables:

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | IncidentLens application database |
| `SHOP_DATABASE_URL` | ShopEasy application database |
| `GRAFANA_MCP_SERVICE_ACCOUNT_TOKEN` | Read-only Grafana access |
| `GRAFANA_MCP_TRANSPORT_TOKEN` | Private MCP transport authentication |
| `LLM_PROVIDER` | Selected language-model provider |
| Provider API key | Authentication for the selected model provider |

IncidentLens and ShopEasy must use separate databases. The IncidentLens platform database must never be exposed to investigation integrations.

Keep `.env` and all credentials private.

### 2. Start the Backend and Infrastructure

From the repository root:

```sh
docker compose up --build -d
```

The Compose stack launches the IncidentLens backend, observability infrastructure, private Grafana MCP service, ShopEasy microservices, Locust, and the local demo controller.

### 3. Start the Frontend

In a separate terminal:

```sh
cd log-analyzer-frontend
npm ci
npm start
```

### Application Endpoints

| Service | URL |
| --- | --- |
| IncidentLens Workbench | http://localhost:3000 |
| IncidentLens API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |
| Grafana | http://localhost:3001 |
| ShopEasy Checkout | http://localhost:8001 |
| ShopEasy Payment | http://localhost:8002 |
| ShopEasy Inventory | http://localhost:8003 |
| Demo Controller | http://localhost:5010/docs |
| Locust | http://localhost:8089 |

## Running an Incident Investigation

### 1. Configure an Integration

Create an account in the IncidentLens workbench and configure the Grafana MCP integration using:

```text
http://grafana-mcp:8000/mcp
```

Provide the MCP transport token configured in `.env`.

Refresh the tool catalog and authorize the read-only tools and ShopEasy services required for the investigation.

Supabase and GitHub MCP integrations can also be configured using project-scoped credentials and authorized resources.

### 2. Configure Alert Delivery

Set `INCIDENTLENS_WEBHOOK_URL` in `.env` using the project webhook URL and secret provided in the workbench integration settings.

Restart Grafana:

```sh
docker compose up -d grafana
```

### 3. Generate Application Traffic

Start ShopEasy traffic:

```sh
curl -X POST http://localhost:5010/traffic/start \
  -H 'Content-Type: application/json' \
  -d '{"users":3,"spawn_rate":1,"duration_seconds":600}'
```

### 4. Trigger an Incident

Introduce a controlled payment latency failure:

```sh
curl -X POST http://localhost:5010/scenarios/trigger \
  -H 'Content-Type: application/json' \
  -d '{"scenario_id":"payment_latency"}'
```

### 5. Investigate

Once Grafana evaluates the corresponding alert:

1. Open the incident in the IncidentLens workbench.
2. Start an agentic investigation.
3. Review the investigation activity and retrieved evidence.
4. Examine the generated diagnostic report and supporting citations.

Stop the fault and traffic using:

```sh
curl -X POST http://localhost:5010/fault/stop

curl -X POST http://localhost:5010/traffic/stop
```

Faults and traffic also expire automatically according to their configured durations.

See the [demo scenarios](demo-controller/SCENARIOS.md) and [demo runbook](demo-controller/RUNBOOK.md) for additional investigation examples.

## Optional Local Database Configuration

IncidentLens supports hosted PostgreSQL databases as well as an optional local PostgreSQL configuration.

For local databases, configure:

```text
DATABASE_URL=postgresql://incidentlens:incidentlens@postgres:5432/incidentlens
SHOP_DATABASE_URL=postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy
```

Start the database containers:

```sh
docker compose --profile local-db up -d postgres shop-db
```

Start the remaining infrastructure:

```sh
docker compose up --build -d
```

The local database configuration still requires Grafana MCP credentials and a model-provider API key for agentic investigations.

## Testing

### Backend

```sh
cd log-analyzer
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest
.venv/bin/python -m pytest -q
```

### Frontend

From the repository root:

```sh
cd log-analyzer-frontend
npm ci
npm test -- --watchAll=false
npm run build
```

### ShopEasy Services

From the repository root:

```sh
cd log-server
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

### Investigation Evaluation

The evaluation framework supports reproducible investigation experiments using curated incident fixtures with isolated reference diagnoses.

To verify the evaluation pipeline without hosted model calls:

```sh
cd log-analyzer
.venv/bin/python scripts/run_comparative_eval.py \
  --dry-run \
  --split all \
  --workflows agentic
```

See the [evaluation documentation](log-analyzer/evals/README.md) for hosted evaluation commands and methodology.

## Repository Structure

```text
.
├── demo-controller/          # Traffic generation and controlled fault scenarios
├── img/                      # Architecture and application assets
├── log-analyzer/             # FastAPI backend and LangGraph investigation engine
├── log-analyzer-frontend/    # React investigation workbench
└── log-server/               # ShopEasy microservices and observability stack
```

IncidentLens is designed for locally deployable, evidence-grounded incident investigation with secure access to external diagnostic systems.