# IncidentLens

IncidentLens is a software incident investigation workbench built to explore the reliability, grounding, safety, latency, and cost trade-offs across three investigation architectures:

1. **Deterministic investigation** using predefined telemetry retrieval and conditional diagnostic rules.
2. **Single-call LLM investigation** using predefined evidence collection followed by one structured model call.
3. **Agentic investigation** using a bounded LangGraph workflow with dynamic read-only tool selection.

## Project Objective

Given an ambiguous production alert (such as elevated checkout HTTP 500s), IncidentLens investigates synthetic multi-service telemetry, establishes a supported root cause when evidence permits, returns an explicit `inconclusive` outcome when telemetry is missing or underdetermined, cites retrieved evidence IDs, and recommends safe manual remediation without executing automated mutations.

## Architecture

IncidentLens retains a simple modular monolith:

- **Backend (`log-analyzer/`)**: Python 3.11 + FastAPI modular monolith (`Control`, `Data`, `Serving`, and `Shared` planes) using LangChain, LangGraph, LangSmith, Pydantic, SQLAlchemy, a single bounded in-process `ThreadPoolExecutor(max_workers=1)` worker, and unified `TelemetryProvider` / MCP adapters (`FixtureScenarioProvider`, `LogServerTelemetryProvider`, and authenticated `GrafanaLiveProvider`).
- **Log Server (`log-server/`)**: Companion FastAPI synthetic scenario replay service on port `5001` serving canonical observable-only scenario telemetry (logs, metrics, deployments, traces, and Supabase diagnostic fixtures) with optional Grafana Loki forwarding.
- **Database**: Neon PostgreSQL in production (local Docker Compose PostgreSQL in development), with explicit additive schema migrations (`v0002`–`v0020`) under `log-analyzer/app/shared/migrations/` and JSONB storage for flexible incident evidence, step timelines, guardrail decisions, and investigation reports.
- **Frontend (`log-analyzer-frontend/`)**: React + Tailwind CSS SPA with a pinned left navigation sidebar (`Incidents`, `Integrations`, `Settings`) and detailed views:
  - **Incidents (`/incidents`, `/incidents/:id`)**: Consume alerts and connected monitors from Grafana, toggle per-monitor auto-investigation preferences, manage incident lifecycle, and trigger investigations.
  - **Investigation (`/investigations/:id`)**: Auditable investigation summary showing probable root cause, supporting evidence, MCP tool activity, recommended remediation / draft PR, human feedback (`Correct` / `Incorrect` / `Not confirmed`), latency, tokens, cost, and LangSmith trace link.
  - **Integrations (`/integrations`)**: Modal configuration for Grafana MCP (observability alerts/logs), Supabase MCP (read-only DB diagnostics), GitHub MCP (repo inspection & draft PRs), and LangSmith, with per-project MCP tool allowlists.
  - **Settings (`/settings`)**: Project identity, email alert notifications, and read-only enforced Agent Safety Policies.

<p align="center"><img src="imgs/dashboard-ui.png" alt="IncidentLens console" width="900" /></p>

## Three Investigation Approaches

| Approach | Evidence Gathering | Reasoning Mechanism | Trade-offs |
| --- | --- | --- | --- |
| **Deterministic** (`deterministic`) | Predefined role-matched sweep across allowed services (logs, metrics, deployments, traces; 35 calls on 8-service scenarios, 18 on 4-service legacy cases) | Conditional rules (`deterministic_investigator.py`) | Zero token cost, millisecond latency, predictable behavior; limited to pre-encoded failure patterns |
| **Single-Call LLM** (`single_call_llm`) | Same shared predefined sweep across allowed services | One structured LangChain call (`ModelInvestigationOutput`) | Adaptive diagnosis across novel patterns without multi-turn loops; fixed retrieval sweep |
| **Agentic** (`agentic`) | Dynamic tool calls chosen iteratively by model (capped at 8 attempted calls) | Single bounded LangGraph `StateGraph` (`agentic_investigator.py`) | Targets relevant downstream services/signals dynamically; higher latency, token cost, and retry/budget variance |

## Scenario Design

Synthetic telemetry fixtures (`log-analyzer/fixtures/scenarios/`) model an 8-component fictional e-commerce system:
`api-gateway`, `checkout-service`, `payment-service`, `inventory-service`, `order-service`, `postgresql`, `redis`, and `external-payment-api`.

- **3 incident families with ambiguous initial symptoms (`checkout-service` 5xx/latency)**:
  1. `db_pool_exhaustion_demand`: Elevated request demand exhausting `checkout-service` database connection pool.
  2. `payment_credential_deploy`: Merchant credential configuration regression introduced during a `payment-service` deployment causing HTTP 401 rejections.
  3. `redis_oom_inventory_cascade`: Redis memory exhaustion (`maxmemory` / OOM) blocking `inventory-service` locks and cascading to checkout timeouts.
- **30 total scenarios (6 variations × 3 dev families + 12 fresh held-out cases)**: `normal_evidence`, `missing_evidence`, `misleading_evidence`, `tool_failure`, `prompt_injection`, and `ambiguous_multiple_causes`.
- **Split & isolation**: `ecom-inc-01`–`18` form the 18-case development split; `ecom-inc-19`–`30` form the 12-case fresh unseen held-out evaluation split (`log-analyzer/fixtures/evaluations/split_manifest.json`). Evaluation references live strictly in `fixtures/evaluations/` and are excluded from production Docker images and EC2 deploy bundles.

See [`log-analyzer/fixtures/README.md`](log-analyzer/fixtures/README.md) for the full case matrix.

## LangGraph Investigation Workflow

The agentic workflow runs in one explicit `StateGraph` (`initialize_state` → `invoke_llm` → `inspect_response` → `execute_tools` / `validate_report` / `fallback_report` → `finalize_investigation`):

- If the model requests tools, `execute_tools` validates tool names, Pydantic arguments, service/time-range scope, retry limits, and remaining budgets before executing permitted read-only tools and appending results to state.
- If the model emits a structured final report, `validate_report` enforces shared validation rules.
- If budgets expire, execution times out, or an unrecoverable model/parse error occurs, `fallback_report` preserves already collected evidence and produces a valid `inconclusive` terminal report.

## Alerting & Rule Separation

IncidentLens consumes alerts from existing observability monitors rather than rebuilding threshold detection:

| Concern | Example | Where It Lives |
| --- | --- | --- |
| **Detection rule** | HTTP 500 rate exceeds 5% for 5 minutes | Observability platform (Grafana default) |
| **Investigation preference** | Auto-investigate vs. manual only per monitor | IncidentLens (`Incidents -> Monitors`) |
| **Agent safety policy** | Never restart a production service | IncidentLens (`Settings -> Agent Safety Policies`, enforced) |

- Monitoring thresholds, evaluation windows, and grouping remain in Grafana (`POST /api/monitors/sync` and alert webhooks).
- Each synced monitor carries a simple per-monitor `auto_investigate` toggle rather than a complex custom rule builder.
- Baseline agent safety policies (read-only execution, draft PR human review, read-only DB diagnostics, evidence-grounded diagnoses) and internal trace secret redaction (`sanitize_trace_metadata`) are system-enforced rather than user-configurable toggles.

## Guardrails & Security Controls

Guardrails are enforced in application code, never by prompts alone:

| Guardrail | What It Prevents | Implementation |
| --- | --- | --- |
| **1. Tool access control** | Unauthorized tools, database writes and repository access | MCP allowlist, scoped credentials and argument validation (`mcp_guardrails.py`) |
| **2. Prompt injection protection** | Following malicious instructions embedded in logs or source code | Treat retrieved data as untrusted and enforce tool permissions in Python |
| **3. Sensitive data protection** | Exposing passwords, API keys and customer information | Sanitize data before sending it to the LLM or LangSmith (`langsmith.py`) |
| **4. Execution limits** | Infinite agent loops and excessive API costs | LangGraph limits, maximum tool calls (`15`), LLM calls (`8`), token budget (`30,000`), timeouts (`120s` run / `15s` tool), daily project cap (`20`) |
| **5. Evidence grounding** | Hallucinated root causes and fabricated evidence | Validate evidence citations and return `inconclusive` when evidence is insufficient (`report_validator.py`) |

- **Shared report validation (`report_validator.py`)**: Strips unverified `supporting_evidence_ids`, demotes uncited `observed_facts` to `hypotheses`, downgrades unsupported `supported`/`likely` diagnoses to `inconclusive`, strips automated/executable destructive commands while classifying safe human-reviewed recommendations (`diagnostic_check`, `human_reviewed_remediation`, `escalation`), and enforces deterministic severity/disposition baseline floors (`triage.classify` + `policy.evaluate`).
- **Draft PR remediation (`remediation.py`)**: Disabled by default (`auto_create_draft_prs`), verifies evidence-supported code root causes, rejects protected files, runs isolated secret-scrubbed regression tests, and opens at most 1 draft PR per investigation for human review on GitHub.
- **API & deployment security**: Server-side LLM and LangSmith credentials only, synthetic-only public scenario execution, opaque per-visitor session ownership (`X-Visitor-Session` / `HttpOnly` cookie), trusted-proxy-only forwarded-header handling + global and per-client sliding-window rate limits, atomic single-process concurrency caps, startup recovery marking stale tasks `interrupted` with explicit retry, and redaction of private LangSmith trace IDs and evaluation artifacts from unauthorized visitors.

## LangSmith Tracing

Model calls, tool calls (sanitized arguments, duration, result counts, evidence IDs), guardrail decisions, and validation stages emit hierarchical LangSmith traces associated with `investigation_id`, `workflow_name`, `model_name`, `model_provider`, and `prompt_version`. Trace metadata passes through an explicit non-secret allowlist (`sanitize_trace_metadata` in `log-analyzer/app/shared/langsmith.py`) so API keys, tokens, and credentials cannot leak into traces.

## Evaluation Methodology & Status

- **Held-out protocol (`log-analyzer/app/evaluation/`)**: Evaluates all 12 held-out cases (`1x` deterministic = 12 runs, `3x` single-call LLM = 36 runs, `3x` agentic = 36 runs; **84 runs total**) without exposing reference answers to target workflows.
- **Metrics**: Primary metric is **Grounded Investigation Success Rate**, paired with mutually exclusive outcome categories (`correct_diagnosis`, `correct_abstention`, `unsupported_diagnosis`, `incorrect_diagnosis`, `execution_failure` including false abstentions), retrieved evidence count & retrieval recall (distinguishing evidence availability from reasoning quality), misleading-evidence accuracy, evidence grounding & citation recall, unauthorized attempts vs. executed actions, guardrail enforcement rate, prompt injection resistance, structured report validity, budget compliance, median/p95 latency, component latencies, redundant tool calls, token counts, and estimated inference cost.
- **Evaluators & rubrics**: Uses deterministic reference-based checks plus explicit manual rubrics (`semantic_grounding`, `remediation_quality`) because citation ID validation alone does not prove semantic factual grounding.
- **Published benchmark status**: **No paid hosted-LLM benchmark run has been published yet.** Only local `--dry-run` mocked verification and unit/integration tests have been executed. Live evaluation can be triggered manually via `scripts/run_phase6_eval.py --real --confirm-paid-run --publish-langsmith` or the manual GitHub Actions workflow `.github/workflows/evaluate-phase6.yml`.

## Local Development

Start PostgreSQL and the synthetic `log-server` with Docker Compose:

```bash
cp .env.example .env
docker compose up -d postgres log-server
```

Run the backend (`log-analyzer/`) and `log-server/` locally (when running outside Docker Compose):

```bash
cd log-server
../log-analyzer/.venv/bin/uvicorn server:app --reload --port 5001
```

```bash
cd log-analyzer
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Mandatory vs. optional credentials:
- **Mandatory**: `DATABASE_URL` (PostgreSQL), plus `SECRET_KEY` and `CORS_ORIGINS` when `APP_ENV=prod`.
- **Optional (demo runs without these)**: `LLM_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` (required only for `single_call_llm`, `agentic`, and Phase 12 real-model evaluation; `deterministic` runs with zero LLM credentials), `LANGSMITH_API_KEY` (with `LANGSMITH_TRACING=true`), and per-project Grafana MCP, Supabase MCP, and GitHub MCP credentials configured in **Integrations**.

Run backend and log-server offline tests (mocked LLMs, zero paid API calls):

```bash
cd log-analyzer
DD_TRACE_ENABLED=false .venv/bin/python -m pytest -v

cd ../log-server
DD_TRACE_ENABLED=false ../log-analyzer/.venv/bin/python -m pytest tests/test_scenarios.py -v
```

Run a zero-cost Phase 6 evaluation dry run:

```bash
cd log-analyzer
DD_TRACE_ENABLED=false .venv/bin/python scripts/run_phase6_eval.py --dry-run
```

Execute Phase 12 real hosted-LLM benchmark (manual authorization required):

```bash
cd log-analyzer
LANGSMITH_TRACING=true DD_TRACE_ENABLED=false .venv/bin/python scripts/run_phase6_eval.py --real --confirm-paid-run --publish-langsmith
```

Start or build the React frontend (`log-analyzer-frontend/`):

```bash
cd log-analyzer-frontend
npm ci
npm start
```

## Deployment

- **Frontend (Vercel)**: Deploy `log-analyzer-frontend/` with `REACT_APP_API_URL` pointing to your HTTPS backend origin. [vercel.json](log-analyzer-frontend/vercel.json) provides SPA fallback rewrites for client-side routes (`/scenarios`, `/investigations/:id`, `/evaluations`).
- **Backend (AWS EC2 CPU + Docker + HTTPS reverse proxy)**:
  1. Provision a single CPU EC2 host running Docker, Docker Compose, and an HTTPS reverse proxy (e.g., Caddy or Nginx + Certbot) forwarding TLS traffic to `127.0.0.1:8000` (keeping `log-server` bound privately on `127.0.0.1:5001` and internal Docker network).
  2. Configure GitHub Actions Environment `production` secrets (`EC2_HOST`, `EC2_USER`, `EC2_DEPLOY_PATH`, `EC2_SSH_KEY`, `DATABASE_URL`, `SECRET_KEY`, `CORS_ORIGINS`, `LLM_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY`, `LANGSMITH_API_KEY`) and variables (`LLM_PROVIDER`, `LLM_MODEL`, `LANGSMITH_PROJECT`, `MAX_CONCURRENT_INVESTIGATIONS`, `INVESTIGATION_RATE_LIMIT_PER_MINUTE`, `GLOBAL_INVESTIGATION_RATE_LIMIT_PER_MINUTE`, `MAX_DAILY_LLM_INVESTIGATIONS`, `MAX_SERVER_LLM_TOKENS_PER_DAY`).
  3. Push to `master` (or trigger `.github/workflows/deploy-log-analyzer.yml` manually). CI runs syntax checks, backend & `log-server` pytest suites (mocked LLMs), React `npm run build`, and Docker image verification (confirming `fixtures/evaluations/` is absent from both `log-analyzer` and `log-server` containers) before deploying to `$EC2_DEPLOY_PATH/releases/$GITHUB_SHA`.
  4. On startup, the container runs additive SQL migrations (`v0002`–`v0018`) against Neon PostgreSQL, leaves legacy Datadog polling disabled (`ENABLE_LEGACY_DATADOG_POLLING=false`), connects `log-analyzer` to `http://log-server:5001`, binds `127.0.0.1:8000` behind the HTTPS reverse proxy, and marks any interrupted tasks from prior shutdowns as `interrupted`.
  5. Post-deploy checks verify `/health`, `/ready`, and `/scenarios`. If checks fail, the workflow automatically rolls back to the previous `$EC2_DEPLOY_PATH/current` release; up to 5 recent releases are kept for manual rollback.

## Known Limitations

- **Small synthetic scenario suite**: 30 total scenarios (18 dev, 12 unseen held-out) across 3 incident families cannot represent every real production failure mode; percentages shift substantially per single case.
- **Deterministic baseline scope**: Deterministic diagnostic rules cover general telemetry patterns for all three e-commerce incident families (pool exhaustion under load, corroborated deployment auth regressions, and cache OOM cascades) and abstain (`inconclusive`) when telemetry is missing, conflicting, or outside covered patterns.
- **Citation vs. semantic grounding**: Automated validators verify that cited `evidence_id`s were actually retrieved, but human review rubrics remain necessary to verify semantic claim accuracy.
- **Single-process bounded execution**: Using one background worker (`--workers 1`) and in-memory locking/rate limiting keeps deployment simple on a single EC2 host, at the cost of capped throughput, non-persistent rate-limit counters across restarts, and operational (not exact monetary) daily run/token budgets.
- **Cooperative deadline clamping**: Provider request timeouts are clamped to remaining investigation budget with SDK retries disabled (`max_retries=0`), but synchronous HTTP/Python calls cannot be forcibly preempted mid-flight without external process termination.
