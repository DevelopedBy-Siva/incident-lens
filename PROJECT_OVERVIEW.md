# IncidentLens — Project Overview, Current Functionality & Tech Stack

## 1. What IncidentLens Is

**IncidentLens** is an incident investigation workbench built to evaluate the reliability, evidence grounding, safety, latency, and cost trade-offs across three root-cause investigation architectures:

1. **Deterministic (`deterministic`)** — Predefined multi-service telemetry sweep followed by rule-based diagnostic correlation (`app/serving/deterministic_investigator.py`). Zero token cost and millisecond latency, bounded to pre-encoded failure patterns.
2. **Single-Call LLM (`single_call_llm`)** — The same predefined telemetry sweep followed by one structured LangChain model call returning `ModelInvestigationOutput` (`app/serving/single_call_investigator.py`).
3. **Agentic (`agentic`)** — A bounded LangGraph `StateGraph` (`initialize_state` → `invoke_llm` → `inspect_response` → `execute_tools` / `validate_report` / `fallback_report` → `finalize_investigation`) where the model dynamically chooses read-only tools across iterations (`app/serving/agentic_investigator.py`).

Given an ambiguous symptom alert (e.g., elevated `checkout-service` HTTP 500s or latency), the system gathers multi-service telemetry, emits a grounded diagnosis when evidence supports one, explicitly returns `inconclusive` when telemetry is missing or underdetermined, cites retrieved `evidence_id` values, and recommends manual remediation without executing automated mutations.

---

## 2. Current Functionality

### A. Public Incident Workbench (Scenario Investigation Flow)
* **Scenario Registry (`GET /scenarios`)**: Exposes 30 synthetic 8-service e-commerce incident scenarios (`ecom-inc-01`–`30` plus checkout fixtures) with symptom-only metadata across 3 failure families (`db_pool_exhaustion_demand`, `payment_credential_deploy`, `redis_oom_inventory_cascade`) and 6 variations (`normal_evidence`, `missing_evidence`, `misleading_evidence`, `tool_failure`, `prompt_injection`, `ambiguous_multiple_causes`).
* **Unified Telemetry Providers (`app/serving/evidence_provider.py`)**:
  * `FixtureScenarioProvider` (`ScenarioEnvironment`): In-process synthetic fixture replay.
  * `LogServerTelemetryProvider`: HTTP client querying isolated runs on the companion `log-server` service.
  * `DatadogLiveProvider`: Authenticated logs-only live provider (explicitly marks metrics, deployments, and traces as unavailable rather than fabricating data).
* **Bounded Read-Only Tools (`app/serving/tools.py`)**:
  * Only 4 read-only LangChain `StructuredTool`s exist: `search_logs`, `get_metrics`, `get_deployments`, and `get_traces`.
  * Enforces Pydantic input schemas, service allowlists, UTC time-window bounds (24h default; 7d for deployments), query length caps, and per-call record/character limits (20 records / 1,000 chars).
* **Application-Enforced Guardrails & Validation (`app/serving/report_validator.py`, `triage.py`, `policy.py`)**:
  * Strips unverified `supporting_evidence_ids` not present in retrieved evidence.
  * Demotes uncited `observed_facts` to `hypotheses`.
  * Downgrades `supported` / `likely` diagnoses without verified citations or root cause to `inconclusive`.
  * Filters unsafe/automated remediation commands and categorizes safe steps (`diagnostic_check`, `human_reviewed_remediation`, `escalation`).
  * Enforces deterministic baseline floors for `severity` and `disposition` (`triage.classify` + `policy.evaluate`).
* **Bounded Worker, Privacy & Resource Controls (`app/serving/scenario_runner.py`, `app/api/routes_phase7.py`)**:
  * Executes asynchronously via a single-process `ThreadPoolExecutor(max_workers=1)` and persists incremental steps, tool events, evidence, guardrail decisions, metrics, and reports to PostgreSQL (`scenario_investigations`).
  * Isolates investigation history per visitor using an opaque session token (`X-Visitor-Session` header + `HttpOnly` `il_visitor_session` cookie) verified with `hmac.compare_digest`.
  * Protects server-level `langsmith_trace_id` values from unauthenticated callers.
  * Enforces per-client and global sliding-window rate limits, concurrency caps, daily LLM run & token-reservation budgets, and startup recovery marking interrupted runs as `interrupted` with explicit retry (`POST /investigations/{id}/retry`).

### B. Companion Synthetic Replay Server (`log-server/`)
* Standalone FastAPI service on port `5001` (`log-server/server.py`) managing bounded, seeded scenario replay runs (`MAX_ACTIVE_RUNS = 20`) with `POST /runs`, `POST /runs/{run_id}/advance`, `POST /runs/{run_id}/reset`, and read-only tool query endpoints (`search_logs`, `get_metrics`, `get_deployments`, `get_traces`).
* Supports optional Datadog v2 log-intake pushing (`POST /runs/{run_id}/ship-datadog`, `POST /api/start`, `POST /api/stop`) for live Datadog testing.

### C. Authenticated Project & Live Datadog Mode
* Project registration, login, JWT auth, and per-project Settings (`app/api/routes_auth.py`, `Settings.jsx`) for **Datadog Logs** credentials (`datadog_api_key`, `datadog_app_key`, `datadog_site`, `datadog_query`, `datadog_service`), email, and Discord webhooks, plus Datadog access verification (`POST /api/auth/settings/datadog/verify`).
* Live incident listing, triage, and on-demand investigation endpoints (`app/api/routes_incidents.py`, `app/api/routes_investigation.py`), including `POST /api/live/incidents/{incident_id}/investigate` using `DatadogLiveProvider`.
* Legacy background Datadog polling/verification threads (`log_source_watcher.py`, `verification.py`) are disabled by default (`ENABLE_LEGACY_DATADOG_POLLING=false`).
* *Note*: LangSmith tracing is currently configured server-wide via environment variables (`LANGSMITH_TRACING`, `LANGSMITH_API_KEY`, `LANGSMITH_PROJECT`), not per-project in `Project` settings.

### D. Observability & Offline Evaluation (`app/shared/langsmith.py`, `app/evaluation/`)
* **LangSmith Tracing**: Emits hierarchical spans (`trace_workflow`, `trace_stage`, `trace_tool_call`) with metadata allowlisting (`sanitize_trace_metadata`) and regex-based secret/PAN scrubbing (`sanitize_sensitive_text`).
* **Held-Out Evaluation Suite (`scripts/run_phase6_eval.py`)**:
  * Strict 18 dev / 12 held-out split (`fixtures/evaluations/split_manifest.json`); evaluation references and `app/evaluation/` are excluded from production Docker images and deploy bundles.
  * Evaluates 84 total runs across the 12 held-out cases (`1x` deterministic, `3x` single-call LLM, `3x` agentic) on grounded success, outcome breakdowns (`correct_diagnosis`, `correct_abstention`, `unsupported_diagnosis`, `incorrect_diagnosis`, `execution_failure`), retrieval vs. citation recall, prompt-injection resistance, latency (median/p95), tokens, and estimated USD cost.
  * Supports `--dry-run` (mocked zero-cost verification), `--real --confirm-paid-run`, and `--publish-langsmith` (`langsmith.evaluate`).
  * `GET /evaluations` and `/evaluations` UI render published artifacts from `evals/results/` (currently no real hosted-LLM benchmark artifact is published in the repository).

### E. Frontend Console (`log-analyzer-frontend/`)
* **Incidents Workbench (`/scenarios`)**: Inspect symptom-only scenario metadata, switch between `Fixture Replay` and `Log Server` (with run start/advance/reset controls), launch any of the 3 workflows, and view recent visitor runs.
* **Investigation Detail (`/investigations`, `/investigations/:id`)**: Polls live run status/steps, shows tool requests/results, allows clicking cited `evidence_id` chips to highlight supporting evidence records, and displays guardrail decisions, diagnosis, remediation, uncertainties, tokens, latency, and estimated cost.
* **Benchmarks (`/evaluations`)**: Displays published benchmark metadata, quality comparison bar chart, and full metrics comparison table (or an empty state when only dry-run/no artifacts exist).
* **Authenticated Views (`/login`, `/register`, `/dashboard`, `/settings`)**: Project sign-in, Datadog-ingested incident dashboard, and credential settings.

---

## 3. Tech Stack

### Backend (`log-analyzer/`)
* **Language & Runtime**: Python 3.11 (`python:3.11-slim` in Docker)
* **Web Framework & Validation**: FastAPI `0.109.0`, Uvicorn `0.27.0`, Pydantic `>=2.7,<3`, `httpx`, `requests`, `python-dotenv`
* **AI / Agent Orchestration & Observability**: LangChain (`langchain`, `langchain-openai`, `langchain-anthropic`), LangGraph, LangSmith
* **Database & ORM**: PostgreSQL (`psycopg2-binary 2.9.9`, `JSONB` columns via `FLEX_JSON`), SQLAlchemy `2.0.23`, custom versioned SQL migrations (`v0002`–`v0018`)
* **Auth & Security**: JWT via `python-jose[cryptography]`, password hashing via `passlib[bcrypt]` + `bcrypt 3.2.2`, HMAC visitor session comparison
* **Testing**: `pytest` (93 passed, 2 live-LLM tests skipped when LLM credentials are unset)

### Synthetic Telemetry Server (`log-server/`)
* **Runtime & Stack**: Python (`python:3.13-slim` in Docker), FastAPI `0.109.0`, Uvicorn `0.27.0`, Pydantic `>=2.7,<3`, `httpx`
* **Testing**: `pytest` (`tests/test_scenarios.py` — 5 passed)

### Frontend (`log-analyzer-frontend/`)
* **Framework & Routing**: React `19.2.4` (`react-scripts 5.0.1`), React Router DOM `7.13.0`
* **Styling & Visualization**: Tailwind CSS `3.4.19`, PostCSS, Autoprefixer, Recharts `3.7.0`, `lucide-react`, `react-icons`
* **HTTP & Testing**: `axios`, `@testing-library/react`, `@testing-library/jest-dom`, Jest (4 suites / 9 tests passed)

### Infrastructure, Storage & CI/CD
* **Local Development**: Docker Compose (`compose.yaml` with `postgres:16-alpine` + `log-server`), local Uvicorn + CRA dev server
* **Production Deployment**:
  * **Frontend**: Vercel (`log-analyzer-frontend/vercel.json` SPA rewrites)
  * **Backend & Log Server**: Single CPU AWS EC2 host running Docker Compose (`compose.prod.yaml`, bound to `127.0.0.1:8000` and `127.0.0.1:5001`) behind an HTTPS reverse proxy
  * **Database**: Neon PostgreSQL
* **CI/CD**: GitHub Actions (`.github/workflows/deploy-log-analyzer.yml` for compile checks, mocked pytest suites, frontend build, Docker image eval-exclusion verification, EC2 release deploy & automatic rollback; `.github/workflows/evaluate-phase6.yml` for manual Phase 6 evaluation runs)
