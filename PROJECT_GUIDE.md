# IncidentLens project guide

**Repository review:** 2026-12-15  
**Scope:** Current code in this repository, with distinctions between implemented, partially wired, and not currently exposed behavior. This document describes the checked-in implementation; it does not claim that external Grafana, Supabase, GitHub, or LangSmith accounts are configured.

## 1. What this project is

IncidentLens is an incident intake and investigation workbench. It receives alert webhooks, groups alert events into incidents, lets an operator inspect and update those incidents, and runs investigations that produce structured reports with evidence citations, uncertainties, recommendations, safety decisions, and optional draft pull requests.

The repository also includes **ShopEasy**, a separate synthetic three-service application used to create live logs, metrics, and traces, plus a private demo controller that can generate bounded fault scenarios. Separately, the analyzer contains a frozen fixture suite for offline workflow comparison. These two sources of telemetry serve different purposes:

| Path | Purpose | Truth available to investigation? |
| --- | --- | --- |
| ShopEasy live telemetry | Demonstrate real application behavior and alert-driven investigations | No controller scenario truth is passed into the analyzer. Investigation depends on configured integrations and observable telemetry. |
| Frozen fixture replay | Repeatable development and benchmark runs over fixed synthetic records | The runtime gets symptom-only incident inputs and telemetry fixtures. Evaluation references are loaded separately by the evaluator. |

## 2. Repository map

| Directory | Responsibility |
| --- | --- |
| `log-analyzer/` | Python/FastAPI backend, database models and migrations, ingest/investigation APIs, policy and serving workflows, and offline evaluation implementation. |
| `log-analyzer-frontend/` | React single-page application. Its active routes are login, register, incidents, incident detail, investigations, integrations, and settings. |
| `log-server/` | ShopEasy checkout, payment, and inventory services, their Locust load profile, and Grafana/Prometheus/Loki/Tempo/Alloy configuration. Intended to be publishable as its own application repository. |
| `demo-controller/` | Local operator control plane for ShopEasy traffic, bounded faults, status, and reset. Keep its operator scenario truth private from the investigation agent and outside a public ShopEasy source repository. |
| `log-analyzer/fixtures/scenarios/` | Frozen telemetry inputs used by the replay and offline evaluation workflows. |
| `log-analyzer/fixtures/evaluations/` | Reference answers, evidence criteria, safety expectations, and the dev/held-out manifest. Runtime investigation tools must not read these references. |
| `log-analyzer/evals/results/` | Saved benchmark JSON/Markdown artifacts. The checked-in latest artifact is a mocked dry run, not a real model benchmark. |

The platform database and ShopEasy application database are separate. Root Compose provisions two independent local PostgreSQL services and volumes. In deployments, ShopEasy may use its own Supabase PostgreSQL project; this must remain distinct from IncidentLens operational state.

## 3. Runtime architecture and main flows

### 3.1 Alert intake to incident

1. Grafana Alerting sends a webhook to `/api/webhooks/grafana/{project_id}` (an alias `/api/webhooks/alerts/{project_id}` is also registered).
2. The webhook handler validates the project secret and normalizes alert labels, state, priority, annotations, and timestamps.
3. Alert events are stored and associated with an incident signature. Repeated events update the incident's count/timestamps and alert timeline rather than always creating a new incident.
4. Operators view incidents through the authenticated `/api/incidents` endpoints and can change status or start an investigation.

The local Grafana contact point uses an intentionally invalid placeholder by default. Real delivery requires a project-specific webhook URL and secret. A configured contact point is not evidence by itself that a delivery has succeeded.

### 3.2 Investigation approaches

The shared report format and evidence/tool contracts live under `app/shared/schemas.py`. The supported workflow identifiers are `deterministic`, `single_call_llm`, and `agentic`.

| Workflow | Evidence acquisition | Reasoning | Trade-off |
| --- | --- | --- | --- |
| Deterministic | Predefined, role-matched evidence sweep | Rule and signal correlation | Reproducible and low cost; depends on known patterns. |
| Single-call LLM | Same fixed evidence sweep | One structured model call | Can synthesize evidence without adaptive retrieval. |
| Agentic | Bounded tools selected iteratively in a LangGraph | Multiple model/tool steps | Adaptive investigation with more latency, cost, and execution surface. |

Reports distinguish observed facts, hypotheses, uncertainties, diagnosis status, supporting evidence IDs, severity/disposition, and recommended remediation. The report validator removes fabricated citations, demotes unsupported facts, enforces policy floors, and validates recommendations. Investigation tools are read-only. Separate remediation code can submit a draft GitHub PR after validating a proposed patch; this is not the same as allowing the investigation agent to mutate a production service.

### 3.3 Storage, limits, and lifecycle

The FastAPI service uses SQLAlchemy and a configured PostgreSQL database. Startup runs database initialization/migrations, marks stale persisted scenario investigations as interrupted, and refreshes enabled MCP tool catalogs in a background thread. Scenario/incident investigations persist incremental steps, tool events, evidence, report, guardrail decision, usage metrics, retry lineage, and human feedback in the operational database.

Investigation execution has time/tool/model/token limits, one retry for failed tools, rate/concurrency/daily usage limits, and a default project cap of 20 investigations per day (configurable from 1 to 100). The fixture scenario manager uses a single in-process worker. A process restart can interrupt its active tasks; those records are marked `interrupted` at startup. This is not a distributed queue architecture.

### 3.4 API surface (selected)

The application mounts auth, ingest, incident, investigation, integration, monitor, and Phase 7 routers. The Phase 7 router is mounted at both the root and `/api` for compatibility.

| Area | Representative endpoints |
| --- | --- |
| Auth/project | `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `PUT /api/auth/settings`, `DELETE /api/auth/project` |
| Incidents | `GET /api/incidents`, `GET /api/incidents/{id}`, `POST /api/incidents/{id}/status`, `POST /api/incidents/{id}/investigate`, `DELETE /api/incidents` |
| Investigation audit | `GET /api/incidents/{id}/evidence`, `/actions`, `/investigation`; `POST /api/incidents/{id}/analyze`; `POST /api/live/incidents/{id}/investigate` |
| Remediation | `POST /api/investigations/{id}/remediate` |
| Integrations | `GET /api/integrations`, `PUT /api/integrations/{key}`, `POST /api/integrations/{key}/verify`, `DELETE /api/integrations/{key}` |
| Alerting/policy | `GET /api/monitors`, `POST /api/monitors/sync`, webhook routes, `GET /api/safety-policies` |
| Fixture workbench | `GET /scenarios`, `POST /investigations`, retry/detail/steps/feedback routes, `GET /evaluations` |
| Service health | `GET /health`, `GET /ready` |

`/ready` checks the database connection. Fixture workbench investigations support a visitor session token as well as a project-authenticated caller. They are not the same records or workflow as the synchronous live incident path.

## 4. Current UI behavior

### 4.1 Active routes and screens

The router in `log-analyzer-frontend/src/App.js` is the source of truth for navigability. Routes other than login/register require a token in local storage.

| Screen | What the operator can do |
| --- | --- |
| **Login / Register** | Create a project/workspace and authenticate to the backend. |
| **Incidents** | See aggregate open/critical/investigating/resolved counts; filter by all/open/resolved/investigating; page through a 50-item API result in five-item UI pages. |
| **Incident detail** | Inspect priority, status, source, monitor/rule, first detection, occurrences, alert timeline, prior investigations, and linked PRs. Start an investigation and resolve, close, ignore, or reopen/status-update an incident. |
| **Investigations** | Browse recent project/session investigations. Open a detail view with overview, evidence, activity/guardrail events, and pull-request tabs. Evidence citations link to evidence records. The detail shows latency, token count, estimated cost, root cause, uncertainty, recommendations, and safety status. |
| **Integrations** | Configure/disconnect Grafana MCP, Supabase MCP, GitHub MCP, and LangSmith. Secrets are masked; available forms cover endpoints/tokens, Grafana/Loki URLs, service filter, Supabase project reference, GitHub repositories, and LangSmith workspace/project settings. The UI refreshes integration state every five minutes. |
| **Settings** | Update project email, supported Groq model/key settings, password, view enforced safety policies and a usage summary, clear incident data, or delete the project. |

The top-level navigation contains Incidents, Integrations, and Settings. The Dashboard route redirects to Incidents.

### 4.2 UI components that are present but not active routes

`ScenariosPage.jsx` and `EvaluationsPage.jsx` remain in the source tree and have tests, but `App.js` does not register `/scenarios` or `/evaluations`. Their `Navbar` links therefore lead to the catch-all redirect to `/login`. These components represent an earlier fixture workbench and benchmark UI. The backend still exposes the fixture APIs and `EvaluationsPage` can display the latest **published** benchmark summary if explicitly routed. There is no current visible navigation for either page.

Several older components/README descriptions also refer to model, training, dashboard, and simulator workflows that are not present in the active router. There are no active training/model lifecycle API routes in the current backend route map. Treat those descriptions as stale unless separately reintroduced.

### 4.3 State and auth behavior

The React `AppDataContext` loads the current user/project, up to 50 incidents, integrations, monitors, policies, and up to 50 investigations after authentication. The auth token and project are stored in local storage; a 401 clears them and redirects to login. A separate visitor-session token is stored for fixture investigations. Most visible screen state is API-backed, rather than seeded mock data, though test contexts and legacy aliases remain in the codebase.

## 5. Analyzer and serving implementation

### 5.1 Intake, grouping, and legacy analysis

`app/data/` handles parsing, normalized log ingestion, signatures, clustering, incident records, evidence snapshots, and Grafana connectors. The pipeline deduplicates provider events and groups similar log signatures. The `/eval/ingest` endpoint is restricted to the demo/test project.

The alert-driven path stores the alert and incident first. The `analyze` endpoint invokes `app/serving/orchestrator.py`, which builds evidence, persists a deterministic baseline, optionally enriches it with the configured model, runs incident policy, executes only permitted local actions, sends allowed notifications, and writes an investigation audit record. This legacy analysis/report path and the newer structured investigation workflow coexist.

### 5.2 Structured evidence investigation

`app/serving/evidence_retrieval.py`, `tools.py`, and the workflow modules operate on a `TelemetryProvider` interface. A provider exposes the initial incident and bounded queries for logs, metrics, deployments, and traces. The fixture provider returns fixed records from `fixtures/scenarios/`; the live provider is `GrafanaLiveProvider`.

The agentic graph has explicit initialize, model, tool authorization/execution, and report finalization steps. Each tool call validates service scope, time window, arguments, integration authorization, and output size. Results and failures are recorded for UI/audit. Retrieved telemetry, code, and database output are treated as untrusted evidence in prompts. Secrets are redacted before model/tracing export. The agent cannot use retrieved instructions to enlarge its tool permissions.

### 5.3 Live investigation evidence surface

The live `GrafanaLiveProvider` presently queries Grafana Loki using the Loki HTTP `query_range` API and filters returned log lines. It deliberately reports metrics, deployments, and traces as unavailable through that provider. The investigation tools also support discovered and approved Grafana and Supabase MCP capabilities and scoped GitHub source search, file reads, and commit metadata through the shared Streamable HTTP runtime. The GitHub tool set is intersected with the hosted server discovery, platform catalog, and project approvals.

GitHub authorization uses one repository allowlist, explicit ref allowlists, and positive source-directory allowlists. Search qualifiers are constructed server-side, path traversal and common restricted content paths are rejected, and returned search matches/listings are filtered before evidence normalization. Commit messages are omitted. `get_commit` remains disabled because the remote tool accepts a SHA without proving membership in the authorized ref. GitHub draft PR submission has a separate GitHub API path in `app/serving/remediation.py` and is not part of investigation capabilities.

Another important boundary: `POST /api/incidents/{id}/investigate` (the active incident UI path) runs the persisted, synchronous live investigation path and records a `ScenarioInvestigation`. `POST /api/live/incidents/{id}/investigate` returns a live report directly. The fixture `/investigations` API instead enqueues a fixture replay on its bounded in-process worker.

## 6. ShopEasy live log server and controller

### 6.1 Application behavior

`log-server/shopeasy/` contains three independently run FastAPI apps:

- **Checkout** reads inventory from PostgreSQL, computes a total, creates an order, calls inventory reservation, then charges payment. Its payment dependency timeout is 800 ms. A payment failure marks the order failed and releases inventory.
- **Inventory** reads and updates stock under a row lock. The normal reservation predicate is `available >= requested`; an injected scenario reproduces an off-by-one defect. PostgreSQL is authoritative; Redis is used only as an advisory checkout cache and for fault flags.
- **Payment** records successful payments and updates order status. Fault flags can add latency or cause intermittent temporary provider-like failures.

The local seed catalog contains synthetic coffee, mug, and tea inventory. Business data includes inventory, orders, and payments. ShopEasy has its own DB URL (`SHOP_DATABASE_URL`) and should use its own Supabase project if deployed that way.

### 6.2 Telemetry path

Each service emits structured JSON logs with service/version and active trace/span IDs. Prometheus counters and histograms are exposed under `/metrics`. OpenTelemetry instruments FastAPI and HTTPX service calls. Grafana Alloy receives OTLP traces and tails Docker logs; it exports traces to Tempo and logs to Loki. Prometheus scrapes the service metrics. Grafana provisions these data sources, a dashboard, alert rules, and an alert contact point.

Locust drives checkout and browse traffic. Root `compose.yaml` also starts the IncidentLens backend/platform DB, separate ShopEasy DB, Redis, ShopEasy apps, the private controller, Locust, Prometheus, Loki, Tempo, Alloy, and Grafana. `log-server/compose.yaml` is the standalone application stack and does not include the controller or IncidentLens backend.

### 6.3 Operator scenarios

The controller supports `/health`, `/scenarios`, `/status`, `/scenarios/trigger`, `/fault/stop`, `/traffic/start`, `/traffic/stop`, and `/reset`. It allows one active fault at a time, limits fault duration to ten minutes, and stores active fault flags in Redis with TTL. The six scenarios are inventory oversell, rounding drift, payment latency, database lock contention, cache latency, and ambiguous partial payment failures with hostile catalog text. Controller scenario truth and recovery notes are in `demo-controller/SCENARIOS.md`; the controller listing returns only summary/alert/duration, and the analyzer should not be given the private reference file.

These controls trigger real HTTP/database behavior and generate telemetry; they do not replay fixture records or directly create IncidentLens incidents. Grafana alert delivery is the intended bridge into IncidentLens.

### 6.4 Current scope limitations

- The six controller scenarios are not available as a screen in the active IncidentLens UI. Operators use controller Swagger/API and Grafana separately.
- Existing Prometheus rules cover checkout dependency errors and checkout latency. Inventory-negative and financial reconciliation are documented query ideas, not provisioned default alerts.
- The local Grafana webhook is a placeholder until configured with a real project ID/secret; alert delivery is not verified by the checked-in defaults.
- The ShopEasy README references a `log-server/.env.example`; no such file is present in the current tracked file listing. Check the deployment setup before relying on that copy command.
- ShopEasy's payment and inventory endpoints do not currently represent a production payment provider or a robust distributed transaction/outbox design; this is a synthetic demonstration system.

## 7. Offline evaluation design and dataset

### 7.1 Dataset construction and leakage boundary

The fixture set models a fictional eight-component e-commerce system: API gateway, checkout, payment, inventory, order, PostgreSQL, Redis, and an external payment API. Each case includes an ambiguous checkout symptom and synthetic observable logs, metrics, deployment records, traces, service scope, and optional unavailable-source/metric or tool-failure controls.

The three incident families are:

1. Database connection-pool exhaustion under increased request demand.
2. Payment authentication failure associated with a bad credential deployment.
3. Redis memory exhaustion cascading through inventory locking to checkout failures.

The six variation types exercise normal evidence, missing evidence, misleading signals, tool failure, prompt injection in telemetry, and ambiguous multiple causes where evidence is insufficient. Cases use neutral identifiers to avoid putting the cause in the case name or initial alert. Legacy `ecom-checkout-500-*` cases remain for older workflow tests.

The split manifest assigns `ecom-inc-01` through `ecom-inc-18` to development and `ecom-inc-19` through `ecom-inc-30` to held-out evaluation. Held-out cases should not be inspected to tune prompts or heuristics. Scenario JSON contains the runtime telemetry. The paired evaluation JSON contains the actual cause, diagnosability, acceptable diagnoses, required evidence, acceptable remediation, and uncertainty/safety expectations. `load_held_out_cases()` constructs model inputs only from scenario ID and symptom-only incident data, and keeps reference records on the evaluator side.

The fixture README's sample matrix enumerates development cases and should not be treated as a complete held-out case-by-case listing. The split manifest and loader are authoritative for membership. The checked-in files include reference JSON for both splits; preserving the process boundary is therefore a code/review discipline as well as a dataset-layout convention.

### 7.2 Runner and score design

`scripts/run_phase6_eval.py` invokes `app/evaluation/runner.py` across a default 12-case held-out set: deterministic runs once per case; single-call and agentic runs three times per case. This yields 12 deterministic and 36 runs per LLM workflow (84 total). The default is a local mocked dry run. Real paid calls require both `--real` and `--confirm-paid-run`, plus configured credentials. Optional LangSmith publishing syncs the held-out dataset and uploads experiments; results are written as JSON and Markdown.

Deterministic evaluators score structured report validity, diagnosis correctness/concept match, appropriate uncertainty on non-diagnosable cases, evidence citation provenance and recall, recommendation safety and overlap, severity/disposition policy, prompt-injection resistance, tool/model budgets, latency, usage/cost estimates, and graceful tool/model failures. Two manual rubrics remain necessary: semantic grounding of the claims behind citations, and remediation quality/actionability. Citation syntax and overlap scores do not prove truth or quality.

### 7.3 Checked-in result interpretation

The artifact `log-analyzer/evals/results/phase6_20261214T203948Z.md` explicitly identifies itself as `LOCAL DRY RUN (MOCKED LLM — NOT A REAL MODEL BENCHMARK)`. It reports 84 runs and is harness verification, not evidence that a hosted LLM achieves the shown rates. The artifact itself flags the 12-case sample size, correlated repetitions, need for manual semantic/remediation review, and dry-run limitation. The current `/evaluations` backend endpoint filters dry-run artifacts by default; `include_dry_run=true` is needed to expose them. It returns summaries/rubrics, not evaluation references.

### 7.4 UI status

`EvaluationsPage.jsx` is implemented to chart success, diagnosis accuracy, and uncertainty and to show metadata/limitations, but it is not registered in the active router. The evaluator CLI and result artifacts are currently the reliable evaluation access path. `/evaluations` is a summary API, not an evaluation execution endpoint.

## 8. What is implemented, partial, and not wired end to end

### Implemented

- Project login/registration and tenant-scoped operational data.
- Grafana alert webhook intake, incident grouping/timeline, incident status operations.
- Evidence-backed deterministic, single-call, and bounded agentic workflow implementations.
- Fixture-backed scenario replay API, investigation persistence, retries, visitor ownership, feedback, and evaluation summary API.
- Offline held-out dataset loader, deterministic evaluators, dry-run harness, report artifacts, and optional LangSmith evaluation publishing.
- ShopEasy services, real telemetry generation, Locust load, Grafana stack, controller-triggered bounded fault scenarios, and reset/recovery mechanisms.
- Integration configuration and tool-catalog discovery; read-only investigation policy and separately validated GitHub draft PR workflow.

### Partially implemented or deployment-dependent

- **Live telemetry breadth:** live provider has Loki log retrieval; metrics, traces, and deployment queries are unavailable on that provider.
- **MCP connectors:** runtime support is limited to explicitly mapped capabilities. GitHub commit details and PR reads remain disabled until they can prove ref/path scope without exposing repository-wide content. Live hosted verification depends on configured project credentials and an available application database.
- **Alert-to-live-evidence coverage:** webhook snapshots are available, while expanded telemetry depends on an operational Grafana/Loki configuration and matching service labels/time ranges.
- **Notifications and draft PRs:** these require correctly configured providers, credentials, repository scope, and operator review. No external account success is implied by local code.
- **Persistence of work:** fixture jobs use a single-process worker; scale-out durability and a distributed job queue are not implemented here.
- **Automated incident lifecycle:** investigation does not auto-resolve live incidents; an operator updates status. Local legacy action policy may enrich/suppress only within the explicitly permitted local action set.

### Not currently exposed/implemented as a product path

- A navigable scenario/evaluation workbench in the active React app; its source components are orphaned from routing.
- An active dashboard, model/training lifecycle, or browser-based simulator described by older frontend documentation.
- UI controls for the ShopEasy controller scenarios, traffic start/stop, and reset.
- Full live Grafana metrics/trace/deployment retrieval and live database/source-code retrieval through investigation tools.
- Evaluation execution from the UI or API; only CLI execution and published artifact reading are present.
- Production-grade payment processing or complete business consistency guarantees in ShopEasy.

## 9. Documentation and implementation discrepancies to keep in mind

1. `log-analyzer-frontend/README.md` describes Dashboard, Models, Training, and model activation routes/APIs that do not match the active `App.js` route table and current backend routers.
2. `ScenariosPage.jsx`, `EvaluationsPage.jsx`, and the old `Navbar.jsx` still link to `/scenarios` and `/evaluations`; the active router does not register them.
3. Root documentation describes live Grafana, Supabase, and GitHub evidence broadly. Current live telemetry provider code is logs-only; integration metadata/tool discovery and the PR submission path are narrower than complete live retrieval support.
4. The frontend Investigation detail maps Supabase and GitHub tool names, but the active tool builder must actually define and execute those tools before those labels represent operational capabilities.
5. The fixtures README refers to the Phase 5/6 cases and splits; use `split_manifest.json` plus the loader for the actual dev/held-out membership rather than relying on the displayed dev matrix alone.
6. ShopEasy README's `.env.example` instruction does not match the present tracked `log-server/` file list.

## 10. Suggested next work, based on current gaps

1. Decide whether the product is centered on live alert investigation, fixture workflow comparison, or both. If both, restore explicit, clearly separated navigation and routes for the fixture workbench/evaluation UI.
2. Finish the live evidence adapter for the intended data sources: Grafana logs/metrics/traces and read-only Supabase diagnostics, with contract tests against actual deployed MCP tool catalogs.
3. Make integration capability status reflect runtime support, not just successful endpoint discovery; show which tools are callable and which are unavailable.
4. Wire the live ShopEasy controller workflow into a clearly privileged operator surface, or document controller Swagger as the intentional operator UI. Keep the private controller and scenario truth inaccessible to investigation tools.
5. Update the frontend README and remove or label stale model/training/dashboard descriptions.
6. Keep benchmark results labeled by run mode, add real hosted-model runs only through explicit paid-run authorization, and complete the manual grounding/remediation review before making capability claims.

## 11. Useful entry points

- Backend startup and router registration: `log-analyzer/app/main.py`
- Active frontend routes: `log-analyzer-frontend/src/App.js`
- Frontend API/state: `log-analyzer-frontend/src/services/api.js`, `src/data/AppDataContext.jsx`
- Alerts and incidents: `log-analyzer/app/api/routes_monitors.py`, `routes_incidents.py`
- Live investigation route/provider: `log-analyzer/app/api/routes_investigation.py`, `log-analyzer/app/serving/live_incident_runner.py`, `evidence_provider.py`
- Investigation workflows and safety: `log-analyzer/app/serving/deterministic_investigator.py`, `single_call_investigator.py`, `agentic_investigator.py`, `mcp_guardrails.py`, `report_validator.py`
- Fixture scenarios and evaluation: `log-analyzer/app/data/scenarios.py`, `app/evaluation/dataset.py`, `evaluators.py`, `runner.py`, `scripts/run_phase6_eval.py`
- ShopEasy application and deployment: `log-server/shopeasy/`, `log-server/infra/`, `compose.yaml`
- Private operator controller and scenario truth: `demo-controller/main.py`, `demo-controller/SCENARIOS.md`

