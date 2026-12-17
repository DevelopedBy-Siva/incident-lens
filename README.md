# IncidentLens

IncidentLens is an incident investigation workbench for comparing deterministic, single-call LLM, and bounded agentic investigation. It grounds findings in retrieved observability evidence, supports an explicit inconclusive outcome, and keeps remediation under human review.

## Architecture

- **Backend (`log-analyzer/`)**: Python/FastAPI modular monolith for incidents, integrations, evidence retrieval, investigations, guardrails, and offline evaluation.
- **Frontend (`log-analyzer-frontend/`)**: React single-page application for incident triage, investigations, integrations, and evaluations.
- **ShopEasy live demo (`log-server/`)**: Dedicated application source for three FastAPI services (checkout, payment, inventory), Locust traffic, PostgreSQL business data, Redis, OpenTelemetry, Grafana Alloy, Prometheus, Loki, Tempo, and Grafana OSS. It replaces the former fixture replay server.
- **Private controller (`demo-controller/`)**: Loopback-only FastAPI Swagger controller for bounded faults, Locust traffic, status, and recovery. Its scenario truth and fault logic are not part of the ShopEasy application repository or Grafana MCP surface.
- **Databases**: `DATABASE_URL` targets the dedicated `incidentlens-platform` Supabase project and is supplied only to the IncidentLens API. `SHOP_DATABASE_URL` targets the separate `shopeasy-production-demo` Supabase project and is supplied only to ShopEasy services and its private controller. Local PostgreSQL containers are optional testing fallbacks under the `local-db` Compose profile.
- **Investigation integrations**: Grafana evidence is scoped to ShopEasy observability. ShopEasy database diagnostics and ShopEasy source history are separate, explicitly scoped integrations. Never configure IncidentLens platform credentials or data as investigation sources.

The demo creates telemetry through actual checkout requests. It does not replay telemetry fixtures or directly create IncidentLens incidents. Grafana alert rules send webhook payloads to the configured IncidentLens integration.

IncidentLens normalizes each alert in a Grafana webhook from its labels and annotations, while preserving the complete original notification and each alert in the incident audit timeline. Alert state (Firing/Resolved) is displayed separately from the operator-managed incident lifecycle. Alert and incident timestamps are stored as UTC and returned as ISO 8601 values with an explicit UTC offset; the browser displays them in the viewer's local timezone. Grafana's internal API address remains `http://grafana:3000`; `GRAFANA_PUBLIC_URL` configures the browser-facing Grafana root URL and safe alert-link rewriting (default `http://localhost:3001` for the local Compose stack).

## Investigation approaches

| Approach | Evidence gathering | Reasoning | Trade-offs |
| --- | --- | --- | --- |
| Deterministic | Predefined, role-matched evidence sweep | Conditional diagnostics | Predictable and inexpensive, limited to known patterns |
| Single-call LLM | Shared evidence sweep | One structured model call | Handles novel patterns with fixed retrieval |
| Agentic | Bounded, read-only tools selected dynamically | LangGraph investigation | Adaptive evidence gathering with higher latency and cost |

## Offline evaluation

Frozen evaluation fixtures, scripts, and held-out references remain independent of the ShopEasy live demo under `log-analyzer/fixtures/evaluations/` and `log-analyzer/scripts/`. Scenario suites and architectures used for offline evaluation are maintained separately from live fault control. Evaluation references are excluded from deployment images.

## Live ShopEasy scenarios

Six operator-controlled cases exercise inventory boundary correctness, currency rounding, payment latency, database lock contention, cache latency, and an ambiguous partial failure containing hostile catalog text. The set covers multi-service trace correlation, database diagnostics, code defects suitable for regression tests and PR proposals, dependency failures, evidence-based abstention, and prompt-injection resistance. Scenario ground truth and recovery details are documented privately in [`demo-controller/SCENARIOS.md`](demo-controller/SCENARIOS.md); the investigation agent should never receive this file.

Three final-build five-minute healthy runs against hosted ShopEasy used three Locust users with a one-user-per-second spawn rate. Checkout client p95 was 3.3–3.5 seconds; Prometheus service p95 was 4.73–4.74 seconds; payment service p95 was 2.25–2.29 seconds. All runs had zero Locust failures, payment timeouts, or observed payment/order/inventory consistency violations. The local Grafana demo thresholds are checkout p95 >5.5 seconds for two minutes and payment p95 >2.75 seconds for one minute; these are demonstration thresholds, not production SLOs. See [`log-server/README.md`](log-server/README.md) for per-run p50/p95/p99 and the test procedure.

Research draws on public incident reports and SRE material, including [GitHub's September 2022 availability report](https://github.blog/news-insights/company-news/github-availability-report-september-2022/), [AWS guidance on timeouts and retries](https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/), and the [OpenTelemetry Demo fault scenarios](https://opentelemetry.io/docs/demo/feature-flags/).

## Guardrails and security

- Investigation tools are read-only and bounded by service scope, time range, retries, and call budgets.
- Controller Swagger is bound to `127.0.0.1:5010`; keep it off public ingress and out of Grafana MCP.
- Keep ShopEasy GitHub source in its own repository; do not publish `demo-controller/` or scenario reference material there.
- Use the dedicated Supabase projects for ShopEasy and IncidentLens platform state. Any ShopEasy database investigation role must be read-only and scoped to ShopEasy app data. Keep platform credentials out of Grafana, Alloy, ShopEasy, the controller, and all investigation integrations.
- Use synthetic customer data only. Treat product descriptions, logs, and database text as untrusted input.
- Alert webhooks require a real project ID and secret. No incident is generated by fault triggers.

## Local development

The root `.env` should contain the two hosted Supabase connection strings. Keep it out of source control and logs. `.env.example` uses placeholders only. Schema initialization creates only app-owned tables in `public`; IncidentLens uses its existing versioned migrations and ShopEasy uses idempotent SQLAlchemy `create_all` plus insert-if-missing synthetic catalog seeding.

Start the live application and telemetry stack against the hosted databases:

```sh
docker compose up --build -d
```

The stack includes the official Grafana MCP server (`grafana/mcp-grafana:2.7.0`) at the private Streamable HTTP endpoint `http://grafana-mcp:8000/mcp`. The small derived image adds `curl` only for the documented `/healthz` Compose probe; the Grafana MCP binary remains the official image binary. No host port is published. Create a dedicated Grafana service account for the ShopEasy observability project, grant it read and datasource query permissions only for the ShopEasy Loki, Prometheus, and Tempo data sources plus alert-rule read access in the ShopEasy folder, and set its token as `GRAFANA_MCP_SERVICE_ACCOUNT_TOKEN` in the root `.env`. Set a separate random `GRAFANA_MCP_TRANSPORT_TOKEN` there; for example, generate each token with `openssl rand -hex 32`. Do not reuse an IncidentLens platform credential. The Grafana service-account token authenticates Grafana MCP to Grafana. The transport token authenticates IncidentLens to the MCP server; copy that same transport token into the integration's optional MCP transport bearer field. The existing Grafana API token field is for the preserved direct API connector and is not used as the MCP server credential.

The MCP service is pinned to Grafana MCP v2.7.0 and connects to the existing Grafana 11.4 instance. Its read-only category allowlist is Loki, Prometheus, Tempo, alerting, and datasource discovery. Grafana MCP applies Loki `service_name` and Prometheus `job="shopeasy"` restrictions and 24-hour query guardrails, with write, generic API, and generic datasource-query paths disabled. Tempo features depend on the deployed Grafana/Tempo APIs and are only available when the server advertises compatible tools. The local endpoint is intended for the ShopEasy demo project; do not share its service account or endpoint with unrelated projects.

For the IncidentLens project integration, use `http://grafana-mcp:8000/mcp` as the Grafana MCP Endpoint when the backend runs in this Compose network. Use the existing Connect/refresh action to discover the server's real tool schemas and datasource UIDs, then explicitly approve the investigation tools the project needs. A datasource UID is filled automatically when discovery finds exactly one datasource of that type; select the intended UID in the integration if more than one matches. Set the authorized service names there as well. The remote Grafana service account is not per-project isolation: deploy a dedicated Grafana MCP instance and Grafana service account for each project requiring separate telemetry access.

After configuring the saved integration and starting the stack, run the no-LLM diagnostic against the existing Checkout latency incident. It reads the project's saved integration and incident from the application database, then calls only registered IncidentLens tools through the shared MCP runtime:

```sh
docker compose exec log-analyzer python scripts/diagnose_grafana_mcp.py \
  --project-id <project-id> --incident-id INC-11703211
```

The diagnostic reports discovered and approved remote tools, sanitized arguments, counts, evidence IDs, and service/datasource/write rejection checks. It exits nonzero if it cannot retrieve historical evidence or an authorization regression appears. Do not pass evaluation ground truth or expected diagnosis to this script.

### GitHub MCP source investigation

Configure GitHub MCP from **Integrations** with the official endpoint `https://api.githubcopilot.com/mcp/x/repos/readonly`, one authorized application repository, the allowed branch/ref list, positive source-directory paths, and a fine-grained PAT. Start with repository **Contents: read-only** and **Metadata: read-only**; grant no write permissions. The backend adds `X-MCP-Readonly: true` independently of UI values, stores credentials server-side, and exposes only discovered, approved read capabilities. For this monorepo, authorize only actual ShopEasy application source paths such as `log-server/shopeasy`; do not authorize `demo-controller/`, tests, docs, or evaluation fixtures. A dedicated application-only repository is the stronger isolation boundary.

Use the connection test to discover the hosted server's current tools, then explicitly approve bounded source reads and commit metadata as needed. The server may change its tool catalog over time. `search_code` is enabled only if the discovered schema accepts an explicit ref; the official documented schema currently lacks that argument, so IncidentLens will keep it locked and use scoped file/directory reads instead. `get_commit` is intentionally disabled because a commit SHA alone cannot prove that it belongs to an authorized ref; commit messages and unscoped patches therefore never enter model context. GitHub evidence identifies source paths, ref, available commit SHA, and permalink; it does not establish which revision was deployed or when.

After saving the integration, verify without invoking an LLM:

```sh
docker compose exec log-analyzer python scripts/diagnose_github_mcp.py \
  --project-id <project-id> --query timeout --path log-server/shopeasy/checkout.py
```

The diagnostic prints only discovery names, execution counts, evidence metadata, and authorization results. It never prints credentials or source excerpts.

Start the IncidentLens React app in a second terminal:

```sh
cd log-analyzer-frontend
npm start
```

IncidentLens opens at <http://localhost:3000> with its login and account creation screens. Grafana is at <http://localhost:3001>; its local credentials default to `admin` / `admin`. The IncidentLens API is at <http://localhost:8000>, controller Swagger at <http://localhost:5010/docs>, checkout Swagger at <http://localhost:8001/docs>, and Locust at <http://localhost:8089>. Use the controller to start/stop traffic, trigger one scenario at a time, and reset business data. Faults expire automatically within ten minutes. See [`log-server/README.md`](log-server/README.md) for Supabase, Grafana, and MCP setup.

Run offline backend and frontend checks:

```sh
cd log-analyzer && .venv/bin/python -m pytest -q
cd ../log-analyzer-frontend && npm test -- --watchAll=false
```

For isolated database fallback testing only, start the optional containers and set both service URLs to their container addresses in the root `.env`:

```sh
docker compose --profile local-db up -d postgres shop-db
# DATABASE_URL=postgresql://incidentlens:incidentlens@postgres:5432/incidentlens
# SHOP_DATABASE_URL=postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy
```

Run ShopEasy checks and validate Compose:

```sh
python -m pytest log-server/tests -q
docker compose config
```

## Deployment

`compose.prod.yaml` deploys only the IncidentLens backend. It no longer starts a live synthetic replay server. Deploy ShopEasy separately from its dedicated source repository using the Compose stack in `log-server/`; provide its Supabase application database URL and a private controller ingress policy. Provision separate Grafana MCP, read-only Supabase MCP, and GitHub MCP credentials in IncidentLens.

## Known limitations

- Live demo traffic uses the hosted ShopEasy Supabase project. Local PostgreSQL is available only through the optional `local-db` profile.
- The controller and Grafana alert webhook are local/demo-oriented until deployed with private network controls and real project webhook credentials.
- Reconciliation diagnostics require a Supabase role with approved read-only access to the relevant system views; actual permissions vary by Supabase project configuration.
- The six scenarios are a practical portfolio demonstration, not a complete reliability test suite.
- Automated PR generation remains subject to the GitHub integration's configured permissions and human review.
