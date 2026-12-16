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
