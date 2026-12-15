# ShopEasy live demo

ShopEasy replaces the old synthetic log replay service with three instrumented FastAPI services: checkout, payment, and inventory. Locust generates customer traffic. PostgreSQL stores orders, payments, and inventory; Redis provides a non-authoritative cache and bounded fault flags. OpenTelemetry traces flow through Grafana Alloy to Tempo, Prometheus scrapes service metrics, and Alloy ships container logs to Loki. Grafana provisions the three data sources, a live dashboard, alert rules, and an IncidentLens webhook contact point.

The app database is separate from IncidentLens's platform database. For a one-command local demo, Compose runs two independent PostgreSQL services and volumes. To use Supabase, set `SHOP_DATABASE_URL` to the pooled PostgreSQL URL for a dedicated Supabase application project; leave `DATABASE_URL`/IncidentLens settings pointed at its distinct platform project. Never grant the investigation MCP write access.

## Run locally

```sh
cp .env.example .env
docker compose up --build -d
```

This standalone application stack opens Grafana at <http://localhost:3001> (default local credentials `admin` / `admin`) and ShopEasy checkout at <http://localhost:8001/docs>. The private fault controller is intentionally maintained outside this source repository. In the IncidentLens monorepo, run `docker compose up --build -d` from the repository root to start the loopback controller at <http://localhost:5010/docs> alongside this stack. If deploying the app repository by itself, deploy the controller privately on the same internal Docker network; do not expose its port to the investigation agent.

The controller is bound to loopback in the monorepo and is not a Grafana MCP data source. Do not publish port 5010 or expose it to the investigation agent. Only configure Grafana's alert contact point with the project's actual IncidentLens webhook URL and webhook secret:

```sh
INCIDENTLENS_WEBHOOK_URL='https://incidentlens.example/api/webhooks/grafana/PROJECT_ID?secret=WEBHOOK_SECRET' docker compose up -d grafana
```

The example default webhook is intentionally a placeholder; alert delivery cannot be confirmed until real project credentials are configured. Configure Grafana MCP for read-only logs, metrics, traces, and alert queries; Supabase MCP for read-only ShopEasy diagnostics; and GitHub MCP for the application repository. The GitHub MCP repository should contain only `log-server/`, never `demo-controller/` or scenario reference material.

## Code and regression checks

ShopEasy application source is the `log-server/` directory and is intended to be published as a dedicated GitHub repository. Build and run Python checks with:

```sh
python -m pytest log-server/tests -q
docker compose config
```

See [private scenario notes](../demo-controller/SCENARIOS.md) for the operator-only truth, expected evidence, recovery, and research references. Do not add that file to the ShopEasy source repository.
