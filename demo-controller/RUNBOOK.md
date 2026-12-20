# ShopEasy demo runbook

The demo uses one ShopEasy process, one local ShopEasy PostgreSQL database, Redis for bounded fault/traffic state, Locust, and the local Grafana telemetry stack. IncidentLens uses its own PostgreSQL database. The demo controller is loopback-published on port `5010` and is not joined to the IncidentLens networks.

## Configure and start

Copy `.env.example` to `.env`. Set a supported model API key, a random `GRAFANA_MCP_TRANSPORT_TOKEN`, and a valid read-only Grafana service-account token. For first setup, start local telemetry and Grafana before configuring that account:

```sh
docker compose up -d prometheus loki tempo alloy grafana postgres shop-db redis
```

In Grafana at <http://localhost:3001>, sign in using the configured admin credentials, create a service account with Viewer access, create a token, and copy it to `GRAFANA_MCP_SERVICE_ACCOUNT_TOKEN` in `.env`. Set the separate random MCP transport token, then start the full stack:

```sh
docker compose up --build -d
docker compose ps
```

The optional Supabase MCP server is configured in IncidentLens using its setup page. Point it at the ShopEasy database only, using a dedicated read-only role with access limited to diagnostic schema/tables and safe functions. Do not use the IncidentLens platform database. The local database URL from another container is `postgresql://shopeasy:<password>@shop-db:5432/shopeasy`.

Check the live services:

```sh
curl -fsS http://localhost:8001/health
curl -fsS http://localhost:5010/health
curl -fsS http://localhost:9090/-/ready
curl -fsS http://localhost:3100/ready
curl -fsS http://localhost:3200/ready
curl -fsS http://localhost:12345/-/ready
```

Confirm Prometheus target `shopeasy:8001` is `UP`, the **ShopEasy Live Operations** dashboard loads, and Locust is reachable at <http://localhost:8089>. Grafana alert delivery requires a configured project webhook URL and valid webhook secret; a placeholder URL does not verify delivery.

## Baseline, trigger, and collect evidence

Before a reset or traffic run, confirm `SHOP_DATABASE_URL` resolves to the Compose `shop-db` service (`postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy`). The controller refuses destructive `/reset` and `lock_contention` calls against non-local database hosts unless `DEMO_ALLOW_REMOTE_DB=true` is explicitly set. Check `database_host_local` via `GET http://localhost:5010/status` before resetting. Controller reset deletes ShopEasy reservations, payments and orders and restores the seeded inventory values.

Start with an empty fault state and ordinary traffic:

```sh
curl -fsS -X POST http://localhost:5010/reset
curl -fsS -X POST http://localhost:5010/traffic/start \
  -H 'Content-Type: application/json' -d '{}'
```

Let traffic run for at least 30 seconds. Confirm successful checkout and product requests and capture dashboard values. Trigger one bounded scenario:

```sh
curl -fsS -X POST http://localhost:5010/scenarios/trigger \
  -H 'Content-Type: application/json' \
  -d '{"scenario_id":"payment_latency","duration_seconds":90}'
```

The controller's response confirms only that the fault switch was activated. Retrieve evidence from the configured Grafana MCP and read-only ShopEasy Supabase MCP connections, run an IncidentLens investigation, and save the actual retrieved evidence and report. Do not pass controller state, benchmark files, or this runbook to the investigator.

| Scenario | Trigger ID | Useful live observations |
| --- | --- | --- |
| Row lock contention | `lock_contention` | Checkout and reservation errors/latency, SQL spans, lock diagnostics if available |
| Catalog scan | `slow_query` | Product-search request duration, SQL span and query statistics if available |
| Connection pressure | `pool_exhaustion` | `shopeasy_database_pool_checked_out`, reservation wait/timeout evidence, DB sessions |
| Application exception | `application_exception` | Checkout 500 rate and exception log; no reservation/payment for failed requests |
| Mock payment latency | `payment_latency` | Payment/checkout p95, `payment.authorize` span and completed order state |

Use Prometheus to collect these actual series:

```promql
sum by (result) (rate(shopeasy_checkout_requests_total[2m]))
histogram_quantile(0.95, sum by (le) (rate(shopeasy_checkout_duration_seconds_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(shopeasy_payment_duration_seconds_bucket[5m])))
shopeasy_database_pool_checked_out
histogram_quantile(0.95, sum by (operation, le) (rate(shopeasy_inventory_database_operation_duration_seconds_bucket[5m])))
```

For each live scenario record: healthy baseline, trigger timestamp, returned status, metric/log/trace/DB observations with their source, report citations, whether the intended symptom appeared, and recovery time. These observations are live verification and remain separate from synthetic benchmark scores.

## Stop and verify recovery

```sh
curl -fsS -X POST http://localhost:5010/fault/stop
curl -fsS -X POST http://localhost:5010/traffic/stop
curl -fsS -X POST http://localhost:5010/reset
curl -fsS http://localhost:5010/status
```

Confirm fresh checkouts and search return to baseline, the payment delay is absent, pool connections return to normal, the row-lock worker is gone and the controlled exception stops. Reset deletes demo orders, payments and reservations and restores the three standard stock counts; it does not delete the seeded synthetic catalog or either PostgreSQL volume.

Each controller fault is capped at 600 seconds and has a Redis expiry. If manual cleanup fails, wait for expiry and check `/status` before another run. Do not remove Compose volumes as part of routine reset; they also contain IncidentLens operational data.

## Troubleshooting

- **Compose waits for `grafana-mcp`:** Confirm a valid Grafana service-account token and separate MCP transport token are in `.env`; restart `grafana-mcp` after changing them.
- **No Grafana evidence:** Verify the Grafana Viewer token, data-source health, Prometheus target, Loki readiness, and MCP server health.
- **No Supabase evidence:** Confirm the integration uses only the ShopEasy database, its read-only role can perform the requested diagnostics, and the discovered MCP tools include compatible read-only capabilities.
- **No traces:** Check OTLP `4317`, Alloy health and Tempo's data source. A missing trace is unavailable evidence; do not infer its contents.
- **No catalog latency increase:** Confirm ordinary traffic includes `GET /products?query=coffee%20beans`, the local catalog is seeded, and the `slow_query` fault is active. Report measured results rather than claiming a slow query solely from the scenario name.
- **No pool wait:** Capture checked-out connections and request latency. A short connection hold may not saturate a low-concurrency workload.
- **No alert webhook:** Verify the actual IncidentLens project secret and test the Grafana contact point separately.
