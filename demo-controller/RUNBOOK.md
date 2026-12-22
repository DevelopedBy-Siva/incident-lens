# ShopEasy demo runbook

The demo uses one ShopEasy process, one local ShopEasy PostgreSQL database, Redis for bounded fault/traffic state, Locust, and the local Grafana telemetry stack. IncidentLens is not part of this Compose stack. The demo controller is loopback-published on port `5010`.

## Configure and start

Copy `.env.example` to `.env`. For first setup, start local telemetry and Grafana:

```sh
docker compose up -d prometheus loki tempo alloy grafana postgres shop-db redis
```

Start the full stack:

```sh
docker compose up --build -d
docker compose ps
```

IncidentLens is deployed separately. If you want Grafana alerts delivered to it, set `INCIDENTLENS_WEBHOOK_URL` to the externally reachable webhook URL before starting Grafana. The local ShopEasy database URL from another container is `postgresql://shopeasy:<password>@shop-db:5432/shopeasy`.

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

## Connect the hosted IncidentLens app to Grafana and Grafana MCP

The Compose stack starts Grafana, Loki, Prometheus, Tempo, `grafana-mcp`, and a single Caddy `gateway` on loopback port `8080`. The gateway routes:

- `/mcp` and `/mcp/*` → `grafana-mcp:8000` (read-only Streamable HTTP MCP server, with `Host` rewritten internally to `grafana-mcp:8000` so tunnel hostnames work safely without disabling Host validation).
- `/mcp/healthz` → `grafana-mcp:8000/healthz`.
- Everything else (`/*`) → `grafana:3000` (UI and direct Grafana/Loki datasource proxy APIs).

1. In the repository-root `.env`, set:
   - `GRAFANA_SERVICE_ACCOUNT_TOKEN` to a Grafana Viewer/read-only service-account token (`glsa_...`).
   - `MCP_GRAFANA_SERVER_TOKEN` to a **separate** long random bearer token for callers (AWS IncidentLens).
   - `INCIDENTLENS_WEBHOOK_URL` to your deployed IncidentLens HTTPS webhook endpoint (for example `https://incident-lens-delta.vercel.app/api/webhooks/grafana/<project-id>?secret=<webhook-secret>`).
   Keep all values local; never commit or share them.
2. Start the stack and run the end-to-end check:

   ```sh
   docker compose up -d
   ./scripts/verify-local.sh
   ```

   `verify-local.sh` checks every local service, Prometheus scraping, Loki JSON logs with `trace_id`, Tempo traces, Grafana Loki-proxy auth, and both unauthenticated rejection and authenticated `initialize` + `tools/list` on `http://127.0.0.1:8080/mcp`.
3. Expose **both** Grafana and `/mcp` through **one** Cloudflare Quick Tunnel:

   ```sh
   cloudflared tunnel --url http://localhost:8080
   ```

   Keep the terminal open. The tunnel prints one HTTPS hostname (for example `https://<tunnel-host>`). In the hosted IncidentLens Grafana integration, set:
   - **Grafana URL:** `https://<tunnel-host>`
   - **Grafana MCP Endpoint:** `https://<tunnel-host>/mcp`
   - **Grafana service-account token:** your `GRAFANA_SERVICE_ACCOUNT_TOKEN` (`glsa_...`)
   - **MCP transport bearer token:** your `MCP_GRAFANA_SERVER_TOKEN`

   If you later switch to a **named Cloudflare Tunnel** so the hostname never changes, set `CLOUDFLARE_TUNNEL_TOKEN` in `.env`, point the tunnel ingress rule in Cloudflare Zero Trust to `http://gateway:8080`, and run:

   ```sh
   docker compose --profile tunnel up -d cloudflared
   ```

The MCP server uses Grafana's read-only mode (`--disable-write`). Direct local access remains available at `http://localhost:3001` (Grafana) and `http://localhost:8002` (`grafana-mcp`).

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

- **No Grafana evidence:** Verify the Grafana Viewer token, data-source health, Prometheus target, Loki readiness, and MCP server health.
- **No Supabase evidence:** Confirm the integration uses only the ShopEasy database, its read-only role can perform the requested diagnostics, and the discovered MCP tools include compatible read-only capabilities.
- **No traces:** Check OTLP `4317`, Alloy health and Tempo's data source. A missing trace is unavailable evidence; do not infer its contents.
- **No catalog latency increase:** Confirm ordinary traffic includes `GET /products?query=coffee%20beans`, the local catalog is seeded, and the `slow_query` fault is active. Report measured results rather than claiming a slow query solely from the scenario name.
- **No pool wait:** Capture checked-out connections and request latency. A short connection hold may not saturate a low-concurrency workload.
- **No alert webhook:** Verify the actual IncidentLens project secret and test the Grafana contact point separately.
