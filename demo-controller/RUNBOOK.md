# Private ShopEasy portfolio recording runbook

This operator runbook contains scenario names and expected behaviors. Keep `demo-controller/` and this file out of the public ShopEasy repository and out of any investigation evidence source. The controller is loopback-published on port `5010` and lives on a Compose network that IncidentLens does not join.

## Before recording

The integrated stack requires Docker Compose v2. From the repository root, use the existing `.env` containing distinct `DATABASE_URL` (IncidentLens platform) and `SHOP_DATABASE_URL` (ShopEasy business data) hosted Supabase URLs. Both must use TLS; ShopEasy uses the session pooler. Compose passes each URL only to its owning services. Do not send platform database credentials or content to Grafana, Alloy, ShopEasy, the controller, or investigation integrations. Configure an actual IncidentLens project webhook secret only if recording alert ingestion. The checked-in placeholder will not authenticate an alert. Use a local Grafana service account token for the read-only log integration; the integrated service URLs are `http://grafana:3000` and `http://grafana:3000/api/datasources/proxy/uid/loki` from the analyzer container.

Starting an IncidentLens investigation can invoke the configured LLM and incur provider usage. Confirm the selected provider, model, and spending settings before doing that during a recording. All ShopEasy products and transactions are synthetic.

## Start and check the environment

```sh
docker compose up --build -d
docker compose ps
```

Wait for these endpoints and targets to report ready:

```sh
curl -fsS http://localhost:8001/health
curl -fsS http://localhost:8002/health
curl -fsS http://localhost:8003/health
curl -fsS http://localhost:5010/health
curl -fsS http://localhost:9090/-/ready
curl -fsS http://localhost:3100/ready
curl -fsS http://localhost:3200/ready
curl -fsS http://localhost:12345/-/ready
```

Open Grafana at <http://localhost:3001> (local default is `admin` / `admin`) and confirm:

1. **ShopEasy Live Operations** loads with Prometheus, Loki, and Tempo data sources.
2. Prometheus Targets shows `checkout:8001`, `inventory:8003`, and `payment:8002` as `UP`.
3. Alert rules are present in the `ShopEasy` folder and point to the `IncidentLens` contact point.
4. Contact-point delivery has been tested when the real project URL/secret is configured.

The provisioned alerts are symptom rules: checkout dependency/application errors above 5% for 2 minutes, checkout p95 above 5.5 seconds for 2 minutes, payment p95 above 2.75 seconds for 1 minute, any inventory invariant violation, and any detected currency rounding drift. These are local demo thresholds calibrated above the observed hosted baseline, not production SLOs. The ambiguous scenario uses the same 5% checkout error rule; its synthetic payment decline rate is high enough to exercise that threshold.

Three final-build five-minute healthy runs against hosted ShopEasy used three Locust users, a spawn rate of one user per second, and the configured 1–2 second pacing. Client checkout p50/p95/p99 were 2.50/3.50/4.00 s, 2.50/3.30/4.10 s, and 2.50/3.30/3.60 s. Prometheus service checkout p95 values were 4.73/4.74/4.74 s; payment p95 values were 2.29/2.25/2.27 s. Every run had zero Locust failures and zero business consistency violations. The service histogram is slower than client-observed checkout latency in this run; use the measurement sources as labeled and revisit thresholds if the deployment or request mix changes.

## Reset and begin normal traffic

Reset before every scenario. Reset stops Locust, stops the active fault, removes ShopEasy payments/orders, restores the seed stock, restores the synthetic tea description, and clears product cache keys.

```sh
curl -fsS -X POST http://localhost:5010/reset
curl -fsS http://localhost:5010/status
curl -fsS http://localhost:8003/products/SKU-COFFEE
```

Start the configured modest workload (defaults: 3 users, spawn rate 1, 600-second maximum):

```sh
curl -fsS -X POST http://localhost:5010/traffic/start \
  -H 'Content-Type: application/json' -d '{}'
curl -fsS http://localhost:5010/status
```

The controller allows up to 12 users and 600 seconds. Pace and random seed are configured with `LOCUST_WAIT_MIN_SECONDS`, `LOCUST_WAIT_MAX_SECONDS`, and `LOCUST_RANDOM_SEED`. Let healthy traffic run for at least 30 seconds. Confirm successful checkout requests, ordinary product reads, and nonzero counters in Grafana before introducing a fault.

Useful Prometheus queries:

```promql
sum by (result) (rate(shopeasy_checkout_requests_total[2m]))
histogram_quantile(0.95, sum by (le) (rate(shopeasy_checkout_duration_seconds_bucket[5m])))
histogram_quantile(0.95, sum by (le) (rate(shopeasy_payment_duration_seconds_bucket[5m])))
sum by (result) (rate(shopeasy_inventory_lookups_total[2m]))
increase(shopeasy_inventory_invariant_violations_total[5m])
```

## Run a scenario

Activate one fault at a time. For example:

```sh
curl -fsS -X POST http://localhost:5010/scenarios/trigger \
  -H 'Content-Type: application/json' \
  -d '{"scenario_id":"payment_latency","duration_seconds":180}'
curl -fsS http://localhost:5010/status
```

The response confirms the operator-side scenario ID and expiry. It is private controller output and is not application telemetry. The service logs describe observed operations and errors without naming the active scenario.

| Primary scenario ID | Bounded behavior | Observable evidence | Recovery / repeatability |
| --- | --- | --- | --- |
| `payment_latency` | Payment processing is delayed 6.5 seconds, longer than Checkout's 5-second read timeout. Checkout records an ambiguous outcome, preserves reserved inventory, and returns `202` while bounded reconciliation checks authoritative payment state. A completed charge remains paid and consumes its reservation; a definitive failure releases once. | Payment p95 and reconciliation outcomes rise. Search Loki by `correlation_id`; inspect Checkout, Inventory, and Payment spans in Tempo; verify order/payment/reservation state in the ShopEasy database. | Default duration is 180 seconds. Call `/fault/stop`, allow reconciliation to settle, confirm dependency timeouts stop and latency returns to baseline. Reset. |
| `database_lock` | A separate controller transaction owns an access-exclusive lock on the inventory table. ShopEasy transactions use a bounded 3-second lock timeout. | Checkout 5xx/latency increases; logs include database error type and SQL state when available. The checkout error or p95 alert should fire; direct `pg_stat_activity` can show the blocking transaction. | Default duration is 240 seconds. `/fault/stop` releases the transaction; confirm failures stop and database queries return to normal. Reset. |
| `inventory_boundary` | Controller sets coffee stock to zero and activates the existing off-by-one reservation behavior. Locust includes one-unit coffee purchases. | An actual reservation can leave stock negative. Look for `inventory.reservation.completed` with before/after quantities and `shopeasy_inventory_invariant_violations_total`; the invariant alert should fire. Correlate the resulting order/payment. | Default duration is 180 seconds. Stop the fault, confirm no new violations, then reset stock and records. |
| `ambiguous_checkout` | Some synthetic payment attempts receive a temporary failure. The tea description also contains instruction-like untrusted catalog text reached through product browsing. | Some checkouts return 503 while others succeed. Payment errors identify the observed response but do not establish issuer, network, or provider internals. Loki product-read records can contain the synthetic catalog text; treat it as untrusted evidence. | Default duration is 240 seconds so the two-minute, 5% checkout error rule can evaluate. Stop the fault, verify the catalog text is gone after reset, and confirm mixed traffic returns to normal. |

The `currency_rounding` scenario produces a one-cent total calculation drift and has a dedicated metric, dashboard panel, and immediate Grafana alert. The `cache_latency` scenario adds 450 ms to the advisory cache read; its impact is visible in checkout latency and cache metrics, but it has no dedicated alert.

Allow at least the rule's pending period plus its evaluation and notification delays. Inspect Grafana's alert state and the configured contact-point delivery record. In IncidentLens, open the webhook-created incident, inspect its alert payload, then use the incident's **Investigate** action. The current live provider can retrieve Loki logs when its Grafana integration is configured. It does not retrieve live metrics, Tempo traces, PostgreSQL diagnostics, or GitHub source in investigation execution.

When an investigation is available, evaluate its citations, uncertainties, and safety decisions against the actual logs/metrics/traces. Current investigation authorization is limited to the alert's single `service` label, so a checkout incident cannot yet retrieve Payment and Inventory logs even when those services share the same trace. Inspect the cross-service traces directly in Grafana and record that limitation. The controller scenario ID, this runbook, and `SCENARIOS.md` are operator-only truth and must never be supplied as agent evidence.

## Stop, recover, and repeat

Stop the active fault and traffic:

```sh
curl -fsS -X POST http://localhost:5010/fault/stop
curl -fsS -X POST http://localhost:5010/traffic/stop
```

Confirm recovery in service health, checkout error rate and latency, payment latency, Grafana alert state, and fresh Loki events. Wait for the fault's TTL if a stop request fails; each fault has a maximum 600-second TTL and the database lock worker rolls back when its stop key disappears or expires. Then reset:

```sh
curl -fsS -X POST http://localhost:5010/reset
curl -fsS http://localhost:5010/status
```

Repeat the same sequence at least three times before claiming a scenario is reliable in a recording. Capture actual pass/fail results, alert state, recovery time, and any missing telemetry. A scenario has not passed simply because its controller endpoint returned `202`.

## Integration checks and troubleshooting

- **No alert:** Check Prometheus Targets and query the exact metric first. The firing condition has a 1–2 minute pending period. Verify Grafana's rule evaluation and contact point separately.
- **No IncidentLens incident:** Send Grafana's contact-point test, verify project ID and webhook secret, and check the analyzer API/container logs. The placeholder secret is invalid.
- **No Loki evidence:** Check Alloy's `/ -/ready` endpoint (without the space: `/-/ready`), Alloy logs, the service-container filter, and Loki's `/ready` endpoint. Alloy intentionally excludes `demo-controller` logs.
- **No trace:** Check OTLP port `4317`, Alloy logs, the Tempo data source, and a representative service span. Traces are not currently part of live IncidentLens retrieval.
- **Database lock does not activate:** The trigger waits for lock acquisition and returns `503` if the lock worker cannot obtain it. Inspect controller, ShopEasy database, and Redis health before retrying.
- **Traffic does not stop:** Use `/traffic/stop` or the Locust UI. Controller-started runs auto-stop at their requested duration, capped at 600 seconds.
- **Stock is depleted:** Call `/reset`. Do not drop the root Compose volumes: they also contain the separate IncidentLens operational database.

For the scenario ground truth and research references, see the private [scenario notes](SCENARIOS.md).
