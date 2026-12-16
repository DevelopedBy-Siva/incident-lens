# ShopEasy

ShopEasy is a synthetic e-commerce application that generates realistic operational telemetry for monitoring and incident investigation. It runs three FastAPI microservices, uses Supabase PostgreSQL for business data, and exposes logs, metrics, and distributed traces through the Grafana observability stack. An optional private demo controller introduces controlled failures while Locust generates customer traffic.

## Architecture

```mermaid
flowchart TD
    DC[Private demo controller] -->|Start / stop traffic| LC[Locust]
    DC -->|Expiring fault flags| R[(Redis)]
    DC -->|Controlled database activity| DB[(Supabase PostgreSQL)]
    LC -->|Browse| I[Inventory API]
    LC -->|Purchase| C[Checkout API]
    C -->|Reserve / release stock| I
    C -->|Charge order| P[Payment API]
    C & I & P --> DB
    C & I & P --> R
    C & I & P -->|JSON logs to stdout| DL[Docker container logs]
    DL --> A[Grafana Alloy]
    C & I & P -->|OTLP spans| A
    A -->|Logs| L[(Loki)]
    A -->|Traces| T[(Tempo)]
    M[Prometheus] -->|Scrape /metrics| C & I & P
    G[Grafana] -->|LogQL| L
    G -->|PromQL| M
    G -->|Trace queries| T
    G -->|Alert webhook POST| IL[IncidentLens]
    IL -.->|Authenticated log queries| G
```

| Component | Responsibility |
| --- | --- |
| Checkout | Creates orders, coordinates inventory and payment, reconciles ambiguous payment outcomes. |
| Inventory | Serves the catalog and manages stock reservations and releases using database transactions. |
| Payment | Processes synthetic charges with order-scoped idempotency. |
| Supabase PostgreSQL | Stores inventory, orders, payments, and inventory reservations. |
| Redis | Holds short-lived product snapshots and expiring fault-control flags. |
| Locust | Simulates customer browsing and purchase requests. |
| Demo controller | Controls workload, fault injection, and recovery in the integrated environment. |

## 1. Synthetic data and workload generation

ShopEasy starts with an idempotently seeded catalog containing Coffee (`SKU-COFFEE`), Mug (`SKU-MUG`), and Tea (`SKU-TEA`), each with 10,000 units of initial stock. SQLAlchemy initializes the app-owned PostgreSQL schema. Existing catalog and stock values are not overwritten during normal startup.

The Locust workload in `locust/locustfile.py` browses products and submits single-SKU checkout requests with varying quantities (1–10 units). The default demonstration uses three concurrent users, a spawn rate of one user per second, seeded workload selection, and 1–2 seconds of request pacing.

A manual purchase exercises the same application path as Locust:

```bash
curl -X POST http://localhost:8001/checkout \
  -H 'Content-Type: application/json' \
  -H 'X-Correlation-ID: demo-checkout-001' \
  -d '{"sku":"SKU-MUG","quantity":2}'
```

The checkout lifecycle is:

1. Checkout reads the product and creates a pending order in PostgreSQL.
2. Inventory locks the stock row, validates availability, and records a durable reservation.
3. Payment processes the synthetic charge and atomically marks the order paid and reservation consumed.
4. If payment definitively fails, inventory is released once. If the outcome is unknown, Checkout reconciles the payment state instead of immediately releasing stock.

Every request executes real application code and database operations. Orders, payments, and stock changes accumulate in Supabase; logs and telemetry accumulate in their respective observability stores. Synthetic refers to the workload and business data, not fabricated log records.

## 2. Fault injection and the demo controller

The private demo controller is a separate FastAPI service in the integrated IncidentLens repository (`demo-controller/`). Its Swagger interface is available at `http://localhost:5010/docs`. It is not included in standalone ShopEasy Compose deployments.

The controller starts Locust traffic and introduces bounded faults using expiring Redis flags and controlled PostgreSQL activity. Application services consult the relevant runtime controls while processing requests. Consequently, the injected behavior affects real transactions: requests may slow down, fail, or produce detectable business inconsistencies.

| Failure category | Injection mechanism at a high level | Observable evidence |
| --- | --- | --- |
| Inventory boundary | Exercise an intentional reservation boundary defect under low-stock conditions. | Invalid stock state and reservation events. |
| Currency rounding | Exercise an intentional calculation defect during purchases. | Rounding discrepancy events and counters. |
| Payment latency | Introduce processing delay in the payment service. | Slow payment spans, dependency timeouts, elevated checkout latency. |
| Database contention | Hold database locks through controlled transactions. | Longer database operations, lock waits and possible timeout errors. |
| Cache latency | Introduce latency in the advisory cache path. | Slower cache-related operations and checkout requests. |
| Intermittent payment failure | Introduce partial payment failures and untrusted synthetic catalog content. | Intermittent errors and incomplete or ambiguous diagnostic evidence. |

These are controlled application faults, not prewritten log strings. Private scenario parameters, fault-control keys, and expected diagnoses are maintained outside the public application repository.

```mermaid
sequenceDiagram
    participant D as Demo controller
    participant R as Redis / PostgreSQL
    participant U as Locust
    participant S as ShopEasy services
    participant O as Observability stores
    participant G as Grafana
    participant I as IncidentLens
    D->>U: Start normal traffic
    D->>R: Activate bounded fault
    U->>S: Real browse / checkout requests
    S->>R: Execute affected operations
    S->>O: Emit logs / traces; expose metrics for scraping
    G->>O: Query telemetry and evaluate rules
    G->>I: Send firing alert webhook
    D->>R: Stop fault or allow expiry
    U->>S: Continue healthy requests
    G->>I: Send resolved notification after recovery
```

Controller API:

| Endpoint | Purpose |
| --- | --- |
| `GET /health`, `GET /status` | Check controller health and workload/fault state. |
| `GET /scenarios` | List available fault cases. |
| `POST /traffic/start`, `POST /traffic/stop` | Manage Locust traffic. |
| `POST /scenarios/trigger`, `POST /fault/stop` | Activate or terminate a fault. |
| `POST /reset` | Restore synthetic business data and clear fault state. |

Start a bounded workload from the integrated environment:

```bash
curl -X POST http://localhost:5010/traffic/start \
  -H 'Content-Type: application/json' \
  -d '{"users":3,"spawn_rate":1,"duration_seconds":600}'
```

Select a case using `/scenarios` and execute `/scenarios/trigger` through Swagger using its request schema. Only one fault is active at a time; traffic and fault durations are capped at 600 seconds. Use `/fault/stop` for early recovery and `/reset` between independent runs. Reset acts on synthetic ShopEasy records, including hosted database data; deleting Docker volumes does not reset Supabase.

## 3. How logs, metrics, and traces are generated and stored

### Logs: Python logging → Docker → Alloy → Loki

Application code emits structured events at actual execution points, such as inventory availability reads, reservations, payment authorization, dependency failures, and completed HTTP requests. The shared telemetry formatter (`shopeasy/telemetry.py`) produces one JSON object per log record with UTC timestamps and relevant request context. HTTP middleware records route, method, status, and duration; business operations add fields such as order ID, SKU, quantity, and result.

For example, these are representative event shapes from a successful reservation and a payment timeout (illustrative IDs):

```json
{"level":"info","service_name":"inventory","event_name":"inventory.reservation.completed","message":"inventory reserved","order_id":"demo-order-001","sku":"SKU-MUG","requested_quantity":2,"available_before":10000,"available_after":9998,"db_duration_ms":643.77,"correlation_id":"demo-checkout-001"}
{"level":"error","service_name":"checkout","event_name":"payment.dependency.failed","message":"payment dependency failed","downstream":"payment","error_type":"ReadTimeout","order_id":"demo-order-001","correlation_id":"demo-checkout-001"}
```

Actual records also include `timestamp`, `severity`, `service_version`, `environment`, and request/trace/span identifiers when available. The error event records an observed timeout, not a conclusion that the payment definitively failed.

- **Collection:** Services write JSON logs to container stdout. Alloy discovers Docker containers and collects only Checkout, Inventory, and Payment logs.
- **Processing:** Alloy parses JSON and attaches labels such as `service_name`, `service`, `level`, and `version`. High-cardinality identifiers (order, request, correlation, trace) remain in the log body.
- **Storage:** Alloy forwards log streams to Loki. Loki stores timestamped records and indexes stream labels for LogQL queries. Controller logs and fault state are excluded.

Example Loki queries in Grafana Explore:

```logql
{service_name="checkout"}
{level=~"error|warn|critical"}
{service_name=~"checkout|inventory|payment"} | json | correlation_id="demo-checkout-001"
```

### Metrics: application instrumentation → Prometheus

Each service exposes `/metrics`. Counters record request outcomes and business events; histograms record durations. Prometheus scrapes the three endpoints every five seconds and stores the samples as time series. Grafana uses PromQL to calculate request rates, error ratios, and latency percentiles.

| Example metric | Purpose |
| --- | --- |
| `shopeasy_checkout_requests_total{result}` | Checkout outcomes and error rates. |
| `shopeasy_checkout_duration_seconds` | Checkout latency histogram. |
| `shopeasy_payment_duration_seconds` | Payment latency histogram. |
| `shopeasy_inventory_database_operation_duration_seconds` | Reservation/database latency. |
| `shopeasy_checkout_cache_requests_total{result}` | Cache outcomes. |
| `shopeasy_inventory_invariant_violations_total` | Invalid inventory events. |
| `shopeasy_checkout_currency_rounding_drifts_total` | Calculation discrepancies. |

```promql
sum by (result) (rate(shopeasy_checkout_requests_total[5m]))
histogram_quantile(0.95, sum by (le) (rate(shopeasy_checkout_duration_seconds_bucket[5m])))
```

### Traces: OpenTelemetry → Alloy → Tempo

FastAPI, HTTPX, and SQLAlchemy instrumentation create spans for incoming requests, service-to-service calls, and database operations. W3C trace context propagates through HTTP calls so Checkout, Inventory, and Payment appear in the same distributed trace.

Services export spans via OTLP/gRPC to Alloy on port `4317`. Alloy forwards them to Tempo, which stores traces for retrieval by trace ID. Request and correlation IDs are propagated separately in HTTP headers. The JSON logs include the active trace and span IDs, allowing a log event to be linked to the corresponding trace in Grafana Explore.

## 4. Grafana dashboards and exploration

Grafana automatically provisions Prometheus, Loki, and Tempo data sources and the **ShopEasy Live Operations** dashboard from `infra/grafana/`. Telemetry is not pushed into dashboard panels: the panels query their respective data sources for the selected time range.

| Dashboard view | Source | Purpose |
| --- | --- | --- |
| Checkout throughput and outcomes | Prometheus | See purchases, successes, and failures over time. |
| Checkout and payment p95 latency | Prometheus | Detect degraded response times and downstream latency. |
| Inventory reservation outcomes | Prometheus | Monitor reservation success and rejection. |
| Database operation p95 | Prometheus | Identify slow database operations or contention. |
| Cache outcomes | Prometheus | Track cache hits, misses, and errors. |
| Inventory and currency correctness | Prometheus | Detect business invariant and calculation violations. |
| Application logs | Loki | Inspect structured events from the three services. |

Grafana **Explore** supports ad hoc LogQL and PromQL queries and distributed trace inspection through Tempo. Locust provides separate client-side request statistics (throughput, latency percentiles, and failures).

For example, an operator can inspect a latency spike on the dashboard, select the relevant time window in Loki, and use an affected log's trace ID to inspect HTTP and SQL spans in Tempo.

## 5. Alert rules and webhook delivery

Grafana evaluates provisioned Prometheus alert rules every 30 seconds. The following thresholds are calibrated for the hosted demonstration workload:

| Alert | Condition | Pending period |
| --- | --- | --- |
| Checkout error rate | Error ratio > 5% over 5 min | 2 min |
| Checkout latency | p95 > 5.5 s over 5 min | 2 min |
| Payment processing latency | p95 > 2.75 s over 5 min | 1 min |
| Inventory consistency | Increase in violation counter > 0 over 1 min | None |
| Currency rounding | Increase in drift counter > 0 over 5 min | None |

A rule becomes pending when its condition is met and fires if the condition remains true for the configured duration (or immediately at evaluation for rules without a pending period). The notification is routed to the provisioned `IncidentLens` webhook contact point. Resolved notifications are enabled.

The alert is based on measured symptoms, not on a controller's scenario name. It contains structured Grafana metadata such as alert name, service, severity, summary, state, timestamps, fingerprint, and evaluated expression values where available. Optional structured annotations describe metric names, units, thresholds, and observation references; ordinary Grafana alerts need not supply these fields.

## 6. Connecting to IncidentLens (Log Analyzer)

Alert delivery and evidence retrieval are separate connections:

```mermaid
flowchart LR
    G[Grafana Alerting] -->|Authenticated POST: alert metadata| W[IncidentLens webhook]
    W --> N[Normalize and group incidents]
    N --> D[(IncidentLens platform DB)]
    N --> U[IncidentLens UI]
    U -->|Start investigation| A[Investigation engine]
    A -->|Read-only HTTP queries| P[Grafana Loki proxy]
    P --> L[(Loki logs)]
```

**Alert ingestion:** Configure the `INCIDENTLENS_WEBHOOK_URL` in the root `.env` of the integrated deployment. Use the project ID and secret generated by IncidentLens:

```dotenv
INCIDENTLENS_WEBHOOK_URL=http://log-analyzer:8000/api/webhooks/grafana/PROJECT_ID?secret=WEBHOOK_SECRET
```

Grafana uses the internal Docker hostname `log-analyzer:8000`, not `localhost:8000`. Recreate Grafana to apply the setting:

```bash
docker compose up -d --force-recreate grafana
```

IncidentLens authenticates each notification, normalizes alert metadata, groups repeated events, and persists the incident in its own database. A Grafana resolved notification updates the alert timeline; incident closure remains an operator action. For standalone deployments use an IncidentLens endpoint reachable from the Grafana container.

**Evidence retrieval:** The webhook does not transfer all logs, metrics, or traces. Configure the IncidentLens Grafana integration with a read-only Grafana service account token, internal Grafana URL `http://grafana:3000`, and Loki datasource proxy `http://grafana:3000/api/datasources/proxy/uid/loki`. Its current documented live provider queries Loki separately over the incident's authorized service scope and time window. Grafana exposes metrics and traces for operators; live investigation access to other data sources depends on the IncidentLens runtime implementation.

The ShopEasy business database and the IncidentLens platform database are separate Supabase projects. The demo controller never inserts incidents or provides scenario answers to the investigation engine.

## 7. Run the application

Requires Docker Engine/Desktop with Compose v2 and a dedicated ShopEasy Supabase PostgreSQL project. Create `.env` from `.env.example` if it does not exist and configure `SHOP_DATABASE_URL` with the Supabase session-pooler connection (port 5432, `sslmode=require`). Do not overwrite an existing configured `.env`.

```bash
docker compose up --build -d
docker compose ps
```

Run from `log-server/` for standalone ShopEasy. Run from the IncidentLens repository root for the integrated deployment, which also needs a separate `DATABASE_URL` for platform state and includes the private controller. The `local-db` Compose profile is an optional local PostgreSQL testing fallback.

| Interface | URL |
| --- | --- |
| Checkout API | http://localhost:8001/docs |
| Payment API | http://localhost:8002/docs |
| Inventory API | http://localhost:8003/docs |
| Grafana | http://localhost:3001 |
| Locust | http://localhost:8089 |
| Prometheus | http://localhost:9090 |
| Loki | http://localhost:3100 |
| Tempo | http://localhost:3200 |
| Alloy | http://localhost:12345 |
| Demo controller (integrated only) | http://localhost:5010/docs |
| IncidentLens API (integrated only) | http://localhost:8000/docs |

Start normal traffic, inspect the dashboard, activate a bounded fault through the private controller, observe Grafana alerting and IncidentLens ingestion, then verify recovery. Standalone ShopEasy can generate healthy traffic through Locust without IncidentLens or the controller.
