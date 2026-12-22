# ShopEasy (`log-server`)

ShopEasy is a single FastAPI monolith that simulates an e-commerce service (catalog, inventory, checkout, and mock payments) to emit real, correlated **metrics, logs, and traces** for IncidentLens.

## How It Works

ShopEasy runs as one process (`uvicorn shopeasy.checkout:app --port 8001`) backed by PostgreSQL (`shop-db`) and Redis (`redis`).

![ShopEasy architecture](../img/shopeasy-architecture.webp)


### Request Lifecycle (`POST /checkout`)

1. `RequestContextMiddleware` assigns/validates `X-Request-ID` and `X-Correlation-ID` and wraps every request in structured JSON logging (`service_name="shopeasy"`, `trace_id`, `span_id`, `request_id`, `correlation_id`).
2. Checks Redis key `shopeasy:active_fault` (set by `demo-controller`). If `checkout_exception` is active, raises a controlled `RuntimeError` before touching the DB.
3. Reads the SKU price from `inventory`, computes total with 8.75% tax, and creates a `pending` row in `orders` (with `SET LOCAL lock_timeout = '5s'`).
4. **In-process inventory reserve** (`inventory.reserve`): locks the order and reservation row, checks stock, inserts a durable row in `inventory_reservations`, and decrements `inventory.available`. On failure, marks the order `inventory_failed` and runs idempotent compensation (`inventory.release`).
5. **In-process mock payment** (`payment.authorize`): locks the order and reservation, inserts a `succeeded` row in `payments` (unique per `order_id`), marks the order `paid`, and marks the reservation `consumed`.
6. **Uncertain outcomes & reconciliation:** if payment raises an ambiguous error, `reconcile_payment_state()` checks the authoritative DB state and returns `202 awaiting_reconciliation` when still locked/unknown. A background daemon thread (`payment-reconciliation`) polls aged `reserved` rows every `SHOP_PAYMENT_RECONCILIATION_POLL_SECONDS` and settles or releases them after `SHOP_PAYMENT_RECONCILIATION_GRACE_SECONDS`.

### Database Schema (`shop-db`)

Created automatically on startup by `initialize_database()` under a PostgreSQL advisory lock:

| Table | Purpose |
| --- | --- |
| `inventory` | Product catalog (`sku`, `name`, `unit_price`, `available`, `description`) |
| `orders` | Order records and lifecycle status (`pending`, `paid`, `awaiting_reconciliation`, `inventory_failed`, `payment_failed`, `cancelled`) |
| `inventory_reservations` | One durable idempotent stock reservation per `order_id` (`reserved`, `consumed`, `released`) |
| `payments` | Mock payment records with unique constraint on `order_id` |

On startup, ShopEasy seeds three standard SKUs (`SKU-COFFEE`, `SKU-MUG`, `SKU-TEA`, `10000` units each). Disposable synthetic rows (`SYN-000001`… up to `SHOP_SYNTHETIC_PRODUCT_COUNT`, default `25000`) are seeded **only** when the database host is local (`shop-db`, `localhost`, or `127.0.0.1`).

## Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /health` | Verifies PostgreSQL (`SELECT 1`) and Redis (`PING`) connectivity |
| `GET /metrics` | Prometheus scrape endpoint |
| `POST /checkout` | Runs checkout (`{"sku": "SKU-COFFEE", "quantity": 1}` → `200`, `202`, `409`, `500`, or `503`) |
| `GET /products/{sku}` | Single-SKU lookup |
| `GET /products?query=...&limit=50` | Exact indexed lookup normally; broad `LIKE '%...%'` scan during `slow_query` |
| `POST /inventory/reserve` | Idempotent stock reservation for an order |
| `POST /inventory/release` | Idempotent stock release for an unpaid order |
| `POST /payments/charge` | Idempotent mock charge (no external provider) |

## Fault Injection (Redis Flags)

ShopEasy never exposes a fault-toggle endpoint itself. It reads the JSON value of Redis key `shopeasy:active_fault` managed by [`demo-controller`](../demo-controller/RUNBOOK.md):

| `demo-controller` scenario | Redis flag / mechanism | Behavior in ShopEasy |
| --- | --- | --- |
| `application_exception` | `checkout_exception` | Raises `RuntimeError` in `/checkout` before DB work (HTTP `500`) |
| `payment_latency` | `payment_slow` | Sleeps `SHOP_PAYMENT_DEGRADED_DELAY_SECONDS` (default `1.5s`) inside `payment.authorize` |
| `pool_exhaustion` | `pool_exhaustion` | Holds the checked-out DB connection for `1.2s` during `inventory.reserve` (pool size `5`, no overflow) |
| `slow_query` | `slow_query` | Switches `GET /products` to a `lower(name/description) LIKE '%...%'` scan |
| `lock_contention` | DB row lock in controller | Controller holds a Postgres lock on `SKU-COFFEE`; reservation waits hit `lock_timeout = '5s'` (SQLSTATE `55P03`) |

See [demo-controller/SCENARIOS.md](../demo-controller/SCENARIOS.md) for expected evidence per scenario.

## Telemetry Emitted

- **Metrics (Prometheus):** `shopeasy_checkout_requests_total`, `shopeasy_checkout_duration_seconds`, `shopeasy_checkout_database_operation_duration_seconds`, `shopeasy_checkout_payment_reconciliations_total`, `shopeasy_database_pool_checked_out`, `shopeasy_database_pool_size`, `shopeasy_inventory_lookups_total`, `shopeasy_inventory_invariant_violations_total`, `shopeasy_inventory_database_operation_duration_seconds`, `shopeasy_payment_charges_total`, `shopeasy_payment_duration_seconds`, and `shopeasy_checkout_build_info`.
- **Logs (Alloy → Loki):** JSON lines on stdout including `timestamp`, `level`, `service_name`, `trace_id`, `span_id`, `request_id`, `correlation_id`, `event_name`, and safe operational fields (`order_id`, `payment_id`, `sku`, `db_duration_ms`, `error_type`, `error_code`, etc.).
- **Traces (OTLP → Alloy → Tempo):** FastAPI and SQLAlchemy auto-instrumentation plus manual spans `checkout.process`, `inventory.reserve`, `payment.authorize`, and `inventory.search_products`. Disable in isolated tools/tests with `OTEL_SDK_DISABLED=true` or `OTEL_TRACES_EXPORTER=none`.

## Running & Key Configuration

From the repository root:

```sh
docker compose up --build -d
curl -fsS http://localhost:8001/health
```

| Env Var | Default | Purpose |
| --- | --- | --- |
| `SHOP_DATABASE_URL` | `postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy` | PostgreSQL DSN |
| `SHOP_DB_POOL_SIZE` | `5` | SQLAlchemy pool size (`max_overflow=0`) |
| `SHOP_DB_POOL_TIMEOUT_SECONDS` | `2` | Connection checkout timeout |
| `SHOP_DATABASE_CONNECT_TIMEOUT_SECONDS` | `2` | DB connect timeout |
| `SHOP_SYNTHETIC_PRODUCT_COUNT` | `25000` | Disposable catalog rows seeded on local DB hosts only |
| `SHOP_PAYMENT_DEGRADED_DELAY_SECONDS` | `1.5` | Delay added during `payment_slow` (max `3.0s`) |
| `SHOP_PAYMENT_RECONCILIATION_GRACE_SECONDS` | `45` | Age before ambiguous reservations are cancelled |
| `SHOP_PAYMENT_RECONCILIATION_POLL_SECONDS` | `2` | Background reconciliation poll interval |
| `REDIS_URL` | `redis://redis:6379/0` | Redis URL for `shopeasy:active_fault` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://alloy:4317` | OTLP gRPC collector endpoint |
| `LOG_LEVEL` | `INFO` | Application log level |
| `APP_VERSION` / `ENVIRONMENT` | `1.0.0` / `demo` | Metadata attached to logs, traces, and metrics |

## Repository Layout

```text
log-server/
├── shopeasy/
│   ├── checkout.py     # FastAPI app, /checkout, /health, /metrics, reconciler
│   ├── inventory.py    # /products, /inventory/reserve, /inventory/release
│   ├── payment.py      # /payments/charge (in-process mock)
│   ├── common.py       # DB engine, Redis, JSON logging, middleware, seeding
│   ├── models.py       # SQLAlchemy ORM models
│   └── telemetry.py    # OpenTelemetry setup
├── locust/locustfile.py # Synthetic customer workload (weighted 5:1:1)
├── infra/              # Prometheus, Loki/Alloy, Tempo, Grafana, Caddy gateway configs
└── tests/              # Business logic, payment consistency, contract & telemetry tests
```

Run the test suite from `log-server/`:

```sh
pytest -q tests
```

For full local setup, Cloudflare Tunnel wiring, and fault-injection workflows, see the root [README](../README.md) and [demo-controller/RUNBOOK.md](../demo-controller/RUNBOOK.md).
