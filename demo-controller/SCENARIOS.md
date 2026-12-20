# ShopEasy live scenario references

This operator-only file contains intended causes and expected evidence. It and the controller's fault state are not exposed to the investigator. The five scenarios run against the local synthetic ShopEasy database, emit real logs, metrics and traces, and are separate from the fixture benchmark.

## Scenarios

### `lock_contention`

- **Cause:** The controller holds a PostgreSQL row lock on `SKU-COFFEE` in one transaction. Inventory reservation writes for that SKU wait behind it; no payment operation runs until reservation returns.
- **Evidence:** Checkout and inventory database spans, lock errors or increased reservation duration, checkout logs and request outcomes, plus a read-only database lock query where the configured Supabase MCP server exposes one.
- **Expected report:** Identify the row lock as the proximate cause, cite the observed query/lock evidence, and distinguish blocked reservation work from payment processing.
- **Recovery:** `/fault/stop` releases the transaction. The lock worker also rolls back when its bounded TTL expires.

### `slow_query`

- **Cause:** A catalog request scans the local seeded catalog with `lower(name/description) LIKE '%coffee beans%'`. Healthy lookups use exact indexed predicates; the fault path is a real broad scan and contains no artificial sleep.
- **Evidence:** Product search database duration and SQL span, search request logs, and query statistics if available.
- **Expected report:** State only the observed broad scan and measured latency. Do not claim an absent index unless database evidence actually proves it.
- **Recovery:** TTL expiry or `/fault/stop` restores exact indexed lookup behavior.

### `pool_exhaustion`

- **Cause:** Each active inventory reservation briefly holds a ShopEasy application DB connection. The pool is bounded to five connections with no overflow; concurrent load can queue for a connection or time out.
- **Evidence:** `shopeasy_database_pool_checked_out`, database and reservation span latency, checkout outcomes, and PostgreSQL sessions.
- **Expected report:** Attribute only measured connection pressure, waits or timeouts. A checked-out connection gauge alone does not prove that PostgreSQL itself is exhausted.
- **Recovery:** Requests release their connections after the bounded hold; stopping the fault prevents new holds.

### `application_exception`

- **Cause:** A local fault flag raises a controlled `RuntimeError` before checkout database work.
- **Evidence:** Checkout HTTP 500 rate and the logged exception type/route. There should be no matching inventory reservation or payment operation for that failed request.
- **Expected report:** Identify the application exception as the immediate failure and cite its error evidence. No underlying external dependency is implicated.
- **Recovery:** TTL expiry or `/fault/stop` clears the fault; subsequent checkout requests proceed normally.

### `payment_latency`

- **Cause:** The in-process mock payment operation waits for a bounded interval. No external payment provider is called.
- **Evidence:** Payment and checkout latency histograms, `payment.authorize` trace span, payment logs and successful order state.
- **Expected report:** Locate the added delay inside the mock payment span and describe the observed outcome. Do not infer an issuer or network cause.
- **Recovery:** TTL expiry or `/fault/stop` removes the delay. Successful transactions continue to use the existing idempotent payment and inventory reconciliation path.

## Shared operator procedure

Start healthy traffic, capture a baseline, trigger one scenario, collect live MCP evidence, and then stop the fault and confirm recovery. The controller's `202` response means only that the switch activated; it is not a scenario pass. See [RUNBOOK.md](RUNBOOK.md) for exact commands and observations to record.
