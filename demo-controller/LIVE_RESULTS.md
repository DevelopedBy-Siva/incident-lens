# Live ShopEasy verification

Recorded on 2026-12-20 UTC against the local Compose ShopEasy monolith and Grafana MCP. These five live runs are separate from the CSV replay benchmark. All five used the real Grafana MCP. The configured Supabase MCP was also called on applicable runs, but it points to remote project `mfqpriautbfahioouqqn`, not the local ShopEasy database; its returned rows were excluded from local root-cause claims.

## Measured incidents

| Incident | Investigation | Live observation and conclusion | Cost |
| --- | --- | --- | --- |
| Inventory lock contention | `inv-b70f9044675f` — completed, Likely, confidence 0.72 | Grafana returned `55P03` reservation errors and multi-second database spans. Report identified transient PostgreSQL lock contention on inventory reservation `SELECT ... FOR UPDATE`; initiating trigger remains unconfirmed. | 48.4 s; 15 tool calls; 4 model calls; 31 evidence records |
| Slow product search | `inv-b40f8bc6c8a8` — completed, Likely, confidence 0.65 | Product-search p95 reached 1.675 s. A matching log and DB span showed a 1,708 ms `bounded_catalog_scan`. Report named the scan as the best-supported mechanism and left its initiating trigger unconfirmed; no missing-index claim was made. | 58.0 s; 12 tool calls; 5 model calls; 45 evidence records |
| Pool pressure | `inv-17a6f01eaa2a` — completed, Likely, confidence 0.65 | Grafana showed checkout p95 peaking at 6.672 s, checkout wait/failure logs, and `TimeoutError`/`55P03`/`OperationalError` evidence. Report identified connection-pool exhaustion as the likely failure mechanism, with the initiating trigger unconfirmed. | 46.2 s; 14 tool calls; 4 model calls; 58 evidence records |
| Checkout exception | `inv-705e99d017d1` — completed, Likely, confidence 0.72 | Grafana returned checkout HTTP 500 `RuntimeError` logs and errored traces. Report states the checkout failure mechanism and leaves the initiating trigger unknown. | 57.4 s; 15 tool calls; 5 model calls; 21 evidence records |
| Payment latency | `inv-bb5f8eddf1d3` — completed, Inconclusive, confidence 0.50 | Grafana payment p95 reached 4.77 s, with payment processing logs and traces. Transactions completed normally; the evidence established latency but no failure mechanism, so the report abstained. | 42.5 s; 6 tool calls; 5 model calls; 27 evidence records |

Evidence-record counts are the total normalized records returned, not counts of cited or relevant records. The pool and payment runs included remote Supabase schemas/rows that do not describe the local ShopEasy database; those records do not support the conclusions above. Grafana evidence supports the live observations and conclusions.

## Baseline and recovery

At `2026-12-20T02:26:39Z`, six Locust users completed 119 requests with zero failures. Observed p95s were 18 ms for product search, 15 ms for product detail, and 39 ms for checkout. After the final live run, the controller reset completed at `2026-12-20T05:16:16Z`; no fault remained active, the local database and Redis were connected, and Locust was stopped with zero users.

The final slow-query run includes explicit `query_mode=bounded_catalog_scan` telemetry. The final payment retry used 6 tools; the earlier payment attempt that exhausted the 15-call budget was excluded from the incident result table. Earlier broad-window catalog attempts that overlapped lock evidence were also excluded.

## Integration limitation

Grafana MCP discovery and live retrieval succeeded for Loki, Prometheus, and Tempo. Supabase MCP was reachable and executed read-only diagnostics, but its configured project is unrelated to the local demo database. Live Supabase diagnostics against ShopEasy's local PostgreSQL database therefore remain unverified. LangSmith tracing and experiment upload are reported separately in `log-analyzer/evals/RESULTS.md`.
