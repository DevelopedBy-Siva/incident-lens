# Current Project Overview

See the root [README](README.md) for the current IncidentLens and ShopEasy architecture, evaluation separation, integration setup, and local commands.

## Repository boundaries

- `log-analyzer/` and `log-analyzer-frontend/` implement IncidentLens.
- `log-server/` is now the ShopEasy application source. It is intended to be copied/published as a dedicated application repository for GitHub MCP.
- `demo-controller/` contains local-only fault orchestration and ground-truth scenario notes. Keep it out of the ShopEasy repository and inaccessible to the investigation agent.
- `log-analyzer/fixtures/evaluations/` remains the isolated offline evaluation dataset.

## Live data flow

Locust drives checkout requests through checkout, inventory, payment, and the ShopEasy PostgreSQL database. Services emit structured logs, Prometheus metrics, and OpenTelemetry spans. Grafana Alloy exports traces to Tempo and container logs to Loki; Prometheus scrapes service metrics; Grafana provisions dashboards and alert webhook delivery to IncidentLens. The ShopEasy PostgreSQL database has its own service/project and credentials, separate from IncidentLens's platform database.

The user-facing IncidentLens Scenarios page continues to run fixture replay for offline evaluation. Live ShopEasy incidents arrive from configured Grafana alerts and are investigated through Grafana MCP, restricted read-only Supabase MCP, and GitHub MCP.
