# ShopEasy

ShopEasy is one FastAPI process for catalog, inventory, checkout and mock payments. The root Compose file starts it with a separate PostgreSQL database, Redis-backed local demo controls, Locust traffic and the Grafana telemetry stack.

Start and verify the full local demo from the repository root:

```sh
docker compose up --build -d
curl -fsS http://localhost:8001/health
```

The five bounded faults and their evidence checks are documented in the [demo scenarios](../demo-controller/SCENARIOS.md) and [operator runbook](../demo-controller/RUNBOOK.md). Use the root [project README](../README.md) for stack configuration and IncidentLens instructions.
