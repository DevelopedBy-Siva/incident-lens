import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient


ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("incidentlens_log_server", ROOT / "log-server" / "server.py")
server = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = server
spec.loader.exec_module(server)


def test_expected_endpoints_and_no_ground_truth_in_scenarios():
    paths = set(server.app.openapi()["paths"])
    assert {
        "/health",
        "/scenarios",
        "/runs",
        "/runs/{run_id}",
        "/runs/{run_id}/advance",
        "/runs/{run_id}/reset",
        "/runs/{run_id}/tools/search_logs",
        "/runs/{run_id}/tools/get_metrics",
        "/runs/{run_id}/tools/query_metrics",
        "/runs/{run_id}/tools/get_deployments",
        "/runs/{run_id}/tools/get_traces",
        "/runs/{run_id}/tools/get_connection_stats",
        "/runs/{run_id}/tools/get_lock_waits",
        "/runs/{run_id}/tools/get_slow_queries",
        "/runs/{run_id}/ship-grafana",
        "/api/start",
        "/api/stop",
    }.issubset(paths)

    client = TestClient(server.app)
    health_res = client.get("/health")
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "healthy"
    assert health_res.json()["observability_provider"] == "grafana"
    assert health_res.json()["scenarios_available"] >= 18

    sc_res = client.get("/scenarios")
    assert sc_res.status_code == 200
    payload_text = json.dumps(sc_res.json()).lower()
    assert "actual_underlying_cause" not in payload_text
    assert "acceptable_diagnoses" not in payload_text

    # Path traversal rejected
    assert client.post("/runs", json={"scenario_id": "../evaluations/ecom-inc-01"}).status_code == 422


def test_reproducible_runs_isolation_advance_reset_and_tools():
    client = TestClient(server.app)

    # 1. Incremental replay starts bounded and advances deterministically
    res = client.post(
        "/runs",
        json={"scenario_id": "ecom-inc-01", "seed": 7, "replay_immediately": False, "step_size": 3},
    )
    assert res.status_code == 201
    run_a = res.json()
    run_a_id = run_a["run_id"]
    assert run_a["released_records"] == 3
    assert run_a["total_records"] > 3
    assert run_a["incident"]["metadata"]["log_server_run_id"] == run_a_id

    adv = client.post(f"/runs/{run_a_id}/advance", json={"steps": 2}).json()
    assert adv["released_records"] == 9

    reset = client.post(f"/runs/{run_a_id}/reset").json()
    assert reset["released_records"] == 3
    assert reset["status"] == "stopped"

    # 2. Full deterministic replay in a separate isolated run
    res_b = client.post("/runs", json={"scenario_id": "ecom-inc-08", "replay_immediately": True})
    assert res_b.status_code == 201
    run_b_id = res_b.json()["run_id"]
    day = res_b.json()["incident"]["first_seen"][:10]
    assert run_a_id != run_b_id

    window = {"start": f"{day}T00:00:00Z", "end": f"{day}T23:59:59Z"}
    # Allowed log search works
    logs_res = client.post(
        f"/runs/{run_b_id}/tools/search_logs",
        json={"service": "checkout-service", "time_range": window, "query": "ConnectionAcquireTimeout"},
    )
    assert logs_res.status_code == 200
    logs_body = logs_res.json()
    assert logs_body["status"] == "ok"
    assert logs_body["count"] >= 1
    assert logs_body["records"][0]["source_type"] == "log"

    # Tool failure in ecom-inc-08 (get_traces failing_tools) surfaces execution_failure cleanly
    traces_res = client.post(
        f"/runs/{run_b_id}/tools/get_traces",
        json={"service": "checkout-service", "time_range": window},
    )
    assert traces_res.status_code == 200
    assert traces_res.json()["status"] == "execution_failure"

    # Out-of-scope service rejected as invalid_query
    bad_scope = client.post(
        f"/runs/{run_b_id}/tools/search_logs",
        json={"service": "secret-service", "time_range": window, "query": "ERROR"},
    )
    assert bad_scope.json()["status"] == "invalid_query"

    # Supabase controlled testbed diagnostic tools work cleanly
    conn_res = client.post(
        f"/runs/{run_b_id}/tools/get_connection_stats",
        json={"service": "database", "cluster": "orders-primary"},
    )
    assert conn_res.status_code == 200
    assert conn_res.json()["status"] == "ok"

    # Clean delete removes run without affecting run_a
    assert client.delete(f"/runs/{run_b_id}").json()["deleted"] is True
    assert client.get(f"/runs/{run_b_id}").status_code == 404
    assert client.get(f"/runs/{run_a_id}").status_code == 200
    assert client.delete(f"/runs/{run_a_id}").json()["deleted"] is True


def test_grafana_loki_payload_preserves_service_and_level():
    captured = {}

    def handler(request):
        captured["request"] = request
        return httpx.Response(204, request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await server.push_to_grafana_loki(
                ["ERROR [payments-api] checkout failed"],
                server.GrafanaLokiConfig("https://logs.grafana.internal", "checkout", token="tok-1"),
                client=client,
            )

    assert asyncio.run(run()) is True
    body = json.loads(captured["request"].content)
    stream = body["streams"][0]
    assert stream["stream"]["service_name"] == "checkout"
    assert stream["stream"]["incidentlens_service"] == "payments-api"
    assert stream["stream"]["level"] == "error"
    assert stream["values"][0][1] == "ERROR [payments-api] checkout failed"


def test_replay_sends_each_line_in_order():
    async def run():
        with TemporaryDirectory() as directory:
            data = Path(directory) / "data.log"
            data.write_text("WARN first\nERROR second\n", encoding="utf-8")
            streamer = server.LogStreamer()
            with patch.object(server, "DATA_LOG_PATH", data), patch.object(server, "push_to_grafana_loki", new=AsyncMock(return_value=True)) as ship:
                await streamer.start(server.GrafanaLokiConfig("https://logs.grafana.internal", "checkout"), 10, 0.01)
                await streamer.task
            return streamer, ship

    streamer, ship = asyncio.run(run())
    assert streamer.stats == {"loaded": 2, "shipped": 2, "failed": 0}
    assert [call.args[0] for call in ship.await_args_list] == [["WARN first"], ["ERROR second"]]


def test_replay_keeps_stacktrace_and_derives_service_from_event():
    records = server._records([
        "2026-09-22T14:00:00Z ERROR [checkout] task failed",
        "Traceback (most recent call last):",
        "  File '/app/task.py', line 1",
        "KeyError: 'order_id'",
        "2026-09-22T14:00:01Z ERROR k8s event Pod checkout-abc container checkout OOMKilled",
    ])

    assert len(records) == 2
    assert "KeyError" in records[0]
    assert server._service(records[0], "project") == "checkout"
    assert server._service(records[1], "project") == "checkout"
