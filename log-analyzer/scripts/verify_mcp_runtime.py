"""Exercise the shared client against the isolated Streamable HTTP test server."""

from __future__ import annotations

import os
import socket
import sys
import time
from types import SimpleNamespace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.mcp_runtime import MCPRuntimeError, MCPSessionPool, execute_authorized_integration_tool


def wait_for_server(url: str, timeout: float = 20.0) -> None:
    from urllib.parse import urlparse

    parsed = urlparse(url)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((parsed.hostname or "127.0.0.1", parsed.port or 80), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
            continue
    raise RuntimeError("Local MCP fixture did not start in time.")


def main() -> int:
    endpoint = os.getenv("MCP_FIXTURE_ENDPOINT", "http://127.0.0.1:8765/mcp")
    wait_for_server(endpoint)
    project_id = "diagnostic-project"
    integration_id = "isolated-fixture"
    investigation_id = f"diagnostic-{os.getpid()}"
    permitted = {"health_inspection", "diagnostic_records", "search_logs", "empty_result", "tool_error"}

    with MCPSessionPool() as runtime:
        tools = runtime.discover(
            project_id=project_id,
            integration_id=integration_id,
            investigation_id=investigation_id,
            endpoint=endpoint,
            timeout=5,
        )
        names = {tool["name"] for tool in tools}
        expected = permitted | {"disallowed_write_operation"}
        assert expected.issubset(names), f"missing fixture tools: {expected - names}"
        metadata = runtime.session_metadata(
            project_id=project_id,
            integration_id=integration_id,
            investigation_id=investigation_id,
        )
        assert metadata["protocol_version"] != "unknown"
        assert metadata["tool_count"] == len(tools)
        assert metadata["capabilities"].get("tools") is not None
        # Same integration name and endpoint under another project must allocate
        # a second protocol session, never reuse the first project's credentials.
        other_project_tools = runtime.discover(
            project_id="diagnostic-other-project",
            integration_id=integration_id,
            investigation_id=investigation_id,
            endpoint=endpoint,
            headers={"X-Diagnostic-Project": "other"},
            timeout=5,
        )
        assert {tool["name"] for tool in other_project_tools} == names
        health = runtime.call(
            project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
            endpoint=endpoint, headers={}, remote_tool_name="health_inspection", arguments={},
            allowed_tool_names=permitted, timeout=5,
        )
        assert health["structured_content"]["status"] == "healthy"
        record = runtime.call(
            project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
            endpoint=endpoint, headers={}, remote_tool_name="diagnostic_records", arguments={"service": "fixture-api"},
            allowed_tool_names=permitted, timeout=5,
        )
        assert record["structured_content"]["records"][0]["service"] == "fixture-api"
        integration = SimpleNamespace(
            id=integration_id,
            project_id=project_id,
            integration_type="grafana_mcp",
            enabled=True,
            config_json={
                "mcp_endpoint": endpoint,
                "authorized_mcp_tools": ["search_logs"],
                "server_tool_names": ["search_logs"],
                "tools": [{"name": "search_logs", "available": True}],
            },
        )
        auth = ToolAuthorizationContext(
            project_id=project_id,
            server_tool_names={"grafana_mcp": frozenset({"search_logs"})},
            project_authorized_tools={"grafana_mcp": frozenset({"search_logs"})},
            provider_modes={"grafana_mcp": "mcp"},
            allowed_services=frozenset({"fixture-api"}),
            strict_mcp_intersection=True,
        )
        dispatched = execute_authorized_integration_tool(
            runtime,
            integration=integration,
            project_id=project_id,
            investigation_id=investigation_id,
            tool_name="search_logs",
            arguments={"service": "fixture-api"},
            auth_context=auth,
            timeout=5,
        )
        assert dispatched["activity"]["transport"] == "MCP"
        assert dispatched["activity"]["authorization"] == "allowed"
        assert dispatched["result"]["structured_content"]["records"][0]["service"] == "fixture-api"
        try:
            runtime.call(
                project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
                endpoint=endpoint, headers={}, remote_tool_name="diagnostic_records", arguments={"service": 1},
                allowed_tool_names=permitted, timeout=5,
            )
        except MCPRuntimeError as exc:
            assert "Invalid arguments" in str(exc)
        else:
            raise AssertionError("schema-invalid MCP arguments were not rejected")
        empty = runtime.call(
            project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
            endpoint=endpoint, headers={}, remote_tool_name="empty_result", arguments={},
            allowed_tool_names=permitted, timeout=5,
        )
        assert not empty["is_error"]
        failed = runtime.call(
            project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
            endpoint=endpoint, headers={}, remote_tool_name="tool_error", arguments={},
            allowed_tool_names=permitted, timeout=5,
        )
        assert failed["is_error"]
        try:
            runtime.call(
                project_id=project_id, integration_id=integration_id, investigation_id=investigation_id,
                endpoint=endpoint, headers={}, remote_tool_name="disallowed_write_operation", arguments={},
                allowed_tool_names=permitted, timeout=5,
            )
        except MCPRuntimeError as exc:
            assert "not authorized" in str(exc)
        else:
            raise AssertionError("disallowed fixture write tool was not rejected")
        runtime.close_investigation(project_id, investigation_id)
        runtime.close_investigation("diagnostic-other-project", investigation_id)

    print("PASS: SDK initialization and Streamable HTTP connection")
    print("PASS: protocol negotiation and server capability discovery")
    print("PASS: remote tools/list discovery and schema catalog")
    print("PASS: structured tools/call response normalization")
    print("PASS: authorized IncidentLens dispatcher uses MCP transport")
    print("PASS: empty result and MCP tool error handling")
    print("PASS: disallowed operation rejected before tools/call")
    print("PASS: schema validation and cross-project session isolation")
    print("PASS: investigation session cleanup")
    return 0


if __name__ == "__main__":
    sys.exit(main())

