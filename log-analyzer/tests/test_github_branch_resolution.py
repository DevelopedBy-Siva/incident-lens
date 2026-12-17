from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.serving import tools as investigation_tools
from app.serving.mcp_guardrails import ToolAuthorizationContext
from app.serving.tools import build_investigation_tools


REPO = "DevelopedBy-Siva/incident-lens"
PATH = "log-server/shopeasy/checkout.py"
SHA_A = "a" * 40
SHA_B = "b" * 40


def _setup(monkeypatch, *, head_shas=None, list_status="success", enable_list=True, resource_sha=None):
    with investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE_LOCK:
        investigation_tools._GITHUB_BRANCH_RESOLUTION_CACHE.clear()
    supplied_heads = list(head_shas or [SHA_A])
    head_responses = supplied_heads if supplied_heads and isinstance(supplied_heads[0], (list, tuple)) else [[sha] for sha in supplied_heads]
    calls = []
    file_schema = {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}, "path": {"type": "string"}, "ref": {"type": "string"}, "sha": {"type": "string"}}, "required": ["owner", "repo"]}
    commits_schema = {"type": "object", "properties": {"owner": {"type": "string"}, "repo": {"type": "string"}, "sha": {"type": "string"}, "page": {"type": "integer"}, "perPage": {"type": "integer"}, "path": {"type": "string"}, "author": {"type": "string"}, "since": {"type": "string"}, "until": {"type": "string"}}, "required": ["owner", "repo"]}
    tools = [
        {"name": "get_file_contents", "available": True, "inputSchema": file_schema},
        {"name": "list_commits", "available": True, "inputSchema": commits_schema},
    ]
    if not enable_list:
        tools = tools[:1]
    config = {
        "server_url": "https://api.githubcopilot.com/mcp/readonly",
        "repository_owner": "DevelopedBy-Siva", "repository_name": "incident-lens",
        "authorized_ref": "v2", "authorized_refs": ["v2"],
        "source_directories": ["log-server/shopeasy"],
        "tools": tools, "server_tool_names": [t["name"] for t in tools],
        "authorized_mcp_tools": [t["name"] for t in tools],
    }
    integration = SimpleNamespace(id="gh-integration", project_id="proj-1", integration_type="github_mcp", enabled=True, config_json=config)
    auth = ToolAuthorizationContext.from_project_integrations(project_id="proj-1", integrations=[integration], strict_mcp_intersection=True)

    def fake_execute(_runtime, *, tool_name, capability_name, arguments, **kwargs):
        calls.append({"tool_name": tool_name, "capability_name": capability_name, "arguments": dict(arguments), "authorization_arguments": dict(kwargs.get("authorization_arguments") or {})})
        activity = {"result_status": list_status if capability_name == "list_commits" else "success", "remote_tool_name": tool_name, "transport": "MCP", "arguments": dict(arguments)}
        if capability_name == "list_commits":
            index = sum(call["capability_name"] == "list_commits" for call in calls) - 1
            heads = head_responses[min(index, len(head_responses) - 1)] if head_responses else []
            sha_rows = [{"sha": sha, "commit": {"committer": {"date": "2026-12-16T00:00:00Z"}}} for sha in heads]
            return {"activity": activity, "result": {"structured_content": sha_rows, "truncated": False, "is_error": False}}
        if capability_name == "get_file_contents" and arguments.get("path") == "log-server/shopeasy":
            return {"activity": activity, "result": {"structured_content": [{"path": PATH, "name": "checkout.py", "type": "file"}], "truncated": False, "is_error": False}}
        if capability_name == "get_file_contents":
            sha = resource_sha or arguments.get("sha")
            uri = f"repo://DevelopedBy-Siva/incident-lens/sha/{sha}/contents/{PATH}"
            return {"activity": activity, "result": {"structured_content": "successfully downloaded text file", "text_content": ["successfully downloaded text file"], "resource_content": [{"type": "resource", "resource": {"uri": uri, "mimeType": "text/plain; charset=utf-8", "text": "def checkout():\n    return True\n"}}], "truncated": False, "is_error": False}}
        raise AssertionError(f"unexpected remote call: {capability_name} {arguments}")

    monkeypatch.setattr(investigation_tools, "execute_authorized_integration_tool", fake_execute)
    scenario = SimpleNamespace(scenario_id="test", allowed_services=(), is_source_unavailable=lambda _s: True)
    runtime = object()
    def make(investigation_id="inv-1"):
        return {tool.name: tool for tool in build_investigation_tools(scenario, investigation_id=investigation_id, auth_context=auth, mcp_runtime=runtime, mcp_integrations=[integration])}
    return make, calls, auth


def test_branch_resolution_pins_listing_and_file_read_and_emits_immutable_evidence(monkeypatch):
    make, calls, _ = _setup(monkeypatch)
    result = make()["get_file_contents"].invoke({"path": PATH, "ref": "v2", "start_line": 1})
    output = result["output"]
    assert result["status"] == "ok"
    assert len(calls) == 3
    resolution = calls[0]
    assert resolution["tool_name"] == "list_commits"
    assert resolution["arguments"] == {"owner": "DevelopedBy-Siva", "repo": "incident-lens", "sha": "v2", "perPage": 1, "page": 1}
    assert set(resolution["arguments"]) == {"owner", "repo", "sha", "perPage", "page"}
    assert calls[1]["arguments"]["sha"] == SHA_A and calls[1]["arguments"]["path"] == "log-server/shopeasy"
    assert calls[2]["arguments"]["sha"] == SHA_A and calls[2]["arguments"]["path"] == PATH
    record = output["records"][0]
    assert record["content"] == "1: def checkout():\n2:     return True"
    assert record["metadata"]["commit_sha"] == SHA_A
    assert record["metadata"]["permalink"] == f"https://github.com/{REPO}/blob/{SHA_A}/{PATH}"
    assert record["metadata"]["branch_resolution_provenance"] == "authorized list_commits MCP page=1 perPage=1"
    assert record["metadata"]["branch_resolution_remote_call_count"] == 1
    assert output["activity"]["branch_resolution"]["provenance"] == "authorized list_commits MCP page=1 perPage=1"
    assert output["activity"]["branch_resolution"]["remote_call_count"] == 1


def test_model_supplied_sha_is_ignored_and_same_investigation_pins_first_head(monkeypatch):
    make, calls, _ = _setup(monkeypatch, head_shas=[SHA_A, SHA_B])
    tools = make()
    first = tools["get_file_contents"].invoke({"path": PATH, "ref": "v2", "sha": SHA_B})
    second = tools["get_file_contents"].invoke({"path": PATH, "ref": "v2"})
    assert first["status"] == second["status"] == "ok", (first, second)
    assert [c["arguments"]["sha"] for c in calls if c["capability_name"] == "get_file_contents"] == [SHA_A, SHA_A, SHA_A, SHA_A]
    assert sum(c["capability_name"] == "list_commits" for c in calls) == 1
    assert second["output"]["activity"]["branch_resolution"]["cache_hit"] is True
    assert second["output"]["records"][0]["metadata"]["branch_resolution_remote_call_count"] == 0
    rebuilt_same_investigation = make("inv-1")["get_file_contents"].invoke({"path": PATH, "ref": "v2"})
    assert rebuilt_same_investigation["output"]["records"][0]["metadata"]["commit_sha"] == SHA_A
    assert sum(c["capability_name"] == "list_commits" for c in calls) == 1
    # A new investigation gets a fresh branch resolution and sees the moved head.
    another = make("inv-2")["get_file_contents"].invoke({"path": PATH, "ref": "v2"})
    assert another["output"]["records"][0]["metadata"]["commit_sha"] == SHA_B
    assert sum(c["capability_name"] == "list_commits" for c in calls) == 2


@pytest.mark.parametrize(("heads", "status"), [([[SHA_A, SHA_B]], "success"), ([[]], "success"), (["not-a-full-sha"], "success"), ([SHA_A], "unauthorized_request")])
def test_branch_resolution_fails_closed_for_ambiguous_empty_or_unauthorized_results(monkeypatch, heads, status):
    make, calls, _ = _setup(monkeypatch, head_shas=heads, list_status=status)
    result = make()["get_file_contents"].invoke({"path": PATH, "ref": "v2"})
    assert result["status"] == "execution_failure", result
    assert result["error"] == "branch_head_resolution_failed"
    assert len(calls) == 1
    assert calls[0]["capability_name"] == "list_commits"


def test_branch_resolution_fails_closed_when_list_commits_is_unavailable(monkeypatch):
    make, calls, _ = _setup(monkeypatch, enable_list=False)
    result = make()["get_file_contents"].invoke({"path": PATH, "ref": "v2"})
    assert result["status"] == "execution_failure"
    assert result["error"] == "branch_head_resolution_failed"
    assert result["output"]["branch_resolution"]["remote_call_count"] == 0
    assert calls == []


def test_branch_resolution_sha_must_match_immutable_resource_uri(monkeypatch):
    make, calls, _ = _setup(monkeypatch, resource_sha=SHA_B)
    result = make()["get_file_contents"].invoke({"path": PATH, "ref": "v2"})
    assert result["status"] == "empty"
    assert result["output"]["activity"]["normalization"]["empty_reason"] == "resource_ref_mismatch"
    assert result["output"]["activity"]["branch_resolution"]["sha"] == SHA_A
    assert calls[1]["arguments"]["sha"] == calls[2]["arguments"]["sha"] == SHA_A

