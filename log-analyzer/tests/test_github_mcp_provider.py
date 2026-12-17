from types import SimpleNamespace

import pytest
import base64

from app.serving.github_mcp_provider import (
    GitHubMCPMappingError,
    build_github_remote_arguments,
    normalize_github_response,
    is_regular_file_in_directory_response,
    select_github_remote_tool,
)
from app.serving.mcp_runtime import MCPRuntimeError, build_auth_headers, endpoint_for_integration
from app.serving.mcp_runtime import validate_github_mcp_endpoint
from app.serving.mcp_runtime import normalize_mcp_result
from mcp.types import EmbeddedResource, TextContent, TextResourceContents


CFG = {
    "repository_owner": "acme",
    "repository_name": "shop",
    "authorized_ref": "main",
    "authorized_refs": ["main", "release/2026.12"],
    "source_directories": ["app"],
}


def test_endpoint_and_readonly_are_enforced_server_side(monkeypatch):
    import socket
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(None, None, None, None, ("140.82.112.5", 443))])
    row = SimpleNamespace(integration_type="github_mcp", config_json={"server_url": "https://api.githubcopilot.com/mcp/x/repos/readonly"})
    assert endpoint_for_integration(row).endswith("/readonly")
    assert validate_github_mcp_endpoint("https://api.githubcopilot.com/mcp/x/all/readonly")
    assert build_auth_headers({"auth_token": "secret", "auth_headers": {"X-MCP-Readonly": "false"}}, "github_mcp")["X-MCP-Readonly"] == "true"
    row.config_json["server_url"] = "https://evil.example/mcp"
    with pytest.raises(MCPRuntimeError):
        endpoint_for_integration(row)


def test_search_builds_scope_and_rejects_qualifier_injection():
    schema = {"properties": {"owner": {}, "repo": {}, "query": {"type": "string"}, "ref": {"type": "string"}, "perPage": {"type": "integer"}}, "required": ["owner", "repo", "query", "ref"]}
    args, ctx = build_github_remote_arguments("search_code", schema, {"query": "payment timeout", "ref": "main"}, CFG)
    assert args["owner"] == "acme" and args["repo"] == "shop"
    assert "repo:acme/shop" in args["query"] and "path:app" in args["query"]
    assert ctx["ref"] == "main"
    with pytest.raises(GitHubMCPMappingError, match="cannot be constrained"):
        build_github_remote_arguments("search_code", {"properties": {"owner": {}, "repo": {}, "query": {}}}, {"query": "timeout"}, CFG)
    for query in ("anything repo:other/private", "secret path:../", "\norg:other"):
        with pytest.raises(GitHubMCPMappingError):
            build_github_remote_arguments("search_code", schema, {"query": query}, CFG)


def test_repository_ref_and_path_allowlists_reject_traversal_and_restricted_files():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}, "required": ["owner", "repo", "path"]}
    for path in ("../demo-controller/main.py", "app/../../.env", "app/tests/test_x.py", "app/.env.local", "demo-controller/main.py"):
        with pytest.raises(GitHubMCPMappingError):
            build_github_remote_arguments("get_file_contents", schema, {"path": path}, CFG)
    with pytest.raises(GitHubMCPMappingError):
        build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "private"}, CFG)


def test_operator_only_demo_controller_cannot_become_source_evidence():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}, "required": ["owner", "repo", "path"]}
    operator_dir_cfg = {**CFG, "source_directories": ["demo-controller"]}
    with pytest.raises(GitHubMCPMappingError):
        build_github_remote_arguments(
            "get_file_contents",
            schema,
            {"path": "demo-controller/SCENARIOS.md", "ref": "main"},
            operator_dir_cfg,
        )


def test_normalization_preserves_accurate_lines_provenance_and_filters_search_hits():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}, "required": ["owner", "repo", "path"]}
    args, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main", "start_line": 4}, CFG)
    assert args == {"owner": "acme", "repo": "shop", "path": "app/main.py", "ref": "main"}
    ctx["regular_file_confirmed"] = True
    records, _ = normalize_github_response("get_file_contents", "get_file_contents", {"structured_content": {"content": "a\nb\nc\nd\ne\nf"}}, config=CFG, context=ctx)
    assert records and "4: d" in records[0].content and records[0].metadata["permalink"].endswith("/main/app/main.py")
    search_records, meta = normalize_github_response("search_code", "search_code", {"structured_content": {"items": [{"path": "app/core.py", "text_matches": [{"fragment": "safe"}]}, {"path": "demo-controller/main.py", "text_matches": [{"fragment": "restricted"}]}]}}, config=CFG, context={"ref": "main"})
    assert len(search_records) == 1 and "restricted" not in str(search_records)
    assert meta["filtered"] >= 1


def test_only_discovered_approved_supported_github_tools_map():
    assert select_github_remote_tool("search_code", {"search_code"}) == "search_code"
    assert select_github_remote_tool("get_commit", {"get_commit"}) is None
    assert select_github_remote_tool("search_code", set()) is None


def test_file_reads_require_a_listing_that_confirms_regular_file_not_symlink():
    assert is_regular_file_in_directory_response({"structured_content": [{"name": "main.py", "path": "app/main.py", "type": "file"}]}, parent_path="app", file_path="app/main.py")
    assert not is_regular_file_in_directory_response({"structured_content": [{"name": "main.py", "path": "app/main.py", "type": "symlink"}]}, parent_path="app", file_path="app/main.py")
    assert not is_regular_file_in_directory_response({"structured_content": [{"name": "other.py", "path": "app/other.py", "type": "file"}]}, parent_path="app", file_path="app/main.py")


def test_github_repository_contents_resource_block_yields_source_not_status_text():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    _, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main"}, CFG)
    ctx["regular_file_confirmed"] = True
    # Shape emitted by GitHub MCP RepositoryContentsOutput: status TextContent plus
    # an EmbeddedResource whose text contains the actual file.
    response = {"structured_content": {"content": [
        {"type": "text", "text": "Retrieved file contents for acme/shop/app/main.py"},
        {"type": "resource", "resource": {"uri": "repo://acme/shop/refs/heads/main/contents/app/main.py", "mimeType": "text/plain", "text": "def checkout():\n    return True\n"}},
    ]}}
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", response, config=CFG, context=ctx)
    assert len(records) == 1
    assert records[0].content == "1: def checkout():\n2:     return True"
    assert records[0].metadata["line_numbers_included"] is True
    assert records[0].metadata["ref"] == "main"
    assert records[0].metadata["path"] == "app/main.py"
    assert records[0].metadata["provenance"] == "official GitHub MCP Streamable HTTP"
    assert records[0].metadata["permalink"].endswith("/main/app/main.py")
    assert meta["empty_reason"] is None


def test_actual_mcp_normalized_result_keeps_resource_separate_from_structured_status():
    class Result:
        structuredContent = {"message": "Retrieved file contents"}
        content = [EmbeddedResource(type="resource", resource=TextResourceContents(uri="repo://acme/shop/refs/heads/main/contents/app/main.py", mimeType="text/plain", text="def main():\n    pass\n"))]
        isError = False
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    _, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main"}, CFG)
    ctx["regular_file_confirmed"] = True
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", normalize_mcp_result(Result()), config=CFG, context=ctx)
    assert len(records) == 1 and "1: def main():" in records[0].content
    assert meta["response_shape"]["resource_block_count"] == 1


def test_github_resource_blob_is_decoded_and_failures_are_explicit():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    _, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main"}, CFG)
    ctx["regular_file_confirmed"] = True
    blob = base64.b64encode(b"x = 1\ny = 2\n").decode()
    records, _ = normalize_github_response("get_file_contents", "get_file_contents", {"structured_content": {"content": [{"type": "resource", "resource": {"uri": "repo://acme/shop/refs/heads/main/contents/app/main.py", "mimeType": "text/plain", "blob": blob}}]}}, config=CFG, context=ctx)
    assert records and records[0].content.startswith("1: x = 1")
    empty, meta = normalize_github_response("get_file_contents", "get_file_contents", {"structured_content": {"content": [{"type": "text", "text": "Retrieved file contents"}]}}, config=CFG, context=ctx)
    assert empty == [] and meta["empty_reason"] == "no_source_content_block"
    assert meta["response_shape"]["structured_type"] == "dict"


def test_json_encoded_directory_listing_and_no_permalink_empty_semantics():
    assert is_regular_file_in_directory_response({"text_content": ['[{"name":"main.py","type":"file"}]']}, parent_path="app", file_path="app/main.py")
    _, meta = normalize_github_response("get_file_contents", "get_file_contents", {"structured_content": {"content": []}}, config=CFG, context={"path": "app/main.py", "ref": "main", "regular_file_confirmed": True})
    assert meta["count"] == 0 and meta["empty_reason"] == "no_source_content_block"


def test_large_embedded_resource_is_counted_once_and_excerpt_stays_bounded():
    source = "".join(f"line_{n:04d} = {n}\n" for n in range(1, 1800))
    class LargeResult:
        structuredContent = {"status": "ok"}
        content = [
            TextContent(type="text", text="Retrieved file contents"),
            EmbeddedResource(type="resource", resource=TextResourceContents(uri="repo://acme/shop/refs/heads/main/contents/app/main.py", mimeType="text/plain", text=source)),
        ]
        isError = False
    normalized = normalize_mcp_result(LargeResult(), max_chars=1_000_000, reject_oversize=True)
    assert normalized["truncated"] is False
    assert normalized["text_content"] == ["Retrieved file contents"]
    assert len(normalized["resource_content"]) == 1
    assert len(normalized["resource_content"][0]["resource"]["text"]) == len(source)
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    _, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main", "start_line": 900}, CFG)
    ctx["regular_file_confirmed"] = True
    records, _ = normalize_github_response("get_file_contents", "get_file_contents", normalized, config=CFG, context=ctx)
    assert len(records) == 1
    assert len(records[0].content) <= 6000
    assert records[0].content.startswith("880: line_0880")
    assert "900: line_0900" in records[0].content
    assert records[0].metadata["line_numbers_included"] is True
    assert records[0].metadata["permalink"].endswith("/main/app/main.py")


def test_github_source_over_ingestion_limit_is_rejected_without_partial_evidence():
    class OversizedResult:
        structuredContent = {"status": "ok"}
        content = [EmbeddedResource(type="resource", resource=TextResourceContents(uri="repo://acme/shop/refs/heads/main/contents/app/main.py", mimeType="text/plain", text="x\n" * 600_000))]
        isError = False
    normalized = normalize_mcp_result(OversizedResult(), max_chars=1_000_000, reject_oversize=True)
    assert normalized["truncated"] is True
    assert normalized["truncation_reason"] == "response_exceeds_limit"
    assert normalized["resource_content"] == []
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    _, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main"}, CFG)
    ctx["regular_file_confirmed"] = True
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", normalized, config=CFG, context=ctx)
    assert records == [] and meta["empty_reason"] == "response_exceeds_limit"


def test_resource_repository_ref_path_and_regular_file_validation_precede_extraction():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}}}
    _, ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main"}, CFG)
    response = {"resource_content": [{"type": "resource", "resource": {"uri": "repo://other/shop/refs/heads/main/contents/app/main.py", "mimeType": "text/plain", "text": "source"}}]}
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", response, config=CFG, context=ctx)
    assert records == [] and meta["empty_reason"] == "regular_file_not_confirmed"
    ctx["regular_file_confirmed"] = True
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", response, config=CFG, context=ctx)
    assert records == [] and meta["empty_reason"] == "repository_mismatch"


def test_commit_listing_still_normalizes_successfully():
    sha = "a" * 40
    records, _ = normalize_github_response("list_commits", "list_commits", {"structured_content": [{"sha": sha, "commit": {"committer": {"date": "2026-12-16T12:00:00Z"}}}]}, config=CFG, context={"ref": "main"})
    assert len(records) == 1
    assert records[0].metadata["permalink"] == f"https://github.com/acme/shop/commit/{sha}"


def test_official_github_branch_resource_uri_with_contents_prefix_is_accepted():
    cfg = {"repository_owner": "DevelopedBy-Siva", "repository_name": "incident-lens", "authorized_ref": "v2", "authorized_refs": ["v2"], "source_directories": ["log-server/shopeasy"]}
    path = "log-server/shopeasy/checkout.py"
    uri = f"repo://DevelopedBy-Siva/incident-lens/refs/heads/v2/contents/{path}"
    response = {"resource_content": [{"type": "resource", "resource": {"uri": uri, "mimeType": "text/plain; charset=utf-8", "text": "def checkout():\n    return True\n"}}]}
    ctx = {"repository": "DevelopedBy-Siva/incident-lens", "path": path, "ref": "v2", "start_line": 1, "regular_file_confirmed": True}
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", response, config=cfg, context=ctx)
    assert len(records) == 1
    assert records[0].content == "1: def checkout():\n2:     return True"
    assert records[0].metadata["permalink"].endswith("/v2/log-server/shopeasy/checkout.py")
    uri_diag = meta["resource_uri_diagnostics"][0]
    assert uri_diag["accepted"] is True
    assert uri_diag["parsed_repository"] == "DevelopedBy-Siva/incident-lens"
    assert uri_diag["parsed_ref"] == "refs/heads/v2"
    assert uri_diag["parsed_path"] == path


@pytest.mark.parametrize(("uri", "reason"), [
    ("repo://Other/incident-lens/refs/heads/v2/contents/log-server/shopeasy/checkout.py", "repository_mismatch"),
    ("repo://DevelopedBy-Siva/incident-lens/refs/heads/main/contents/log-server/shopeasy/checkout.py", "resource_ref_mismatch"),
    ("repo://DevelopedBy-Siva/incident-lens/refs/heads/v2/contents/log-server/other/checkout.py", "resource_path_mismatch"),
    ("repo://DevelopedBy-Siva/incident-lens/refs/heads/v2/contents/log-server%2Fshopeasy/checkout.py", "resource_path_mismatch"),
])
def test_official_resource_uri_rejects_repository_ref_or_path_mismatches(uri, reason):
    cfg = {"repository_owner": "DevelopedBy-Siva", "repository_name": "incident-lens", "authorized_ref": "v2", "authorized_refs": ["v2"], "source_directories": ["log-server/shopeasy"]}
    path = "log-server/shopeasy/checkout.py"
    response = {"resource_content": [{"type": "resource", "resource": {"uri": uri, "mimeType": "text/plain; charset=utf-8", "text": "def checkout(): pass\n"}}]}
    context = {"repository": "DevelopedBy-Siva/incident-lens", "path": path, "ref": "v2", "start_line": 1, "regular_file_confirmed": True}
    records, meta = normalize_github_response("get_file_contents", "get_file_contents", response, config=cfg, context=context)
    assert records == []
    assert meta["empty_reason"] == reason
    assert meta["resource_uri_diagnostics"][0]["reason"] == reason
    assert meta["resource_uri_diagnostics"][0]["expected_path"] == path


def test_resource_uri_decoding_and_branch_sha_relationship_require_evidence():
    from app.serving.github_mcp_provider import _resource_uri_diagnostic
    branch = _resource_uri_diagnostic("repo://acme/shop/refs/heads/release%2F2026.12/contents/src/a%20b.py", repository="acme/shop", ref="release/2026.12", path="src/a b.py")
    assert branch["accepted"] is True
    assert branch["parsed_ref"] == "refs/heads/release/2026.12"
    sha = "a" * 40
    unverifiable = _resource_uri_diagnostic(f"repo://acme/shop/sha/{sha}/contents/src/a.py", repository="acme/shop", ref="main", path="src/a.py")
    assert unverifiable["reason"] == "resource_commit_ref_unverifiable"
    verified = _resource_uri_diagnostic(f"repo://acme/shop/sha/{sha}/contents/src/a.py", repository="acme/shop", ref="main", path="src/a.py", resolved_sha=sha)
    assert verified["accepted"] is True
    malicious = _resource_uri_diagnostic("repo://acme/shop/refs/heads/main/contents/src/%2e%2e/secrets.py", repository="acme/shop", ref="main", path="src/secrets.py")
    assert malicious["reason"] == "resource_path_mismatch"
    credentialed = _resource_uri_diagnostic("repo://secret@acme/shop/refs/heads/main/contents/src/a.py?token=hidden", repository="acme/shop", ref="main", path="src/a.py")
    assert credentialed["reason"] == "resource_uri_authority_not_allowed"
    assert "secret" not in credentialed["uri"] and "hidden" not in credentialed["uri"]


def test_file_argument_mapper_uses_only_internal_verified_sha_for_immutable_reads():
    schema = {"properties": {"owner": {}, "repo": {}, "path": {}, "ref": {}, "sha": {}}}
    untrusted, untrusted_ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main", "sha": "b" * 40}, CFG)
    assert untrusted["ref"] == "main" and "sha" not in untrusted
    assert untrusted_ctx.get("resolved_sha") is None
    pinned, pinned_ctx = build_github_remote_arguments("get_file_contents", schema, {"path": "app/main.py", "ref": "main", "_authorized_resolved_sha": "a" * 40}, CFG)
    assert pinned["sha"] == "a" * 40 and "ref" not in pinned
    assert pinned_ctx["resolved_sha"] == "a" * 40 and pinned_ctx["require_immutable_resource"] is True

