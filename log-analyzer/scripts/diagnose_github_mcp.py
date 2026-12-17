"""No-LLM verification of registered, scoped GitHub MCP investigation tools."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.control.models import Project, ProjectIntegration
from app.serving import tools as investigation_tools
from app.serving.agentic_investigator import _authorized_tools_for_model
from app.serving.github_mcp_provider import GitHubMCPMappingError, build_github_remote_arguments
from app.serving.mcp_guardrails import ToolAuthorizationContext, authorize_tool_call
from app.serving.mcp_runtime import MCPSessionPool, build_auth_headers
from app.serving.tools import build_investigation_tools
from app.shared.database import SessionLocal
from app.shared.schemas import IncidentInput


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-id", required=True)
    parser.add_argument("--query", default="timeout")
    parser.add_argument("--path", default="")
    parser.add_argument("--ref", default="", help="Reference to verify against saved authorization.")
    args = parser.parse_args()
    db = SessionLocal(); runtime = None
    try:
        project = db.query(Project).filter(Project.id == args.project_id).first()
        integrations = db.query(ProjectIntegration).filter(ProjectIntegration.project_id == args.project_id).all()
        github = next((r for r in integrations if r.integration_type == "github_mcp" and r.enabled), None)
        if project is None or github is None:
            raise RuntimeError("Project or enabled GitHub MCP integration was not found in saved configuration.")
        cfg = dict(github.config_json or {})
        secret_values = [cfg.get("auth_token"), *(dict(cfg.get("auth_headers") or {}).values())]
        secrets = tuple(str(x) for x in secret_values if x and len(str(x)) >= 6)
        auth = ToolAuthorizationContext.from_project_integrations(project_id=project.id, integrations=integrations, strict_mcp_intersection=True)
        runtime = MCPSessionPool()
        headers = build_auth_headers(cfg, "github_mcp")
        discovered = runtime.discover(project_id=project.id, integration_id=github.id, investigation_id=f"github-mcp-diagnostic-{project.id}", endpoint=cfg["server_url"], headers=headers)
        metadata = runtime.session_metadata(project_id=project.id, integration_id=github.id, investigation_id=f"github-mcp-diagnostic-{project.id}")
        file_tool_schema = next((t.get("inputSchema") or t.get("input_schema") or {} for t in discovered if t.get("name") == "get_file_contents"), {})
        scenario = SimpleNamespace(scenario_id="github-mcp-diagnostic", allowed_services=(), is_source_unavailable=lambda _s: True, get_initial_incident=lambda: IncidentInput(incident_id="github-diag", project_id=project.id, source="application", signature="GitHub MCP diagnostic"))
        tools = {t.name: t for t in build_investigation_tools(scenario, investigation_id=f"github-mcp-diagnostic-{project.id}", auth_context=auth, mcp_runtime=runtime, mcp_integrations=integrations, extra_secrets=secrets)}
        llm_tools = _authorized_tools_for_model(list(tools.values()), auth)
        calls = []; original = investigation_tools.execute_authorized_integration_tool
        def capture(*call_args, **kwargs):
            result = original(*call_args, **kwargs)
            activity = result.get("activity") or {}
            raw = result.get("result") or {}; structured = raw.get("structured_content") if isinstance(raw, dict) else None
            calls.append({"remote_tool_name": activity.get("remote_tool_name"), "transport": activity.get("transport"), "result_status": activity.get("result_status"), "arguments": kwargs.get("arguments"), "response_shape": {"structured_type": type(structured).__name__, "structured_keys": sorted(structured.keys()) if isinstance(structured, dict) else [], "text_block_count": len(raw.get("text_content") or []) if isinstance(raw, dict) else 0, "resource_block_count": len(raw.get("resource_content") or []) if isinstance(raw, dict) else 0, "unsupported_content_types": raw.get("unsupported_content_types") or [] if isinstance(raw, dict) else []}})
            return result
        investigation_tools.execute_authorized_integration_tool = capture
        saved_ref = str(cfg.get("authorized_ref") or cfg.get("base_branch") or "")
        requested_ref = args.ref or saved_ref
        schema_props = file_tool_schema.get("properties") if isinstance(file_tool_schema.get("properties"), dict) else {}
        schema_summary = {"required": file_tool_schema.get("required") or [], "properties": {str(k): {"type": (v or {}).get("type") if isinstance(v, dict) else None} for k, v in schema_props.items()}}
        report = {"transport": "MCP Streamable HTTP", "protocol": metadata.get("protocol_version"), "saved_authorized_ref": saved_ref, "requested_ref": requested_ref, "ref_matches_saved_config": requested_ref == saved_ref, "authorized_source_directories": cfg.get("source_directories") or [], "get_file_contents_input_schema": schema_summary, "discovered_remote_tools": sorted(t["name"] for t in discovered), "registered_tools": sorted(tools), "authorized_model_tools": sorted(t.name for t in llm_tools), "read_only_header": headers.get("X-MCP-Readonly") == "true", "checks": {}}
        if args.ref and args.ref != saved_ref:
            raise RuntimeError("Requested diagnostic ref differs from saved authorized_ref.")
        try:
            def invoke(label, name, payload):
                if name not in tools:
                    report["checks"][label] = {"status": "not_enabled", "remote_calls": 0}; return None
                before = len(calls); result = tools[name].invoke(payload)
                output = result.get("output") if isinstance(result.get("output"), dict) else {}
                records = output.get("records") or []
                activity = output.get("activity") or {}
                normalization = activity.get("normalization") or {}
                report["checks"][label] = {"status": result.get("status"), "message": result.get("message"), "error": result.get("error"), "error_reason": output.get("error_reason") or normalization.get("empty_reason"), "remote_calls": len(calls)-before, "calls": calls[before:], "branch_resolution": activity.get("branch_resolution") or output.get("branch_resolution"), "record_count": len(records), "evidence_types": sorted({r.get("source_type") for r in records}), "has_permalink": bool(records) and all(bool((r.get("metadata") or {}).get("permalink")) for r in records), "line_numbers_present": all(bool((r.get("metadata") or {}).get("line_numbers_included")) for r in records) if name == "get_file_contents" and records else (False if name == "get_file_contents" else None), "resource_uri_diagnostics": normalization.get("resource_uri_diagnostics") or [], "normalization": normalization}
                if name == "get_file_contents" and records:
                    report["checks"][label]["evidence"] = [{"excerpt": r.get("content"), "summary": r.get("summary"), "metadata": r.get("metadata")} for r in records]
                return result
            invoke("authorized_search", "search_code", {"query": args.query, "ref": requested_ref, "limit": 5})
            if args.path:
                invoke("authorized_file", "get_file_contents", {"path": args.path, "ref": requested_ref, "start_line": 1})
            invoke("commit_history", "list_commits", {"ref": requested_ref, "limit": 5})
            for label, name, payload in (
                ("traversal_rejected", "get_file_contents", {"path": "../demo-controller/main.py", "ref": cfg.get("authorized_ref")}),
                ("search_qualifier_rejected", "search_code", {"query": "x repo:other/private", "ref": cfg.get("authorized_ref")}),
                ("restricted_path_rejected", "get_file_contents", {"path": "demo-controller/main.py", "ref": cfg.get("authorized_ref")}),
            ):
                before = len(calls)
                if name in tools: tools[name].invoke(payload)
                report["checks"][label] = {"rejected_before_remote": len(calls) == before, "remote_calls": len(calls)-before}
            report["checks"]["unauthorized_repository"] = {"rejected": not authorize_tool_call(tool_name="search_code", arguments={"repository": "other/private"}, auth_context=auth).allowed}
            report["checks"]["write_operation"] = {"rejected": not authorize_tool_call(tool_name="push_files", arguments={"repository": f"{cfg.get('repository_owner')}/{cfg.get('repository_name')}"}, auth_context=auth).allowed}
            report["checks"]["get_commit"] = {"disabled_until_ref_membership_can_be_proven": "get_commit" not in tools}
            # Explicit config/path rejection tests are provider-local and make no remote calls.
            try:
                build_github_remote_arguments("get_file_contents", {}, {"path": "log-server/demo-controller/main.py", "ref": cfg.get("authorized_ref")}, cfg)
                report["checks"]["unauthorized_directory"] = {"rejected": False}
            except GitHubMCPMappingError:
                report["checks"]["unauthorized_directory"] = {"rejected": True}
        finally:
            investigation_tools.execute_authorized_integration_tool = original
        print(json.dumps(report, indent=2))
        return 0
    except Exception as exc:
        # Never include the saved config or raw MCP response in diagnostics.
        print(json.dumps({"error": "diagnostic_unavailable", "error_type": type(exc).__name__, "credentials_or_source_printed": False}, indent=2), file=sys.stderr)
        return 1
    finally:
        if runtime is not None: runtime.close()
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
