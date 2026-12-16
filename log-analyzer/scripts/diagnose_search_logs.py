"""Lightweight live diagnostic script for the registered search_logs tool.

Invokes the actual registered LangChain ``search_logs`` tool using the saved
project Grafana integration configuration and ``ToolAuthorizationContext``,
without invoking any LLM. Never prints credentials or auth tokens.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit, urlunsplit

# Ensure log-analyzer root is importable when executed directly or via stdin
_ROOT = (
    Path(__file__).resolve().parents[1]
    if "__file__" in globals() and Path(__file__).name != "<stdin>"
    else Path.cwd()
)
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from app.control.models import Project, ProjectIntegration  # noqa: E402
from app.data.ingestion.grafana_connector import GrafanaLogConnector  # noqa: E402
from app.serving.evidence_provider import (  # noqa: E402
    GrafanaLiveProvider,
    resolve_project_grafana_config,
)
from app.serving.mcp_guardrails import ToolAuthorizationContext  # noqa: E402
from app.serving.tools import build_investigation_tools  # noqa: E402
from app.shared.database import SessionLocal  # noqa: E402
from app.shared.langsmith import sanitize_sensitive_text  # noqa: E402
from app.shared.schemas import IncidentInput  # noqa: E402


def _sanitize_url(raw_url: str) -> str:
    parts = urlsplit(raw_url.strip())
    netloc = parts.hostname or ""
    if parts.port:
        netloc = f"{netloc}:{parts.port}"
    return urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _parse_service_scope(cfg: dict) -> tuple[str, ...]:
    raw_scope = (
        cfg.get("service_scope")
        or cfg.get("authorized_services")
        or cfg.get("service")
        or ["checkout"]
    )
    if isinstance(raw_scope, str):
        items = [item.strip() for item in raw_scope.split(",") if item.strip()]
    elif isinstance(raw_scope, (list, tuple)):
        items = [str(item).strip() for item in raw_scope if str(item).strip()]
    else:
        items = ["checkout"]
    return tuple(dict.fromkeys(items))


def _resolve_project_and_integrations(db, project_id: str | None):
    if project_id:
        project = db.query(Project).filter(Project.id == project_id).first()
        if project is None:
            raise RuntimeError(f"Project {project_id!r} not found")
        integrations = (
            db.query(ProjectIntegration)
            .filter(ProjectIntegration.project_id == project.id)
            .all()
        )
        return project, integrations

    integ = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.integration_type == "grafana_mcp",
            ProjectIntegration.enabled.is_(True),
        )
        .first()
    )
    if integ is None:
        raise RuntimeError("No enabled grafana_mcp ProjectIntegration found in database")
    project = db.query(Project).filter(Project.id == integ.project_id).first()
    if project is None:
        project = SimpleNamespace(id=integ.project_id, name=integ.project_id)
    integrations = (
        db.query(ProjectIntegration)
        .filter(ProjectIntegration.project_id == integ.project_id)
        .all()
    )
    return project, integrations


def _extract_correlation_id(records: list[dict]) -> str | None:
    for rec in records:
        meta = rec.get("metadata") or {}
        if meta.get("correlation_id"):
            return str(meta["correlation_id"])
        content = rec.get("content") or ""
        try:
            parsed = json.loads(content)
        except (TypeError, ValueError):
            parsed = None
        if isinstance(parsed, dict) and parsed.get("correlation_id"):
            return str(parsed["correlation_id"])
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description="Live diagnostic check for search_logs")
    parser.add_argument("--project-id", default=None, help="Optional project ID (defaults to first enabled grafana_mcp project)")
    parser.add_argument("--start", default="2026-12-16T02:45:00Z", help="UTC ISO-8601 start timestamp")
    parser.add_argument("--end", default="2026-12-16T02:55:00Z", help="UTC ISO-8601 end timestamp")
    parser.add_argument("--unauthorized-service", default="billing-unauthorized-test", help="Out-of-scope service name to test guardrail rejection")
    args = parser.parse_args()

    db = SessionLocal()
    try:
        project, integrations = _resolve_project_and_integrations(db, args.project_id)
        grafana_integ = next(
            (i for i in integrations if i.integration_type == "grafana_mcp" and i.enabled),
            None,
        )
        if grafana_integ is None:
            raise RuntimeError(f"Enabled grafana_mcp integration not found for project {project.id}")

        cfg_json = dict(grafana_integ.config_json or {})
        allowed_services = _parse_service_scope(cfg_json)
        primary_service = "checkout" if "checkout" in allowed_services else allowed_services[0]
        grafana_config = resolve_project_grafana_config(
            db, project, service_fallback=primary_service
        )
        if grafana_config is None:
            raise RuntimeError("Saved Grafana config is incomplete (missing URL or token)")

        secret_values = tuple(
            val
            for val in (grafana_config.auth_token, str(cfg_json.get("webhook_secret") or ""))
            if val and len(val) >= 6
        )

        auth_context = ToolAuthorizationContext.from_project_integrations(
            project_id=project.id,
            workflow="investigation",
            integrations=integrations,
            allowed_services=allowed_services,
            strict_mcp_intersection=True,
        )

        start_dt = datetime.fromisoformat(args.start.replace("Z", "+00:00")).astimezone(timezone.utc)
        end_dt = datetime.fromisoformat(args.end.replace("Z", "+00:00")).astimezone(timezone.utc)
        incident = IncidentInput(
            incident_id="diag-search-logs",
            project_id=project.id,
            source=primary_service,
            environment="unknown",
            signature="diagnostic-search-logs",
            first_seen=start_dt,
            last_seen=end_dt,
        )

        observed_logql: list[str] = []

        class InspectingConnector(GrafanaLogConnector):
            def fetch(
                self,
                start,
                end,
                *,
                service=None,
                query=None,
                severity=None,
                correlation_id=None,
                trace_id=None,
            ):
                envelopes = super().fetch(
                    start,
                    end,
                    service=service,
                    query=query,
                    severity=severity,
                    correlation_id=correlation_id,
                    trace_id=trace_id,
                )
                observed_logql.append(self.last_query or "")
                return envelopes

        provider = GrafanaLiveProvider(
            project=project,
            incident=incident,
            grafana_config=grafana_config,
            allowed_services=allowed_services,
            connector_factory=InspectingConnector,
        )
        tools = {
            t.name: t
            for t in build_investigation_tools(
                provider,
                investigation_id="diag-search-logs",
                workflow_name="diagnostic_script",
                model_name="none",
                auth_context=auth_context,
                extra_secrets=secret_values,
            )
        }
        search_logs = tools["search_logs"]
        time_range = {"start": args.start, "end": args.end}

        print(f"Project ID: {project.id}")
        print(f"Datasource URL: {_sanitize_url(grafana_config.loki_query_range_url)}")
        print(f"Allowed Services: {list(allowed_services)}")
        print(f"Window: {args.start} -> {args.end}")

        def _run_case(label: str, payload: dict) -> dict:
            before_idx = len(observed_logql)
            result = search_logs.invoke(payload)
            logql = observed_logql[before_idx] if len(observed_logql) > before_idx else "(not dispatched)"
            safe_logql = sanitize_sensitive_text(logql, extra_secrets=secret_values)
            out = result.get("output") or {}
            records = out.get("records") or []
            print(f"\n[{label}]")
            print(f"  Generated LogQL: {safe_logql}")
            print(
                f"  Status: {result.get('status')} | Success: {result.get('success')} | "
                f"Returned: {out.get('returned_count', 0)} | Matches retrieved: {out.get('matches_retrieved', 0)}"
            )
            if result.get("error"):
                print(f"  Error: {sanitize_sensitive_text(str(result['error']), extra_secrets=secret_values)}")
            if records:
                sample_env = (records[0].get("metadata") or {}).get("environment")
                print(f"  Sample Source/Env: {records[0].get('source')} / {sample_env}")
            return result

        # 1. Checkout warning/error retrieval
        checkout_res = _run_case(
            "1. Checkout warn/error retrieval",
            {"service": "checkout", "time_range": time_range, "severity": ["warn", "error"]},
        )
        checkout_records = (checkout_res.get("output") or {}).get("records") or []
        assert checkout_res.get("status") == "ok" and len(checkout_records) > 0, (
            "Expected Checkout warn/error search to return records"
        )

        # 2. Payment log retrieval (severity-filtered vs unfiltered)
        _run_case(
            "2a. Payment warn/error retrieval (expected empty for latency-only info logs)",
            {"service": "payment", "time_range": time_range, "severity": ["warn", "error"]},
        )
        payment_res = _run_case(
            "2b. Payment unfiltered retrieval",
            {"service": "payment", "time_range": time_range},
        )
        payment_records = (payment_res.get("output") or {}).get("records") or []
        assert payment_res.get("status") == "ok" and len(payment_records) > 0, (
            "Expected unfiltered Payment search to return records"
        )

        # 3. Cross-service correlation-ID retrieval
        corr_id = _extract_correlation_id(checkout_records)
        assert corr_id, "Expected correlation_id in retrieved Checkout warning records"
        corr_counts: dict[str, int] = {}
        for svc in allowed_services:
            res = _run_case(
                f"3. Correlation-ID retrieval ({svc}, correlation_id={corr_id})",
                {"service": svc, "time_range": time_range, "correlation_id": corr_id},
            )
            corr_counts[svc] = int((res.get("output") or {}).get("returned_count", 0))
        assert corr_counts.get("checkout", 0) > 0 and corr_counts.get("payment", 0) > 0, (
            f"Expected correlation_id {corr_id!r} across checkout and payment, got {corr_counts}"
        )

        # 4. Unauthorized service rejection
        unauth_res = _run_case(
            f"4. Unauthorized service rejection ({args.unauthorized_service})",
            {"service": args.unauthorized_service, "time_range": time_range},
        )
        assert unauth_res.get("success") is False and unauth_res.get("status") == "invalid_query", (
            f"Expected unauthorized service rejection, got {unauth_res}"
        )

        print("\nALL LIVE DIAGNOSTIC CHECKS PASSED.")
        return 0
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
