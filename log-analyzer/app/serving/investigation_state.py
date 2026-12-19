"""Minimal LangGraph state foundation for bounded incident investigations."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping, Sequence
from operator import add
from time import perf_counter
from typing import Annotated, Any, Optional, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages

from app.serving.evidence_aggregation import compact_evidence_record_for_llm
from app.shared.schemas import (
    EvidenceRecord,
    ExecutionStatus,
    IncidentInput,
    InvestigationReport,
    ModelInvestigationOutput,
    ToolOutcomeStatus,
    ToolResult,
)


class InvestigationState(TypedDict, total=False):
    """Bounded LangGraph state shared across investigation workflow steps."""

    investigation_id: str
    incident: IncidentInput
    messages: Annotated[list[AnyMessage], add_messages]
    retrieved_evidence: Annotated[list[EvidenceRecord], add]
    tool_history: Annotated[list[ToolResult], add]
    tool_call_count: int
    model_call_count: int
    iterations: int
    input_tokens: int
    output_tokens: int
    reasoning_tokens: int
    cached_tokens: int
    total_tokens: int
    model_latency_ms: float
    tool_latency_ms: float
    redundant_tool_calls: int
    blocked_tool_calls: int
    unauthorized_tool_attempts: int
    failed_tool_calls: int
    guardrail_events: Annotated[list[dict[str, Any]], add]
    executed_tool_signatures: dict[str, str]
    tool_query_cache: dict[str, dict[str, Any]]
    llm_seen_evidence_ids: list[str]
    consecutive_no_progress_rounds: int
    severity_fallback_rounds: int
    force_final_report: bool
    investigation_conclusion: str
    finalization_context: bool
    report_generation_requested: bool
    pending_tool_calls: list[dict[str, Any]]
    active_tool_names: list[str]
    investigation_plan: dict[str, Any]
    token_calibration_ratio: float
    candidate_output: Optional[ModelInvestigationOutput]
    candidate_origin: str
    first_pass_report_success: bool
    repair_used: bool
    recovered_report_fields: dict[str, Any]
    last_model_call_number: int
    last_output_token_limit: int
    last_finish_reason: Optional[str]
    unavailable_signals: list[str]
    failed_tool_retries: dict[str, int]
    error_message: Optional[str]
    stop_reason: Optional[str]
    started_at_monotonic: float
    execution_status: ExecutionStatus
    final_report: Optional[InvestigationReport]


def create_initial_state(
    incident: IncidentInput,
    *,
    investigation_id: str | None = None,
    messages: list[AnyMessage] | None = None,
    initial_evidence: list[EvidenceRecord] | None = None,
) -> InvestigationState:
    """Create a fresh investigation state for a single bounded workflow run."""
    return InvestigationState(
        investigation_id=investigation_id or f"inv-{uuid.uuid4().hex[:12]}",
        incident=incident,
        messages=list(messages or []),
        retrieved_evidence=list(initial_evidence or []),
        tool_history=[],
        tool_call_count=0,
        model_call_count=0,
        iterations=0,
        input_tokens=0,
        output_tokens=0,
        reasoning_tokens=0,
        cached_tokens=0,
        total_tokens=0,
        model_latency_ms=0.0,
        tool_latency_ms=0.0,
        redundant_tool_calls=0,
        blocked_tool_calls=0,
        unauthorized_tool_attempts=0,
        failed_tool_calls=0,
        guardrail_events=[],
        executed_tool_signatures={},
        tool_query_cache={},
        llm_seen_evidence_ids=[],
        consecutive_no_progress_rounds=0,
        severity_fallback_rounds=0,
        force_final_report=False,
        investigation_conclusion="",
        finalization_context=False,
        report_generation_requested=False,
        pending_tool_calls=[],
        active_tool_names=[],
        token_calibration_ratio=1.0,
        investigation_plan={
            "symptoms": [],
            "hypotheses": [],
            "supporting_evidence": [],
            "contradicting_evidence": [],
            "unresolved_questions": [],
            "discovered_schemas": {},
            "discovered_metrics": {},
            "listed_source_files": [],
            "correlation_ids": {
                "order_ids": [],
                "trace_ids": [],
                "correlation_ids": [],
                "payment_ids": [],
                "event_names": [],
                "error_codes": [],
                "services": [],
            },
            "completed_actions": [],
        },
        candidate_output=None,
        candidate_origin="",
        first_pass_report_success=False,
        repair_used=False,
        recovered_report_fields={},
        last_model_call_number=0,
        last_output_token_limit=0,
        last_finish_reason=None,
        unavailable_signals=[],
        failed_tool_retries={},
        error_message=None,
        stop_reason=None,
        started_at_monotonic=perf_counter(),
        execution_status=ExecutionStatus.INTERRUPTED,
        final_report=None,
    )


def _append_unique(target: list[str], value: Any, *, limit: int) -> None:
    text = str(value or "").strip()
    if not text or text in target or len(target) >= limit:
        return
    target.append(text)


def _compact_schema_type(raw_type: Any) -> str:
    text = str(raw_type or "").strip().lower()
    if not text:
        return ""
    aliases = {
        "character varying": "varchar",
        "timestamp with time zone": "timestamptz",
        "timestamp without time zone": "timestamp",
        "double precision": "float8",
        "boolean": "bool",
        "integer": "int4",
        "bigint": "int8",
    }
    return aliases.get(text, text[:20])


def _extract_schema_from_record(
    rec: EvidenceRecord,
    parsed: Mapping[str, Any],
    row: Mapping[str, Any],
    meta: Mapping[str, Any],
) -> tuple[str, list[str]] | None:
    schema_name = str(parsed.get("schema") or meta.get("schema_name") or row.get("schema") or "public").strip().lower()
    table_name = str(parsed.get("table") or meta.get("table_name") or row.get("name") or row.get("table_name") or "").strip().lower()
    if not table_name:
        return None
    qualified = table_name if "." in table_name else f"{schema_name}.{table_name}"
    raw_cols = (
        parsed.get("column_definitions")
        or meta.get("column_definitions")
        or row.get("columns")
        or []
    )
    cols: list[str] = []
    for col in raw_cols:
        if len(cols) >= 32:
            break
        if isinstance(col, Mapping):
            col_name = str(col.get("name") or col.get("column_name") or "").strip()
            if not col_name:
                continue
            col_type = _compact_schema_type(col.get("type") or col.get("data_type") or col.get("udt_name"))
            cols.append(f"{col_name}:{col_type}" if col_type else col_name)
        elif isinstance(col, str) and col.strip():
            cols.append(col.strip())
    if not cols:
        return None
    return qualified, cols


def update_investigation_plan(
    *,
    incident: IncidentInput,
    evidence: Sequence[EvidenceRecord],
    tool_query_cache: Mapping[str, Mapping[str, Any]],
    tool_history: Sequence[ToolResult] = (),
    authorized_tool_names: set[str] | frozenset[str] = frozenset(),
    allowed_services: Sequence[str] = (),
    github_source_dirs: Sequence[str] = (),
    supabase_allowed_tables: Sequence[str] = (),
) -> dict[str, Any]:
    """Deterministically maintain compact investigation state for evidence-driven planning."""
    symptoms: list[str] = []
    if incident.signature:
        _append_unique(symptoms, f"Alert/signature: {incident.signature}", limit=5)
    for line in (incident.sample_lines or [])[:2]:
        cleaned = " ".join(str(line or "").split())[:140]
        if cleaned:
            _append_unique(symptoms, cleaned, limit=5)

    order_ids: list[str] = []
    trace_ids: list[str] = []
    correlation_ids: list[str] = []
    payment_ids: list[str] = []
    event_names: list[str] = []
    error_codes: list[str] = []
    services: list[str] = []
    downstreams: list[str] = []
    hypotheses: list[str] = []
    supporting: list[str] = []
    contradicting: list[str] = []
    listed_code_files: list[str] = []
    discovered_schemas: dict[str, list[str]] = {}
    discovered_metrics: dict[str, list[str]] = {}

    has_trace_checked = False
    checked_trace_ids: set[str] = set()
    queried_trace_services: set[str] = set()
    queried_deploy_services: set[str] = set()
    queried_metric_services: set[str] = set()
    queried_metrics_by_service: dict[str, set[str]] = {}
    unavailable_tool_names: set[str] = set()
    has_db_record = False
    has_db_schema = False
    has_db_lock_check = False
    has_db_logs = False
    has_code_excerpt = False
    has_code_listing = False
    has_alert_details = False
    has_matching_metric = False
    queried_log_services: set[str] = set()
    tx_clue = False
    lock_clue = False
    code_clue = False
    cache_clue = False
    db_clue = False
    auth_clue = False

    # Prioritize diagnostic records ahead of routine info HTTP access logs
    def _rec_rank(rec: EvidenceRecord) -> int:
        st = str(rec.source_type or "").lower()
        if st in {"code", "change", "db_record", "db_diagnostic", "trace", "alert", "deployment", "deploy"}:
            return 4
        if st in {"metric", "metrics", "get_metrics", "db_schema", "db_advisor", "db_log"}:
            return 5 if st in {"metric", "metrics", "get_metrics"} else 3
        meta = rec.metadata or {}
        sev = str(meta.get("severity") or meta.get("level") or "").lower()
        if sev == "warning":
            sev = "warn"
        elif sev == "fatal":
            sev = "critical"
        if sev in {"error", "critical"}:
            return 4
        if sev in {"warn", "warning"} or meta.get("error_type") or meta.get("error_code"):
            return 3
        if str(meta.get("event_name") or "").lower() == "http.request.completed":
            return 0
        return 1

    ranked = sorted(evidence, key=_rec_rank, reverse=True)
    for rec in ranked:
        meta = rec.metadata or {}
        parsed: dict[str, Any] = {}
        raw_c = str(rec.content or "").strip()
        if raw_c.startswith("{") and raw_c.endswith("}"):
            try:
                loaded = json.loads(raw_c)
                if isinstance(loaded, dict):
                    parsed = loaded
            except ValueError:
                parsed = {}
        row = parsed.get("row") if isinstance(parsed.get("row"), dict) else {}
        merged = {**parsed, **row, **meta}

        st = str(rec.source_type or "").lower()
        if rec.source and st not in {"code", "change"}:
            _append_unique(services, rec.source.split(":", 1)[0], limit=6)
        ds = merged.get("downstream")
        if ds:
            _append_unique(downstreams, ds, limit=4)
            _append_unique(services, ds, limit=6)

        oid = merged.get("order_id") or (row.get("id") if merged.get("table") == "orders" else None)
        if oid:
            _append_unique(order_ids, oid, limit=4)
            tx_clue = True
        pid = merged.get("payment_id") or (row.get("id") if merged.get("table") == "payments" else None)
        if pid:
            _append_unique(payment_ids, pid, limit=4)
        tid = merged.get("trace_id")
        if tid and _rec_rank(rec) >= 2:
            _append_unique(trace_ids, tid, limit=4)
        cid = merged.get("correlation_id")
        if cid and _rec_rank(rec) >= 2:
            _append_unique(correlation_ids, cid, limit=4)
        ev_name = str(merged.get("event_name") or "").strip()
        if ev_name and ev_name.lower() != "http.request.completed":
            _append_unique(event_names, ev_name, limit=6)
        for ek in ("error_code", "error_type"):
            ev_val = merged.get(ek)
            if ev_val not in (None, ""):
                _append_unique(error_codes, ev_val, limit=6)
                code_clue = True

        pay_status = str(merged.get("payment_status") or merged.get("current_observed_status") or "").lower()
        if pay_status in {"awaiting_reconciliation", "payment_failed", "pending", "inventory_failed"}:
            tx_clue = True
        blob_lower = f"{rec.summary} {raw_c}".lower()
        if any(tok in blob_lower for tok in ("awaiting_reconciliation", "reconciliation", "order is locked", "55p03")):
            tx_clue = True
        if any(
            tok in blob_lower
            for tok in ("55p03", "locked", "deadlock", "lock wait", "operationalerror", "sqlstate", "could not obtain lock", "nowait", "lock timeout")
        ):
            lock_clue = True
        if any(tok in blob_lower for tok in ("exception", "traceback", "httpstatuserror", "operationalerror", "declined", "reconciliation")):
            code_clue = True
        if any(tok in blob_lower for tok in ("oom", "maxmemory", "cachelock", "evict", "redis")):
            cache_clue = True
        if any(tok in blob_lower for tok in ("connectionacquiretimeout", "connection pool", "db_pool", "poolwait", "orders-primary", "postgres")):
            db_clue = True
        if any(tok in blob_lower for tok in ("401", "invalid_client_credential", "invalid_credential", "invalid_api_key", "unauthorized")):
            auth_clue = True
        for allowed_svc in allowed_services:
            svc_low = str(allowed_svc).strip().lower()
            if svc_low and svc_low != str(incident.source or "").strip().lower() and svc_low in blob_lower and st in {"log", "trace", "alert"}:
                if _rec_rank(rec) >= 2:
                    _append_unique(downstreams, allowed_svc, limit=4)
                    _append_unique(services, allowed_svc, limit=6)

        if st == "trace":
            has_trace_checked = True
            if tid:
                checked_trace_ids.add(str(tid))
        elif st == "db_record":
            has_db_record = True
        elif st == "db_log":
            has_db_logs = True
            has_db_record = True
        elif st == "db_schema":
            has_db_schema = True
            extracted = _extract_schema_from_record(rec, parsed, row, meta)
            if extracted is not None:
                qualified_table, cols = extracted
                if qualified_table not in discovered_schemas and len(discovered_schemas) < 8:
                    discovered_schemas[qualified_table] = cols
        elif st == "db_diagnostic":
            has_db_lock_check = True
        elif st == "alert":
            has_alert_details = True
        elif st == "code":
            obs_kind = str(meta.get("observation_kind") or parsed.get("observation_kind") or "").lower()
            if obs_kind == "directory_listing":
                has_code_listing = True
                for entry in meta.get("directory_entries") or []:
                    if isinstance(entry, dict) and entry.get("type") == "file" and entry.get("path"):
                        _append_unique(listed_code_files, entry["path"], limit=8)
                for line in str(rec.content or "").splitlines():
                    stripped = line.strip()
                    if stripped.startswith("file "):
                        _append_unique(listed_code_files, stripped[5:].strip(), limit=8)
            elif meta.get("line_numbers_included") or meta.get("path"):
                has_code_excerpt = True

        if _rec_rank(rec) >= 2:
            compact_rec = compact_evidence_record_for_llm(rec)
            detail = compact_rec.get("data") or compact_rec.get("content") or {}
            support_obj = {
                "evidence_id": rec.evidence_id,
                "source_type": rec.source_type,
                "source": rec.source,
                "summary": rec.summary[:100],
                "details": detail,
            }
            support_text = json.dumps(support_obj, separators=(",", ":"), default=str)
            if len(support_text) > 420:
                support_obj["summary"] = support_obj["summary"][:70]
                if isinstance(detail, dict):
                    support_obj["details"] = dict(list(detail.items())[:6])
                elif isinstance(detail, str):
                    support_obj["details"] = detail[:180]
                support_text = json.dumps(support_obj, separators=(",", ":"), default=str)
            if len(support_text) > 420:
                support_obj["details"] = str(support_obj.get("details") or "")[:100]
                support_text = json.dumps(support_obj, separators=(",", ":"), default=str)
            _append_unique(supporting, support_text, limit=10)
        if _rec_rank(rec) >= 3 and st in {"log", "metric", "trace"}:
            _append_unique(symptoms, f"{rec.source}: {rec.summary[:80]}", limit=4)

    # Map backing infrastructure services mentioned in allowed_services from error clues
    for allowed_svc in allowed_services:
        svc_low = str(allowed_svc).strip().lower()
        if not svc_low:
            continue
        if cache_clue and any(tok in svc_low for tok in ("redis", "cache")):
            _append_unique(downstreams, allowed_svc, limit=4)
            _append_unique(services, allowed_svc, limit=6)
        if db_clue and any(tok in svc_low for tok in ("postgres", "db")):
            _append_unique(services, allowed_svc, limit=6)

    completed_actions: list[str] = []
    for entry in tool_query_cache.values():
        t_name = str(entry.get("tool_name") or "")
        n_args = entry.get("norm_args") if isinstance(entry.get("norm_args"), dict) else {}
        status = str(entry.get("status") or "")
        count = int(entry.get("matches_retrieved") or 0)
        if status == ToolOutcomeStatus.UNAVAILABLE.value and t_name:
            unavailable_tool_names.add(t_name)
        arg_bits: list[str] = []
        if n_args.get("service"):
            svc_arg = str(n_args["service"])
            arg_bits.append(svc_arg)
            if t_name == "search_logs":
                queried_log_services.add(svc_arg)
            elif t_name == "get_traces":
                queried_trace_services.add(svc_arg)
            elif t_name == "get_deployments":
                queried_deploy_services.add(svc_arg)
            elif t_name in {"list_metrics", "get_metrics"}:
                queried_metric_services.add(svc_arg)
        if n_args.get("metric"):
            arg_bits.append(str(n_args["metric"]))
            m_low = str(n_args["metric"]).lower()
            if n_args.get("service"):
                queried_metrics_by_service.setdefault(str(n_args["service"]), set()).add(m_low)
            if "error" in m_low or "fail" in m_low or "requests_total" in m_low or "500" in m_low:
                has_matching_metric = True
        if n_args.get("trace_id"):
            arg_bits.append(f"trace={str(n_args['trace_id'])[:10]}")
            if t_name == "get_traces":
                has_trace_checked = True
                checked_trace_ids.add(str(n_args["trace_id"]))
        if n_args.get("correlation_id"):
            arg_bits.append(f"corr={str(n_args['correlation_id'])[:10]}")
        if n_args.get("path"):
            arg_bits.append(str(n_args["path"]))
        if n_args.get("sql"):
            arg_bits.append(re.sub(r"\s+", " ", str(n_args["sql"]))[:40])
        if t_name == "get_traces":
            has_trace_checked = True
        if t_name == "get_alert_details":
            has_alert_details = True
        if t_name in {"get_lock_waits", "get_connection_stats", "get_slow_queries"}:
            has_db_lock_check = True
        if t_name == "get_database_logs" and status in {"ok", "empty"}:
            has_db_logs = True
        if t_name == "execute_readonly_sql" and status == "ok":
            has_db_record = True
        if t_name == "inspect_schema" and status == "ok":
            has_db_schema = True
        elif t_name == "list_metrics" and status == "ok":
            d_metrics = entry.get("discovered_metrics")
            svc_arg = str(n_args.get("service") or "").strip()
            if svc_arg and isinstance(d_metrics, list) and d_metrics:
                discovered_metrics[svc_arg] = [str(m) for m in d_metrics[:16]]
        arg_desc = ",".join(arg_bits)
        if status == "empty":
            label = f"{t_name}({arg_desc})->empty(0,authorized)"
            _append_unique(contradicting, f"{t_name}({arg_desc}) returned 0 records (authorized, empty)", limit=4)
        else:
            label = f"{t_name}({arg_desc})->{status}({count})"
        _append_unique(completed_actions, label, limit=10)

    for res in tool_history:
        if res.status == ToolOutcomeStatus.UNAVAILABLE:
            unavailable_tool_names.add(res.tool_name)
            _append_unique(contradicting, f"{res.tool_name}: unavailable", limit=4)
        elif res.tool_name == "list_metrics" and res.status == ToolOutcomeStatus.OK and isinstance(res.output, Mapping):
            metrics_list = res.output.get("metrics") or []
            if isinstance(metrics_list, list):
                names = [
                    str(m.get("metric") or "").strip()
                    for m in metrics_list
                    if isinstance(m, Mapping) and str(m.get("metric") or "").strip()
                ]
                if names:
                    # Infer service from query cache or fallback to incident.source if single service
                    svc_key = next(
                        (
                            str((c.get("norm_args") or {}).get("service") or "")
                            for c in tool_query_cache.values()
                            if c.get("tool_name") == "list_metrics" and c.get("status") == "ok"
                            and (c.get("norm_args") or {}).get("service") not in discovered_metrics
                        ),
                        "",
                    )
                    if svc_key:
                        discovered_metrics[svc_key] = names[:16]

    if downstreams and error_codes:
        _append_unique(
            hypotheses,
            f"Downstream {', '.join(downstreams[:2])} errors ({', '.join(error_codes[:3])}) impacting {incident.source}",
            limit=4,
        )
    if tx_clue:
        _append_unique(
            hypotheses,
            "Order/payment state inconsistency or lock contention during reconciliation (verify current DB state vs incident-time)",
            limit=4,
        )
    if any(tok in (incident.signature or "").lower() for tok in ("error", "failure", "5%")):
        _append_unique(
            hypotheses,
            f"Alert condition on {incident.source} error/failure rate exceeded threshold",
            limit=4,
        )

    unresolved: list[str] = []
    if trace_ids and "get_traces" in authorized_tool_names and "get_traces" not in unavailable_tool_names and not any(t in checked_trace_ids for t in trace_ids):
        _append_unique(
            unresolved,
            f"Trace spans for trace_id={trace_ids[0]} not inspected -> call get_traces(service='{incident.source}', trace_id='{trace_ids[0]}', time_range=...)",
            limit=5,
        )
    elif "get_traces" in authorized_tool_names and "get_traces" not in unavailable_tool_names and not has_trace_checked and evidence:
        trace_target = next((ds for ds in downstreams if ds in allowed_services and "external" not in ds.lower()), incident.source)
        _append_unique(
            unresolved,
            f"Distributed traces not yet checked -> call get_traces(service='{trace_target}', time_range=...) to verify span-level latency/failure path",
            limit=5,
        )
    if tx_clue and "execute_readonly_sql" in authorized_tool_names and not has_db_record:
        tbl_hint = ", ".join(supabase_allowed_tables[:6]) if supabase_allowed_tables else "authorized tables"
        id_hint = f" correlated to identifier {order_ids[0]}" if order_ids else ""
        if has_db_schema and discovered_schemas:
            schema_hint = "; use the exact column names in discovered_schemas (do NOT re-call inspect_schema)"
        elif has_db_schema:
            schema_hint = "; use the verified schema and sort by the relevant timestamp"
        else:
            schema_hint = "; inspect_schema first to obtain valid column names"
        _append_unique(
            unresolved,
            f"Authoritative DB state{id_hint} not checked -> use execute_readonly_sql on an authorized table [{tbl_hint}]{schema_hint}",
            limit=5,
        )
    if code_clue and "get_file_contents" in authorized_tool_names and not has_code_excerpt:
        if listed_code_files:
            _append_unique(
                unresolved,
                f"Implementation code not yet read -> call get_file_contents on relevant file from {listed_code_files[:5]}",
                limit=5,
            )
        else:
            dir_hint = github_source_dirs[0] if github_source_dirs else "authorized source directory"
            _append_unique(
                unresolved,
                f"Source implementation not inspected -> call get_file_contents(path='{dir_hint}') to list files, then read target file",
                limit=5,
            )
    for ds in downstreams:
        if ds in allowed_services and ds not in queried_log_services and "search_logs" in authorized_tool_names:
            corr_hint = f", correlation_id='{correlation_ids[0]}'" if correlation_ids else ""
            _append_unique(
                unresolved,
                f"Downstream/backing '{ds}' logs not checked -> call search_logs(service='{ds}'{corr_hint})",
                limit=5,
            )
        if (
            ds in allowed_services
            and ds not in queried_deploy_services
            and "get_deployments" in authorized_tool_names
            and "get_deployments" not in unavailable_tool_names
            and not any(tok in ds.lower() for tok in ("external", "postgres", "redis", "gateway"))
            and (auth_clue or code_clue or ds in services)
        ):
            _append_unique(
                unresolved,
                f"Recent deployments for failing '{ds}' not checked -> call get_deployments(service='{ds}', time_range=...)",
                limit=5,
            )
        if (
            ds in allowed_services
            and ds not in queried_metric_services
            and "list_metrics" in authorized_tool_names
            and "list_metrics" not in unavailable_tool_names
            and "get_metrics" not in unavailable_tool_names
            and not any(tok in ds.lower() for tok in ("external", "gateway"))
        ):
            _append_unique(
                unresolved,
                f"Metrics for '{ds}' not checked -> call list_metrics(service='{ds}') then get_metrics on error/utilization metrics",
                limit=5,
            )
    # Surface unqueried demand/capacity/error metrics already discovered via list_metrics
    if "get_metrics" in authorized_tool_names and "get_metrics" not in unavailable_tool_names:
        for svc_m, avail_m in discovered_metrics.items():
            already_q = queried_metrics_by_service.get(svc_m, set())
            interesting = [
                m for m in avail_m
                if m.lower() not in already_q
                and any(tok in m.lower() for tok in ("request_rate", "concurrent", "401", "oom", "memory", "pool", "500", "error"))
            ]
            if interesting:
                _append_unique(
                    unresolved,
                    f"Discovered unqueried metrics for '{svc_m}': {interesting[:3]} -> call get_metrics to check demand/capacity/error correlation",
                    limit=5,
                )
    if any(tok in (incident.signature or "").lower() for tok in ("error", "fail")) and not has_matching_metric:
        if (
            ("get_metrics" in authorized_tool_names and "get_metrics" not in unavailable_tool_names)
            or ("get_alert_details" in authorized_tool_names and "get_alert_details" not in unavailable_tool_names)
        ):
            _append_unique(
                unresolved,
                f"Alert-matching error metric not yet measured -> call list_metrics(service='{incident.source}') / get_metrics",
                limit=5,
            )
    if lock_clue:
        live_diag_tools = [t for t in ("get_lock_waits", "get_slow_queries", "get_connection_stats") if t in authorized_tool_names]
        has_db_logs_tool = "get_database_logs" in authorized_tool_names
        if live_diag_tools and not has_db_lock_check:
            _append_unique(
                unresolved,
                f"Database lock/error signaled -> consider {'/'.join(live_diag_tools)} (query-time live view: useful for ongoing contention, inconclusive after recovery)",
                limit=4,
            )
        if has_db_logs_tool and not has_db_logs:
            _append_unique(
                unresolved,
                "Historical Postgres/API logs not checked -> call get_database_logs(log_source='postgres') to inspect incident-window DB errors",
                limit=4,
            )

    return {
        "symptoms": symptoms,
        "hypotheses": hypotheses,
        "supporting_evidence": supporting,
        "contradicting_evidence": contradicting,
        "unresolved_questions": unresolved,
        "discovered_schemas": discovered_schemas,
        "discovered_metrics": discovered_metrics,
        "listed_source_files": listed_code_files if (listed_code_files and not has_code_excerpt) else [],
        "correlation_ids": {
            "order_ids": order_ids,
            "trace_ids": trace_ids,
            "correlation_ids": correlation_ids,
            "payment_ids": payment_ids,
            "event_names": event_names,
            "error_codes": error_codes,
            "services": services,
        },
        "completed_actions": completed_actions,
    }


def format_investigation_plan_for_llm(
    plan: Mapping[str, Any] | None,
    *,
    include_supporting_evidence: bool = True,
) -> str:
    """Serialize compact investigation state for LLM context preservation across turns."""
    if not isinstance(plan, Mapping):
        return "{}"
    compact: dict[str, Any] = {}
    for key in (
        "symptoms",
        "hypotheses",
        "contradicting_evidence",
        "unresolved_questions",
        "listed_source_files",
        "completed_actions",
    ):
        val = plan.get(key)
        if val:
            compact[key] = val
    if include_supporting_evidence:
        supp = plan.get("supporting_evidence")
        if isinstance(supp, Sequence) and not isinstance(supp, str) and supp:
            compact_supp: list[str] = []
            for entry in supp[:8]:
                if isinstance(entry, str) and entry.startswith("{"):
                    try:
                        obj = json.loads(entry)
                        ev_id = obj.get("evidence_id") or ""
                        src = obj.get("source") or ""
                        summ = str(obj.get("summary") or "")[:90]
                        compact_supp.append(f"[{ev_id}] ({src}) {summ}".strip())
                        continue
                    except ValueError:
                        pass
                compact_supp.append(str(entry)[:120])
            compact["supporting_evidence"] = compact_supp
    disc_metrics = plan.get("discovered_metrics")
    if isinstance(disc_metrics, Mapping) and disc_metrics:
        compact["discovered_metrics"] = disc_metrics
    schemas = plan.get("discovered_schemas")
    if isinstance(schemas, Mapping) and schemas:
        compact["discovered_schemas"] = {
            str(tbl): ",".join(str(c) for c in cols[:32])
            for tbl, cols in list(schemas.items())[:8]
            if isinstance(cols, Sequence) and not isinstance(cols, str) and cols
        }
    corr = plan.get("correlation_ids")
    if isinstance(corr, Mapping):
        non_empty_corr = {k: v for k, v in corr.items() if v}
        if non_empty_corr:
            compact["correlation_ids"] = non_empty_corr
    return json.dumps(compact, separators=(",", ":"), default=str)
