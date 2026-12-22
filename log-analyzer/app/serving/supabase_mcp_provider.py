"""Capability mapping, SQL scope enforcement, and EvidenceRecord normalization for Supabase MCP."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Sequence

from app.serving.supabase_sql_policy import (
    BLOCKED_SCHEMAS,
    BLOCKED_TABLES,
    MAX_SQL_LIMIT,
    SQLValidationResult,
    normalize_identifier_list,
    validate_readonly_postgres_sql,
)
from app.shared.langsmith import sanitize_payload, sanitize_sensitive_text
from app.shared.schemas import EvidenceRecord

MAX_DB_ROWS_PER_CALL = 20
MAX_DB_COLUMNS_PER_ROW = 16
MAX_DB_SCHEMA_COLUMNS = 32
MAX_DB_CELL_CHARS = 240
MAX_DB_CONTENT_CHARS = 2000
MAX_DB_SCHEMA_CONTENT_CHARS = 6000

SUPABASE_MCP_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "inspect_schema": ("list_tables", "inspect_schema"),
    "get_connection_stats": ("execute_sql", "get_connection_stats"),
    "get_lock_waits": ("execute_sql", "get_lock_waits"),
    "get_slow_queries": ("execute_sql", "get_slow_queries"),
    "execute_readonly_sql": ("execute_sql", "execute_readonly_sql"),
    "get_database_logs": ("query_logs", "get_logs"),
    "get_database_advisors": ("get_advisors",),
}

_SENSITIVE_DB_COLUMN_FRAGMENTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "credential",
    "private_key",
    "authorization",
    "cookie",
    "ssn",
    "social_security",
    "credit_card",
    "card_number",
    "cvv",
    "cvc",
    "email",
    "phone",
)

_UNTRUSTED_DATA_TAG_RE = re.compile(
    r"<untrusted-data-[^>]*>\s*(.*?)\s*</untrusted-data-[^>]*>",
    re.DOTALL | re.IGNORECASE,
)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.DOTALL | re.IGNORECASE)
_TIMESTAMP_COLUMN_NAMES = (
    "created_at",
    "updated_at",
    "occurred_at",
    "paid_at",
    "reconciliation_started_at",
    "compensation_repaired_at",
    "timestamp",
    "logged_at",
    "ts",
)
_ALLOWED_LOG_SERVICES = frozenset({"postgres", "api"})
_ALLOWED_ADVISOR_TYPES = frozenset({"performance", "security", "health"})


class SupabaseMCPMappingError(ValueError):
    """The requested operation or discovered tool cannot be safely mapped."""


def select_supabase_remote_tool(
    capability: str,
    discovered_and_approved: set[str],
) -> str | None:
    """Return an actually discovered and approved remote Supabase MCP tool for a capability."""
    return next(
        (name for name in SUPABASE_MCP_CAPABILITIES.get(capability, ()) if name in discovered_and_approved),
        None,
    )


def _find_property(properties: Mapping[str, Any], candidates: tuple[str, ...]) -> str | None:
    return next((name for name in candidates if name in properties), None)


def _incident_log_window(request: Mapping[str, Any]) -> tuple[datetime, datetime]:
    value = request.get("time_range")
    if not isinstance(value, Mapping):
        raise SupabaseMCPMappingError("Database logs require the incident time_range.")
    try:
        start = datetime.fromisoformat(str(value.get("start") or "").replace("Z", "+00:00"))
        end = datetime.fromisoformat(str(value.get("end") or "").replace("Z", "+00:00"))
    except ValueError as exc:
        raise SupabaseMCPMappingError("Database log time_range must contain valid ISO timestamps.") from exc
    if start.tzinfo is None or end.tzinfo is None:
        raise SupabaseMCPMappingError("Database log time_range timestamps must include a timezone.")
    start = start.astimezone(timezone.utc)
    end = end.astimezone(timezone.utc)
    if start >= end:
        raise SupabaseMCPMappingError("Database log time_range.start must be earlier than time_range.end.")
    if end - start > timedelta(hours=24):
        raise SupabaseMCPMappingError("Database log time_range must not exceed 24 hours.")
    return start, end


def _iso_utc(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _server_sql_connection_stats() -> str:
    return (
        "SELECT COALESCE(state, 'unknown') AS state, "
        "COALESCE(wait_event_type, 'none') AS wait_event_type, "
        "COALESCE(wait_event, 'none') AS wait_event, "
        "count(*)::int AS session_count, "
        "round(max(EXTRACT(EPOCH FROM (now() - state_change)))::numeric, 3) AS max_state_age_seconds "
        "FROM pg_catalog.pg_stat_activity "
        "WHERE datname = current_database() "
        "GROUP BY state, wait_event_type, wait_event "
        "ORDER BY session_count DESC "
        "LIMIT 20"
    )


def _server_sql_lock_waits() -> str:
    return (
        "SELECT blocked.pid AS blocked_pid, "
        "blocked.state AS blocked_state, "
        "blocked.wait_event_type, "
        "blocked.wait_event, "
        "blocking.pid AS blocking_pid, "
        "blocking.state AS blocking_state, "
        "lock.locktype, "
        "lock.mode, "
        "lock.relation::regclass::text AS relation_name, "
        "round(EXTRACT(EPOCH FROM (now() - blocked.query_start))::numeric, 3) AS wait_seconds "
        "FROM pg_catalog.pg_locks lock "
        "JOIN pg_catalog.pg_stat_activity blocked ON blocked.pid = lock.pid "
        "LEFT JOIN pg_catalog.pg_stat_activity blocking ON blocking.pid = ANY(pg_blocking_pids(blocked.pid)) "
        "WHERE NOT lock.granted AND blocked.datname = current_database() "
        "ORDER BY wait_seconds DESC NULLS LAST "
        "LIMIT 20"
    )


def _server_sql_slow_queries(min_duration_ms: int = 500) -> str:
    bounded_ms = max(0, min(int(min_duration_ms), 300_000))
    return (
        "SELECT pid, state, wait_event_type, wait_event, query_start, state_change, "
        "round(EXTRACT(EPOCH FROM (now() - query_start))::numeric, 3) AS elapsed_seconds, "
        "left(query, 160) AS query_preview "
        "FROM pg_catalog.pg_stat_activity "
        f"WHERE datname = current_database() AND state = 'active' AND query_start IS NOT NULL "
        f"AND pid <> pg_backend_pid() "
        f"AND EXTRACT(EPOCH FROM (now() - query_start)) * 1000 >= {bounded_ms} "
        "ORDER BY elapsed_seconds DESC "
        "LIMIT 20"
    )


def build_supabase_remote_arguments(
    capability: str,
    tool_name: str,
    schema: Mapping[str, Any],
    request: Mapping[str, Any],
    integration_config: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build remote Supabase MCP arguments and diagnostic context from the discovered schema."""
    props = schema.get("properties")
    if not isinstance(props, Mapping):
        props = {}

    allowed_schemas = normalize_identifier_list(integration_config.get("allowed_schemas")) or ["public"]
    allowed_tables = normalize_identifier_list(
        integration_config.get("allowed_tables"), allow_qualified=True
    )
    project_ref = str(integration_config.get("project_ref") or "").strip().lower()
    args: dict[str, Any] = {}
    meta_ctx: dict[str, Any] = {
        "project_ref": project_ref,
        "allowed_schemas": allowed_schemas,
        "allowed_tables": allowed_tables,
        "diagnostic_purpose": str(request.get("purpose") or capability).strip()[:200],
    }

    ref_key = _find_property(props, ("project_id", "project_ref", "projectRef"))
    if ref_key and project_ref:
        args[ref_key] = project_ref

    if capability == "inspect_schema":
        requested_schemas = normalize_identifier_list(request.get("schemas")) or allowed_schemas
        unauthorized = [s for s in requested_schemas if s not in allowed_schemas]
        if unauthorized:
            raise SupabaseMCPMappingError(
                f"Requested schema(s) {unauthorized} are outside authorized schemas ({allowed_schemas})."
            )
        schemas_key = _find_property(props, ("schemas",))
        if schemas_key:
            args[schemas_key] = requested_schemas
        verbose_key = _find_property(props, ("verbose",))
        if verbose_key:
            args[verbose_key] = bool(request.get("verbose", True))
        meta_ctx["requested_schemas"] = requested_schemas
        meta_ctx["table_filter"] = str(request.get("table_filter") or "").strip().lower() or None

    elif capability in {"get_connection_stats", "get_lock_waits", "get_slow_queries"}:
        if tool_name == "execute_sql":
            sql_key = _find_property(props, ("query", "sql"))
            if not sql_key:
                raise SupabaseMCPMappingError("Discovered Supabase execute_sql tool has no query/sql argument.")
            if capability == "get_connection_stats":
                sql_text = _server_sql_connection_stats()
            elif capability == "get_lock_waits":
                sql_text = _server_sql_lock_waits()
            else:
                sql_text = _server_sql_slow_queries(int(request.get("min_duration_ms") or 500))
            args[sql_key] = sql_text
            meta_ctx["sanitized_query"] = sql_text
            meta_ctx["uses_diagnostic_view"] = True
        else:
            # Legacy/custom named diagnostic tool
            if capability == "get_slow_queries":
                min_key = _find_property(props, ("min_duration_ms", "threshold_ms"))
                if min_key and request.get("min_duration_ms") is not None:
                    args[min_key] = max(0, min(int(request["min_duration_ms"]), 300_000))
            meta_ctx["uses_diagnostic_view"] = True

    elif capability == "execute_readonly_sql":
        raw_sql = str(request.get("sql") or request.get("query") or "").strip()
        validation: SQLValidationResult = validate_readonly_postgres_sql(
            raw_sql,
            allowed_schemas=allowed_schemas,
            allowed_tables=allowed_tables,
            allow_diagnostic_views=True,
        )
        if not validation.allowed or not validation.normalized_sql:
            raise SupabaseMCPMappingError(validation.reason)
        sql_key = _find_property(props, ("query", "sql")) or ("query" if tool_name == "execute_sql" else "sql")
        args[sql_key] = validation.normalized_sql
        meta_ctx["sanitized_query"] = validation.normalized_sql
        meta_ctx["referenced_tables"] = list(validation.referenced_tables)
        meta_ctx["uses_diagnostic_view"] = validation.uses_diagnostic_view

    elif capability == "get_database_logs":
        start_utc, end_utc = _incident_log_window(request)
        start_value, end_value = _iso_utc(start_utc), _iso_utc(end_utc)
        raw_log_source = request.get("log_source") if request.get("log_source") is not None else request.get("service")
        service = str(raw_log_source or "postgres").strip().lower()
        raw_allowed_sources = integration_config.get("allowed_log_sources")
        if isinstance(raw_allowed_sources, str):
            raw_allowed_sources = [s.strip().lower() for s in raw_allowed_sources.split(",") if s.strip()]
        elif isinstance(raw_allowed_sources, (list, tuple, set, frozenset)):
            raw_allowed_sources = [str(s).strip().lower() for s in raw_allowed_sources if str(s).strip()]
        else:
            raw_allowed_sources = []
        allowed_sources = (set(raw_allowed_sources) & _ALLOWED_LOG_SERVICES) or set(_ALLOWED_LOG_SERVICES)
        if service not in allowed_sources:
            raise SupabaseMCPMappingError(
                f"Database log source {service!r} is not allowed; permitted: {sorted(allowed_sources)}."
            )
        log_source = "postgres_logs" if service == "postgres" else "edge_logs"
        meta_ctx["log_source"] = log_source
        if tool_name == "get_logs":
            svc_key = _find_property(props, ("service",)) or "service"
            start_key = _find_property(props, ("iso_timestamp_start", "start", "start_time", "startTime", "from"))
            end_key = _find_property(props, ("iso_timestamp_end", "end", "end_time", "endTime", "to"))
            if not start_key or not end_key:
                raise SupabaseMCPMappingError("Discovered Supabase log tool cannot enforce the incident time range.")
            args[svc_key] = service
            args[start_key] = start_value
            args[end_key] = end_value
            meta_ctx["sanitized_query"] = f"get_logs(service={service})"
        else:
            sql_key = _find_property(props, ("sql", "query")) or "sql"
            args[sql_key] = (
                f"SELECT timestamp, event_message, source FROM logs "
                f"WHERE source = '{log_source}' "
                f"AND timestamp >= '{start_value}' AND timestamp <= '{end_value}' "
                f"ORDER BY timestamp DESC LIMIT {MAX_SQL_LIMIT}"
            )
            start_key = _find_property(props, ("iso_timestamp_start", "start"))
            end_key = _find_property(props, ("iso_timestamp_end", "end"))
            if start_key:
                args[start_key] = start_value
            if end_key:
                args[end_key] = end_value
            meta_ctx["sanitized_query"] = args[sql_key]
            meta_ctx["time_range"] = {"start": start_value, "end": end_value}

    elif capability == "get_database_advisors":
        advisor_type = str(request.get("advisor_type") or "performance").strip().lower()
        if advisor_type not in _ALLOWED_ADVISOR_TYPES:
            raise SupabaseMCPMappingError(
                f"Advisor type {advisor_type!r} is invalid; expected 'performance' or 'security'."
            )
        type_key = _find_property(props, ("type", "advisor_type", "category"))
        if type_key:
            args[type_key] = advisor_type
        meta_ctx["advisor_type"] = advisor_type
        meta_ctx["sanitized_query"] = f"get_advisors(type={advisor_type})"

    else:
        raise SupabaseMCPMappingError(f"Unsupported Supabase capability {capability!r}.")

    required = schema.get("required") or []
    missing = [name for name in required if name not in args]
    if missing:
        raise SupabaseMCPMappingError(
            "Discovered Supabase MCP tool requires unsupported arguments: " + ", ".join(map(str, missing))
        )
    return args, meta_ctx


def _unwrap_supabase_payload(response: Mapping[str, Any]) -> Any:
    """Safely parse structured JSON or <untrusted-data-...> wrapped MCP text content."""
    candidates: list[Any] = []
    if response.get("structured_content") is not None:
        candidates.append(response["structured_content"])
    for block in response.get("text_content") or []:
        candidates.append(block)

    for candidate in candidates:
        if (
            isinstance(candidate, Mapping)
            and set(candidate.keys()) == {"result"}
            and isinstance(candidate.get("result"), str)
        ):
            candidate = candidate["result"]
        if isinstance(candidate, (list, dict)):
            return candidate
        if not isinstance(candidate, str):
            continue
        text = candidate.strip()
        if not text:
            continue
        # Extract content inside Supabase MCP's <untrusted-data-UUID> wrapper if present.
        tag_match = _UNTRUSTED_DATA_TAG_RE.search(text)
        if tag_match:
            text = tag_match.group(1).strip()
        fence_match = _CODE_FENCE_RE.search(text)
        if fence_match:
            text = fence_match.group(1).strip()
        try:
            parsed = json.loads(text)
            if isinstance(parsed, str):
                try:
                    nested = json.loads(parsed)
                    return nested
                except (TypeError, ValueError):
                    return parsed
            return parsed
        except (TypeError, ValueError):
            # Try scanning for first JSON array/object in wrapper prose
            decoder = json.JSONDecoder()
            for idx, ch in enumerate(text):
                if ch in "[{":
                    try:
                        parsed, _ = decoder.raw_decode(text[idx:])
                        return parsed
                    except (TypeError, ValueError):
                        continue
            continue
    return None


def _is_sensitive_db_column(col_name: str) -> bool:
    lowered = col_name.strip().lower()
    return any(frag in lowered for frag in _SENSITIVE_DB_COLUMN_FRAGMENTS)


def _sanitize_db_value(
    value: Any,
    extra_secrets: Sequence[str] = (),
    *,
    max_list_items: int = 12,
) -> Any:
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        cleaned = _UNTRUSTED_DATA_TAG_RE.sub(r"\1", value)
        cleaned = "".join(ch for ch in cleaned if ch == "\n" or ch == "\t" or ord(ch) >= 32)
        cleaned = sanitize_sensitive_text(cleaned, extra_secrets=extra_secrets)
        if len(cleaned) > MAX_DB_CELL_CHARS:
            return cleaned[: MAX_DB_CELL_CHARS - 3] + "..."
        return cleaned
    if isinstance(value, Mapping):
        return _sanitize_db_row(value, extra_secrets=extra_secrets)
    if isinstance(value, list):
        return [
            _sanitize_db_value(item, extra_secrets=extra_secrets, max_list_items=max_list_items)
            for item in value[:max_list_items]
        ]
    return _sanitize_db_value(str(value), extra_secrets=extra_secrets, max_list_items=max_list_items)


def _sanitize_db_row(
    row: Mapping[str, Any],
    extra_secrets: Sequence[str] = (),
    *,
    max_list_items_by_key: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in list(row.items())[:MAX_DB_COLUMNS_PER_ROW]:
        col = str(key).strip()
        if not col:
            continue
        if _is_sensitive_db_column(col):
            cleaned[col] = "[REDACTED]"
            continue
        list_cap = (max_list_items_by_key or {}).get(col.lower(), 12)
        cleaned[col] = _sanitize_db_value(val, extra_secrets=extra_secrets, max_list_items=list_cap)
    return sanitize_payload(cleaned, extra_secrets=extra_secrets)


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        numeric = float(value)
        if numeric > 10**17:
            numeric /= 1_000_000_000
        elif numeric > 10**14:
            numeric /= 1_000_000
        elif numeric > 10**11:
            numeric /= 1_000
        try:
            return datetime.fromtimestamp(numeric, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", text):
            return _parse_timestamp(float(text))
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def _split_schema_and_table(
    raw_schema: Any,
    raw_table: Any,
    *,
    default_schema: str = "public",
) -> tuple[str, str | None]:
    """Normalize schema and table names without duplicating schema prefixes."""
    schema_text = str(raw_schema or "").strip().lower()
    table_text = str(raw_table or "").strip().lower()
    if not table_text:
        return schema_text or default_schema, None
    if "." in table_text:
        tbl_schema, tbl_name = table_text.split(".", 1)
        tbl_schema = tbl_schema.strip()
        tbl_name = tbl_name.strip()
        if not schema_text or schema_text == tbl_schema:
            return tbl_schema or default_schema, tbl_name or None
        return schema_text, tbl_name or None
    return schema_text or default_schema, table_text


def _extract_rows(unwrapped: Any) -> list[dict[str, Any]]:
    if isinstance(unwrapped, list):
        return [dict(item) for item in unwrapped if isinstance(item, Mapping)]
    if isinstance(unwrapped, Mapping):
        for key in ("rows", "tables", "result", "results", "data", "advisors", "lints", "logs"):
            if key not in unwrapped:
                continue
            nested = unwrapped.get(key)
            if isinstance(nested, list):
                return [dict(item) for item in nested if isinstance(item, Mapping)]
            if isinstance(nested, Mapping):
                return _extract_rows(nested)
            if nested is None:
                return []
        if unwrapped:
            return [dict(unwrapped)]
    return []


def normalize_supabase_response(
    capability: str,
    tool_name: str,
    response: Mapping[str, Any],
    *,
    project_id: str | None = None,
    integration_id: str | None = None,
    integration_config: Mapping[str, Any] | None = None,
    context: Mapping[str, Any] | None = None,
    max_records: int = MAX_DB_ROWS_PER_CALL,
    extra_secrets: Sequence[str] = (),
) -> tuple[list[EvidenceRecord], dict[str, Any]]:
    """Normalize a Supabase MCP response into deterministic, provenance-bearing EvidenceRecords."""
    if response.get("is_error"):
        return [], {"result_row_count": 0, "returned_row_count": 0, "truncated": False}

    unwrapped = _unwrap_supabase_payload(response)
    raw_rows = _extract_rows(unwrapped)
    cfg = dict(integration_config or {})
    ctx = dict(context or {})
    allowed_schemas = set(normalize_identifier_list(cfg.get("allowed_schemas")) or ["public"])
    allowed_tables = set(normalize_identifier_list(cfg.get("allowed_tables"), allow_qualified=True))
    project_ref = str(cfg.get("project_ref") or ctx.get("project_ref") or "").strip().lower() or None

    # Scope-filter schema inspection results so unauthorized/blocked tables never reach model context.
    if capability == "inspect_schema":
        table_filter = str(ctx.get("table_filter") or "").strip().lower()
        filtered_rows: list[dict[str, Any]] = []
        for row in raw_rows:
            raw_schema = row.get("schema") or row.get("table_schema")
            raw_table = row.get("name") or row.get("table_name")
            schema_name, table_name = _split_schema_and_table(raw_schema, raw_table, default_schema="public")
            if not table_name:
                continue
            if schema_name in BLOCKED_SCHEMAS or table_name in BLOCKED_TABLES:
                continue
            if schema_name not in allowed_schemas:
                continue
            full_name = f"{schema_name}.{table_name}"
            if allowed_tables and table_name not in allowed_tables and full_name not in allowed_tables:
                continue
            if table_filter and table_filter not in table_name and table_filter not in full_name:
                continue
            normalized_row = dict(row)
            normalized_row["schema"] = schema_name
            normalized_row["name"] = table_name
            filtered_rows.append(normalized_row)
        raw_rows = filtered_rows

    total_rows = len(raw_rows)
    bounded_rows = raw_rows[: max(1, min(int(max_records), MAX_DB_ROWS_PER_CALL))]
    truncated = bool(response.get("truncated")) or total_rows > len(bounded_rows)

    records: list[EvidenceRecord] = []
    seen_digests: set[str] = set()
    ref_tables = list(ctx.get("referenced_tables") or [])
    default_schema = allowed_schemas and next(iter(sorted(allowed_schemas))) or "public"
    default_table = ref_tables[0] if len(ref_tables) == 1 else None
    if default_table:
        default_schema, default_table = _split_schema_and_table(default_schema, default_table, default_schema=default_schema)

    schema_list_caps = (
        {"columns": MAX_DB_SCHEMA_COLUMNS, "column_definitions": MAX_DB_SCHEMA_COLUMNS}
        if capability == "inspect_schema"
        else None
    )
    for row in bounded_rows:
        safe_row = _sanitize_db_row(
            row,
            extra_secrets=extra_secrets,
            max_list_items_by_key=schema_list_caps,
        )
        if not safe_row:
            continue

        row_schema, row_table = _split_schema_and_table(
            safe_row.get("schema") or safe_row.get("table_schema") or default_schema,
            safe_row.get("name") or safe_row.get("table_name") or default_table,
            default_schema=default_schema or "public",
        )

        timestamp: datetime | None = None
        timestamp_field: str | None = None
        for ts_col in _TIMESTAMP_COLUMN_NAMES:
            if ts_col in safe_row and safe_row[ts_col] not in (None, ""):
                timestamp = _parse_timestamp(safe_row[ts_col])
                if timestamp is not None:
                    timestamp_field = ts_col
                    break

        transaction_created_dt = _parse_timestamp(safe_row.get("created_at"))
        transaction_created_at = (
            transaction_created_dt.isoformat().replace("+00:00", "Z")
            if transaction_created_dt is not None
            else None
        )
        record_updated_dt = None
        for upd_col in ("updated_at", "reconciliation_started_at", "compensation_repaired_at"):
            if safe_row.get(upd_col) not in (None, ""):
                record_updated_dt = _parse_timestamp(safe_row.get(upd_col))
                if record_updated_dt is not None:
                    break
        record_updated_at = (
            record_updated_dt.isoformat().replace("+00:00", "Z")
            if record_updated_dt is not None
            else None
        )
        current_observed_status = None
        timestamp_semantics: str | None = None
        status_semantics: str | None = None
        advisor_metadata: dict[str, Any] = {}

        if capability == "inspect_schema":
            source_type = "db_schema"
            observation_kind = "schema_metadata"
            # Schema definitions are metadata, not historical incident events.
            timestamp = None
            timestamp_field = None
            column_definitions: list[dict[str, Any]] = []
            for column in safe_row.get("columns") or []:
                if isinstance(column, Mapping):
                    name = column.get("name") or column.get("column_name")
                    if not name:
                        continue
                    definition: dict[str, Any] = {"name": str(name)}
                    col_type = column.get("type") or column.get("data_type") or column.get("udt_name")
                    if col_type:
                        definition["type"] = str(col_type)
                    nullable = column.get("nullable", column.get("is_nullable"))
                    if nullable is not None:
                        definition["nullable"] = nullable
                    primary = column.get("primary_key", column.get("is_primary_key"))
                    if primary is not None:
                        definition["primary_key"] = primary
                    column_definitions.append(definition)
                elif isinstance(column, str) and column.strip():
                    column_definitions.append({"name": column.strip()})
            col_names = [str(column["name"]) for column in column_definitions]
            summary = f"Schema {row_schema}.{row_table or 'table'}" + (
                f" ({len(col_names)} columns: {', '.join(col_names[:12])})" if col_names else ""
            )
            advisor_metadata = {"column_definitions": column_definitions} if column_definitions else {}
            source = f"supabase:{row_schema}.{row_table}" if row_table else f"supabase:{row_schema}"
        elif capability == "get_database_advisors":
            source_type = "db_advisor"
            observation_kind = "current_performance_diagnostics"
            advisor_type = str(ctx.get("advisor_type") or safe_row.get("facing") or "advisor").strip().lower()
            advisor_name = safe_row.get("name")
            title = safe_row.get("title") or advisor_name or "advisor finding"
            level = str(safe_row.get("level") or safe_row.get("severity") or "").strip().upper()
            detail_text = str(safe_row.get("detail") or safe_row.get("description") or "").strip()
            summary = f"Supabase {advisor_type} advisor" + (f" [{level}]" if level else "") + f": {title}"
            if detail_text:
                summary += f" — {detail_text}"
            source = f"supabase:{project_ref or 'db'}:get_database_advisors"
            advisor_metadata = {
                "diagnostic_kind": "database_advisor",
                "advisor_type": advisor_type,
                "advisor_name": advisor_name,
                "advisor_level": level or None,
                "advisor_categories": safe_row.get("categories"),
                "advisor_remediation": safe_row.get("remediation"),
            }
        elif capability in {"get_connection_stats", "get_lock_waits", "get_slow_queries"}:
            source_type = "db_diagnostic"
            observation_kind = "current_performance_diagnostics"
            if capability == "get_connection_stats":
                summary = (
                    f"DB connections state={safe_row.get('state', 'unknown')} "
                    f"wait={safe_row.get('wait_event_type', 'none')}/{safe_row.get('wait_event', 'none')} "
                    f"count={safe_row.get('session_count', '?')}"
                )
            elif capability == "get_lock_waits":
                summary = (
                    f"DB lock wait relation={safe_row.get('relation_name', 'unknown')} "
                    f"mode={safe_row.get('mode', '?')} wait_s={safe_row.get('wait_seconds', '?')}"
                )
            else:
                summary = (
                    f"Active slow DB query pid={safe_row.get('pid', '?')} "
                    f"elapsed_s={safe_row.get('elapsed_seconds', '?')} "
                    f"wait={safe_row.get('wait_event', 'none')}"
                )
            source = f"supabase:{project_ref or 'db'}:{capability}"
        elif capability == "get_database_logs":
            source_type = "db_log"
            observation_kind = "historical_database_logs"
            log_source = str(safe_row.get("source") or ctx.get("log_source") or "postgres_logs").strip().lower()
            msg = safe_row.get("event_message") or safe_row.get("message") or safe_row.get("msg") or "database log entry"
            summary = f"[{log_source}] {str(msg)}"[:240]
            source = f"supabase:{project_ref or 'db'}:{log_source}"
            advisor_metadata = {"log_source": log_source}
        else:
            source_type = "db_record"
            uses_diag_view = bool(ctx.get("uses_diagnostic_view"))
            if uses_diag_view:
                observation_kind = "current_performance_diagnostics"
            elif timestamp is not None:
                observation_kind = "historical_transaction_record"
            else:
                observation_kind = "current_database_state"
            if safe_row.get("status") not in (None, ""):
                current_observed_status = safe_row.get("status")
                status_semantics = "current_observed_status"
            elif safe_row.get("state") not in (None, ""):
                current_observed_status = safe_row.get("state")
                status_semantics = "current_observed_status"
            if timestamp_field == "created_at":
                timestamp_semantics = "transaction_created_at"
            elif timestamp_field in {"updated_at", "reconciliation_started_at", "compensation_repaired_at"}:
                timestamp_semantics = "record_updated_at"
            elif timestamp_field:
                timestamp_semantics = "record_timestamp"

            bits: list[str] = []
            for label_key in ("order_id", "id", "sku", "total", "amount", "available", "quantity"):
                if safe_row.get(label_key) not in (None, ""):
                    bits.append(f"{label_key}={safe_row[label_key]}")
            prefix = f"{row_schema}.{row_table}" if row_table else "SQL result"
            qualifiers: list[str] = []
            if transaction_created_at:
                qualifiers.append(f"created_at={transaction_created_at}")
            if current_observed_status is not None:
                qualifiers.append(f"current status={current_observed_status}")
            qual_text = f" ({'; '.join(qualifiers)})" if qualifiers else ""
            summary = f"{prefix}{qual_text}: " + (
                ", ".join(bits[:5]) if bits else ", ".join(f"{k}={v}" for k, v in list(safe_row.items())[:4])
            )
            source = f"supabase:{row_schema}.{row_table}" if row_table else f"supabase:{project_ref or 'db'}"

        canonical = json.dumps(
            {
                "capability": capability,
                "schema": row_schema,
                "table": row_table,
                "row": safe_row,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        digest = hashlib.sha256(f"supabase-mcp:{tool_name}:{canonical}".encode()).hexdigest()[:20]
        if digest in seen_digests:
            continue
        seen_digests.add(digest)

        numeric_value = None
        for num_k in ("total", "amount", "available", "quantity", "session_count", "wait_seconds", "elapsed_seconds"):
            if isinstance(safe_row.get(num_k), (int, float)) and not isinstance(safe_row.get(num_k), bool):
                numeric_value = safe_row[num_k]
                break

        content_payload: dict[str, Any] = {
            "observation_kind": observation_kind,
            "schema": row_schema,
            "table": row_table,
            "row": safe_row,
        }
        if capability == "inspect_schema" and advisor_metadata.get("column_definitions"):
            content_payload["column_definitions"] = advisor_metadata["column_definitions"]
        if timestamp_field:
            content_payload["timestamp_field"] = timestamp_field
        if transaction_created_at:
            content_payload["transaction_created_at"] = transaction_created_at
        if record_updated_at:
            content_payload["record_updated_at"] = record_updated_at
        if current_observed_status is not None:
            content_payload["current_observed_status"] = current_observed_status
        metadata: dict[str, Any] = {
            "provider": "supabase-mcp",
            "remote_tool": tool_name,
            "provenance": "mcp",
            "untrusted_data": True,
            "project_id": project_id,
            "project_ref": project_ref,
            "integration_id": integration_id,
            "schema_name": row_schema,
            "table_name": row_table,
            "sanitized_query": ctx.get("sanitized_query"),
            "diagnostic_purpose": ctx.get("diagnostic_purpose") or capability,
            "observation_kind": observation_kind,
            "timestamp_field": timestamp_field,
            "timestamp_semantics": timestamp_semantics,
            "transaction_created_at": transaction_created_at,
            "record_updated_at": record_updated_at,
            "current_observed_status": current_observed_status,
            "status_semantics": status_semantics,
            "order_id": safe_row.get("order_id") or (safe_row.get("id") if row_table == "orders" else None),
            "transaction_id": safe_row.get("transaction_id") or safe_row.get("payment_id") or (safe_row.get("id") if row_table == "payments" else None),
            "payment_id": safe_row.get("payment_id") or (safe_row.get("id") if row_table == "payments" else None),
            "correlation_id": safe_row.get("correlation_id"),
            "sku": safe_row.get("sku"),
            "status": safe_row.get("status") or safe_row.get("state") or safe_row.get("level"),
            "value": numeric_value,
            "result_row_count": total_rows,
            "returned_row_count": len(bounded_rows),
            "truncated": truncated,
            **advisor_metadata,
        }
        records.append(
            EvidenceRecord(
                evidence_id=f"ev-sbm-{digest}",
                source_type=source_type,
                source=sanitize_sensitive_text(source, extra_secrets=extra_secrets)[:120],
                timestamp=timestamp,
                summary=sanitize_sensitive_text(summary, extra_secrets=extra_secrets)[:240],
                content=sanitize_sensitive_text(
                    json.dumps(content_payload, ensure_ascii=False, default=str),
                    extra_secrets=extra_secrets,
                )[: (MAX_DB_SCHEMA_CONTENT_CHARS if capability == "inspect_schema" else MAX_DB_CONTENT_CHARS)],
                metadata={k: v for k, v in metadata.items() if v is not None},
            )
        )

    return records, {
        "result_row_count": total_rows,
        "returned_row_count": len(bounded_rows),
        "truncated": truncated,
    }
