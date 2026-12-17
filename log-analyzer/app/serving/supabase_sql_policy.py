"""PostgreSQL-compatible AST SQL authorization and safety policy for Supabase MCP.

Supported read-only SQL subset
------------------------------
- Single statement only (no `;`-separated multi-statements).
- Top-level statement must be ``SELECT`` (including non-recursive ``WITH`` CTEs)
  or set operations (``UNION``, ``UNION ALL``, ``INTERSECT``, ``EXCEPT``) whose
  branches are valid ``SELECT`` statements.
- Joins: ``INNER``, ``LEFT``, ``RIGHT``, ``FULL`` joins with ``ON`` or ``USING``
  (up to 4 joins per query); ``CROSS JOIN`` is rejected.
- Projections, filters, grouping, ordering: standard column/literal/comparison/
  boolean expressions and an explicit allowlist of safe aggregate, string,
  math, date/time, JSON, window, and read-only relation-size functions.
- Bounds: non-aggregate queries must include a positive integer ``LIMIT <= 50``
  (and optional ``OFFSET <= 500``); ``LIMIT ALL`` is rejected.
- Targets: tables in the project's configured ``allowed_schemas`` (default
  ``public``) and optional ``allowed_tables``, plus an explicit narrow policy
  for PostgreSQL diagnostic views (``pg_stat_activity``, ``pg_locks``,
  ``pg_stat_user_tables``, ``pg_statio_user_tables``, ``pg_indexes``,
  ``pg_stat_statements``, ``information_schema.tables``,
  ``information_schema.columns``).

Explicitly rejected & limitations
---------------------------------
- Any mutation, DDL, DCL, TCL, ``COPY``, ``DO``, ``CALL``, ``EXECUTE``,
  ``SET``, ``SHOW``, ``EXPLAIN``, ``SELECT ... INTO``, or locking clauses
  (``FOR UPDATE``, ``FOR SHARE``, etc.) anywhere in the AST including CTEs.
- ``WITH RECURSIVE`` queries, ``CROSS JOIN``, >4 joins, or >4 CTEs.
- Blocked schemas (``auth``, ``storage``, ``vault``, ``pg_temp``, ``pg_toast``,
  ``pgsodium``, ``extensions``, ``supabase_functions``, ``supabase_migrations``,
  ``realtime``, ``graphql``, ``graphql_public``, ``net``, ``cron``, etc.).
- Blocked auth/secret/foreign-data/IncidentLens platform tables.
- Any function not on the explicit allowlist (including ``pg_sleep``,
  ``pg_read_file``, ``lo_import``, ``dblink``, user-defined functions, etc.).
- Fails closed whenever ``sqlglot`` cannot parse cleanly into the supported
  PostgreSQL AST forms.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Iterable, Mapping
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import sqlglot
from sqlglot import exp

MAX_SQL_LENGTH = 4000
MAX_SQL_LIMIT = 50
MAX_SQL_OFFSET = 500
MAX_SQL_JOINS = 4
MAX_SQL_CTES = 4

OFFICIAL_SUPABASE_MCP_HOST = "mcp.supabase.com"
ALLOWED_SUPABASE_FEATURES = frozenset({"database", "debugging"})
FORBIDDEN_SUPABASE_FEATURES = frozenset(
    {"account", "branching", "development", "docs", "functions", "storage"}
)

# Schemas that customer-app investigation SQL may never query directly.
BLOCKED_SCHEMAS: frozenset[str] = frozenset(
    {
        "auth",
        "storage",
        "vault",
        "pg_temp",
        "pg_toast",
        "pgsodium",
        "pgsodium_masks",
        "pgbouncer",
        "supabase_functions",
        "supabase_migrations",
        "realtime",
        "_realtime",
        "_analytics",
        "extensions",
        "graphql",
        "graphql_public",
        "net",
        "cron",
        "repack",
        "pg_catalog",
        "information_schema",
    }
)

# Narrow explicit allowlist of PostgreSQL diagnostic views permitted by policy.
ALLOWED_DIAGNOSTIC_VIEWS: frozenset[str] = frozenset(
    {
        "pg_stat_activity",
        "pg_locks",
        "pg_stat_user_tables",
        "pg_statio_user_tables",
        "pg_indexes",
        "pg_stat_statements",
        "pg_catalog.pg_stat_activity",
        "pg_catalog.pg_locks",
        "pg_catalog.pg_stat_user_tables",
        "pg_catalog.pg_statio_user_tables",
        "pg_catalog.pg_indexes",
        "pg_catalog.pg_stat_statements",
        "information_schema.tables",
        "information_schema.columns",
    }
)

# Sensitive system catalogs, secret/auth stores, foreign data sources, and
# IncidentLens platform tables that must never be queried by investigation tools.
BLOCKED_TABLES: frozenset[str] = frozenset(
    {
        "pg_authid",
        "pg_shadow",
        "pg_roles",
        "pg_user",
        "pg_user_mapping",
        "pg_user_mappings",
        "pg_hba_file_rules",
        "pg_file_settings",
        "pg_config",
        "pg_seclabel",
        "pg_shseclabel",
        "pg_largeobject",
        "pg_largeobject_metadata",
        "pg_subscription",
        "pg_publication",
        "pg_replication_slots",
        "pg_stat_replication",
        "pg_foreign_data_wrapper",
        "pg_foreign_server",
        "pg_foreign_table",
        "foreign_data_wrappers",
        "foreign_servers",
        "foreign_tables",
        "user_mappings",
        # Auth / credential / secret / PII tables
        "users",
        "user_accounts",
        "passwords",
        "tokens",
        "api_keys",
        "credentials",
        "secrets",
        "secret_keys",
        "sessions",
        "refresh_tokens",
        "cards",
        "credit_cards",
        # IncidentLens platform tables (defense-in-depth isolation)
        "projects",
        "project_integrations",
        "investigation_rules",
        "agent_safety_policies",
        "alert_monitors",
        "incident_alert_events",
        "ingested_logs",
        "scenario_investigations",
        "alembic_version",
        "schema_migrations",
    }
)

# Explicit allowlist of safe read-only SQL functions.
ALLOWED_SQL_FUNCTIONS: frozenset[str] = frozenset(
    {
        # Aggregates
        "count",
        "sum",
        "avg",
        "min",
        "max",
        "bool_and",
        "bool_or",
        "array_agg",
        "string_agg",
        "json_agg",
        "jsonb_agg",
        # Conditional & null handling
        "coalesce",
        "nullif",
        "greatest",
        "least",
        "cast",
        "try_cast",
        # String & formatting
        "lower",
        "upper",
        "trim",
        "btrim",
        "ltrim",
        "rtrim",
        "length",
        "char_length",
        "character_length",
        "substring",
        "substr",
        "left",
        "right",
        "replace",
        "split_part",
        "concat",
        "concat_ws",
        "to_char",
        # Numeric
        "round",
        "ceil",
        "ceiling",
        "floor",
        "abs",
        # Date / time
        "now",
        "current_timestamp",
        "current_date",
        "date_trunc",
        "timestamp_trunc",
        "date_part",
        "extract",
        "age",
        "timezone",
        "to_timestamp",
        # JSON / array
        "json_extract_path",
        "json_extract_path_text",
        "jsonb_extract_path",
        "jsonb_extract_path_text",
        "jsonb_array_length",
        "json_array_length",
        "array_length",
        "cardinality",
        # Safe read-only diagnostic helpers
        "current_database",
        "pg_backend_pid",
        "pg_table_size",
        "pg_total_relation_size",
        "pg_relation_size",
        "pg_indexes_size",
        "pg_size_pretty",
        "pg_blocking_pids",
        # Window functions
        "row_number",
        "rank",
        "dense_rank",
        "lag",
        "lead",
    }
)

_DISALLOWED_AST_TYPES = (
    exp.Insert,
    exp.Update,
    exp.Delete,
    exp.Merge,
    exp.Create,
    exp.Drop,
    exp.Alter,
    exp.TruncateTable,
    exp.Grant,
    exp.Revoke,
    exp.Command,
    exp.Transaction,
    exp.Commit,
    exp.Rollback,
    exp.Set,
    exp.Use,
    exp.Show,
    exp.Copy,
    exp.Pragma,
    exp.Into,
    exp.Lock,
    exp.Values,
)

_AGGREGATE_AST_TYPES = (exp.Count, exp.Sum, exp.Avg, exp.Min, exp.Max)
_IDENTIFIER_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,62}$")
_PROJECT_REF_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


@dataclass(frozen=True)
class SQLValidationResult:
    """Result of PostgreSQL AST validation."""

    allowed: bool
    reason: str
    normalized_sql: str | None = None
    referenced_tables: tuple[str, ...] = ()
    uses_diagnostic_view: bool = False
    rejection_kind: str = "security"


def extract_project_ref_from_dsn(dsn: str | None) -> str | None:
    """Extract a Supabase project reference from a PostgreSQL DSN if present."""
    cleaned = str(dsn or "").strip()
    if not cleaned:
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    username = (parsed.username or "").strip().lower()
    if username.startswith("postgres."):
        ref = username.split(".", 1)[1].strip()
        if ref:
            return ref
    host = (parsed.hostname or "").strip().lower()
    if host.startswith("db.") and host.endswith(".supabase.co"):
        parts = host.split(".")
        if len(parts) >= 4 and parts[1]:
            return parts[1]
    return None


def platform_database_project_ref() -> str | None:
    """Return the Supabase project_ref of IncidentLens's own DATABASE_URL, if any."""
    return extract_project_ref_from_dsn(os.getenv("DATABASE_URL"))


def platform_database_host() -> str | None:
    """Return the normalized hostname of IncidentLens's own DATABASE_URL, if any."""
    cleaned = str(os.getenv("DATABASE_URL") or "").strip()
    if not cleaned:
        return None
    try:
        parsed = urlparse(cleaned)
    except ValueError:
        return None
    return (parsed.hostname or "").strip().lower() or None


def normalize_identifier_list(value: object, *, allow_qualified: bool = False) -> list[str]:
    """Normalize comma-separated or list-formatted schema/table scope entries."""
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = [str(part).strip() for part in value if str(part).strip()]
    else:
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for raw in items:
        lowered = raw.lower()
        if allow_qualified and "." in lowered:
            parts = lowered.split(".", 1)
            if not all(_IDENTIFIER_RE.fullmatch(part) for part in parts):
                raise ValueError(f"Invalid qualified table identifier: {raw!r}")
        elif not _IDENTIFIER_RE.fullmatch(lowered):
            raise ValueError(f"Invalid SQL identifier: {raw!r}")
        if lowered not in seen:
            seen.add(lowered)
            cleaned.append(lowered)
    return cleaned


def validate_and_normalize_supabase_config(
    config: Mapping[str, Any],
    *,
    require_endpoint: bool = True,
) -> dict[str, Any]:
    """Validate project scoping, read-only enforcement, and platform DB isolation."""
    normalized = dict(config)
    raw_ref = str(normalized.get("project_ref") or "").strip().lower()
    endpoint = str(normalized.get("endpoint") or "").strip()

    if endpoint:
        parsed = urlparse(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
            raise ValueError("Supabase MCP endpoint must be an HTTP(S) URL without embedded credentials or fragments.")
        host = parsed.hostname.lower()
        qs = parse_qs(parsed.query, keep_blank_values=True)

        query_ref = str((qs.get("project_ref") or [""])[0] or "").strip().lower()
        if query_ref and raw_ref and query_ref != raw_ref:
            raise ValueError("Endpoint project_ref query parameter does not match the configured Supabase project reference.")
        effective_ref = raw_ref or query_ref
        if not effective_ref:
            raise ValueError("Supabase project reference (project_ref) is required.")
        if not _PROJECT_REF_RE.fullmatch(effective_ref):
            raise ValueError("Supabase project_ref must be an alphanumeric/hyphen project reference.")

        # Reject accessing IncidentLens's own platform database project or host
        platform_ref = platform_database_project_ref()
        if platform_ref and effective_ref == platform_ref:
            raise ValueError("Supabase integration cannot target the IncidentLens platform database project.")
        platform_host = platform_database_host()
        if platform_host and host == platform_host:
            raise ValueError("Supabase MCP endpoint cannot target the IncidentLens platform database host.")

        # Enforce read-only mode in backend configuration
        ro_vals = [str(v).strip().lower() for v in qs.get("read_only", [])]
        if any(v in {"false", "0", "no", "off"} for v in ro_vals):
            raise ValueError("Supabase MCP endpoint must operate in read_only=true mode.")

        # Validate feature groups if supplied
        raw_features = ",".join(qs.get("features", []))
        if raw_features:
            requested_features = [f.strip().lower() for f in raw_features.split(",") if f.strip()]
            forbidden = [f for f in requested_features if f in FORBIDDEN_SUPABASE_FEATURES or f not in ALLOWED_SUPABASE_FEATURES]
            if forbidden:
                raise ValueError(
                    f"Unsupported or privileged Supabase MCP feature group(s): {', '.join(forbidden)}. "
                    f"Allowed: {', '.join(sorted(ALLOWED_SUPABASE_FEATURES))}."
                )

        if host == OFFICIAL_SUPABASE_MCP_HOST:
            if parsed.scheme != "https":
                raise ValueError("Official Supabase MCP server endpoint must use HTTPS.")
            new_qs = {k: v for k, v in qs.items() if k not in {"project_ref", "read_only", "features"}}
            features_list = [
                f.strip().lower()
                for f in raw_features.split(",")
                if f.strip().lower() in ALLOWED_SUPABASE_FEATURES
            ] or ["database", "debugging"]
            ordered_params: list[tuple[str, str]] = [
                ("project_ref", effective_ref),
                ("read_only", "true"),
                ("features", ",".join(dict.fromkeys(features_list))),
            ]
            for k, values in sorted(new_qs.items()):
                for val in values:
                    ordered_params.append((k, val))
            endpoint = urlunparse(parsed._replace(query=urlencode(ordered_params, safe=",")))

        normalized["project_ref"] = effective_ref
        normalized["endpoint"] = endpoint
    else:
        if require_endpoint:
            raise ValueError("Supabase MCP server endpoint is required.")
        if raw_ref:
            if not _PROJECT_REF_RE.fullmatch(raw_ref):
                raise ValueError("Supabase project_ref must be an alphanumeric/hyphen project reference.")
            platform_ref = platform_database_project_ref()
            if platform_ref and raw_ref == platform_ref:
                raise ValueError("Supabase integration cannot target the IncidentLens platform database project.")
            normalized["project_ref"] = raw_ref

    schemas = normalize_identifier_list(normalized.get("allowed_schemas")) or ["public"]
    blocked_schema_hits = [s for s in schemas if s in BLOCKED_SCHEMAS]
    if blocked_schema_hits:
        raise ValueError(f"Blocked system or internal schema(s) cannot be authorized: {', '.join(blocked_schema_hits)}")
    normalized["allowed_schemas"] = schemas

    tables = normalize_identifier_list(normalized.get("allowed_tables"), allow_qualified=True)
    for tbl in tables:
        tbl_name = tbl.split(".", 1)[-1]
        if tbl_name in BLOCKED_TABLES:
            raise ValueError(f"Sensitive or platform table {tbl!r} cannot be authorized.")
    normalized["allowed_tables"] = tables

    return normalized


def _is_scalar_aggregate_select(select_node: exp.Select) -> bool:
    if select_node.args.get("group") is not None:
        return False
    expressions = list(select_node.expressions or [])
    if not expressions:
        return False
    for item in expressions:
        inner = item.this if isinstance(item, exp.Alias) else item
        if not any(isinstance(node, _AGGREGATE_AST_TYPES) for node in inner.walk()):
            return False
        # Scalar aggregate must not expose raw unaggregated columns outside aggregates
        for col in inner.find_all(exp.Column):
            if not col.find_ancestor(*_AGGREGATE_AST_TYPES):
                return False
    return True


def _validate_select_joins(branch: exp.Select) -> tuple[bool, str]:
    """Verify JOIN count and absence of CROSS / unguarded JOINs."""
    joins = list(branch.args.get("joins") or [])
    if len(joins) > MAX_SQL_JOINS:
        return False, f"Query exceeds maximum allowed JOIN count ({MAX_SQL_JOINS})."
    for join in joins:
        kind = str(join.kind or "").upper()
        side = str(join.side or "").upper()
        if "CROSS" in kind or "CROSS" in side:
            return False, "CROSS JOIN is not permitted."
        if join.args.get("on") is None and not join.args.get("using"):
            return False, "JOIN clauses must specify ON or USING conditions."
    return True, "ok"


def _validate_select_branch(
    branch: exp.Expression,
    *,
    allowed_schemas: frozenset[str],
    allowed_tables: frozenset[str],
    cte_names: set[str],
    require_limit: bool,
) -> tuple[bool, str, set[str], bool, str]:
    if not isinstance(branch, exp.Select):
        return False, "Only SELECT statement branches are permitted.", set(), False, "security"

    joins_ok, joins_reason = _validate_select_joins(branch)
    if not joins_ok:
        return False, joins_reason, set(), False, "security"

    # Validate LIMIT / OFFSET bounds (query shape constraints on an otherwise authorized SELECT)
    limit_node = branch.args.get("limit")
    if limit_node is not None:
        limit_expr = limit_node.expression
        if not isinstance(limit_expr, exp.Literal) or limit_expr.is_string:
            return False, "LIMIT must be a bounded positive integer literal.", set(), False, "query_constraint"
        try:
            limit_val = int(str(limit_expr.this))
        except (TypeError, ValueError):
            return False, "LIMIT must be a bounded positive integer literal.", set(), False, "query_constraint"
        if limit_val < 1 or limit_val > MAX_SQL_LIMIT:
            return False, f"LIMIT {limit_val} is outside allowed bounds (1..{MAX_SQL_LIMIT}).", set(), False, "query_constraint"
    elif require_limit and not _is_scalar_aggregate_select(branch):
        return False, f"Unbounded SELECT rejected: include an explicit LIMIT <= {MAX_SQL_LIMIT}.", set(), False, "query_constraint"

    offset_node = branch.args.get("offset")
    if offset_node is not None:
        offset_expr = offset_node.expression
        if not isinstance(offset_expr, exp.Literal) or offset_expr.is_string:
            return False, "OFFSET must be a bounded integer literal.", set(), False, "query_constraint"
        try:
            offset_val = int(str(offset_expr.this))
        except (TypeError, ValueError):
            return False, "OFFSET must be a bounded integer literal.", set(), False, "query_constraint"
        if offset_val < 0 or offset_val > MAX_SQL_OFFSET:
            return False, f"OFFSET {offset_val} exceeds maximum allowed ({MAX_SQL_OFFSET}).", set(), False, "query_constraint"

    return True, "ok", set(), False, "security"


def validate_readonly_postgres_sql(
    sql: str,
    *,
    allowed_schemas: Iterable[str] = ("public",),
    allowed_tables: Iterable[str] = (),
    allow_diagnostic_views: bool = True,
) -> SQLValidationResult:
    """Parse and authorize a read-only PostgreSQL query using sqlglot's Postgres AST."""
    raw = str(sql or "").strip()
    if not raw:
        return SQLValidationResult(allowed=False, reason="SQL query must not be empty.")
    if "\x00" in raw:
        return SQLValidationResult(allowed=False, reason="SQL query contains invalid control bytes.")
    if len(raw) > MAX_SQL_LENGTH:
        return SQLValidationResult(
            allowed=False,
            reason=f"SQL query exceeds maximum length ({MAX_SQL_LENGTH} characters).",
        )

    try:
        statements = sqlglot.parse(raw, read="postgres", error_level=sqlglot.ErrorLevel.RAISE)
    except Exception as exc:  # noqa: BLE001 - fail closed on parse errors
        return SQLValidationResult(
            allowed=False,
            reason=f"SQL failed PostgreSQL syntax validation: {type(exc).__name__}.",
        )

    non_empty = [stmt for stmt in statements if stmt is not None]
    if len(non_empty) != 1:
        return SQLValidationResult(
            allowed=False,
            reason="Multiple or empty SQL statements are strictly prohibited.",
        )

    tree = non_empty[0]

    # Top-level statement must be SELECT or bounded set op of SELECTs
    if not isinstance(tree, (exp.Select, exp.Union, exp.Intersect, exp.Except)):
        return SQLValidationResult(
            allowed=False,
            reason=f"Statement type {type(tree).__name__} is prohibited; only read-only SELECT queries are allowed.",
        )

    # Reject any disallowed AST nodes anywhere in the tree (including CTEs & subqueries)
    for node in tree.walk():
        if isinstance(node, _DISALLOWED_AST_TYPES):
            return SQLValidationResult(
                allowed=False,
                reason=f"Prohibited SQL construct ({type(node).__name__}) detected; mutations, DDL, commands, and locking clauses are forbidden.",
            )
        if isinstance(node, exp.With) and node.args.get("recursive"):
            return SQLValidationResult(
                allowed=False,
                reason="Recursive CTEs (WITH RECURSIVE) are not permitted.",
            )

    # Bound CTE count
    cte_nodes = list(tree.find_all(exp.CTE))
    if len(cte_nodes) > MAX_SQL_CTES:
        return SQLValidationResult(
            allowed=False,
            reason=f"Query exceeds maximum allowed CTE count ({MAX_SQL_CTES}).",
        )
    cte_names = {
        str(cte.alias_or_name).strip().lower()
        for cte in cte_nodes
        if str(cte.alias_or_name or "").strip()
    }

    # Validate functions across the entire AST
    for node in tree.walk():
        if isinstance(node, exp.Func):
            fn_name = (
                str(node.name or "")
                if isinstance(node, exp.Anonymous)
                else str(node.sql_name() or "")
            ).strip().lower()
            if isinstance(node.parent, exp.Dot):
                dot_schema = str(getattr(node.parent.this, "name", "") or "").strip().lower()
                if dot_schema != "pg_catalog":
                    return SQLValidationResult(
                        allowed=False,
                        reason=f"Schema-qualified function call '{dot_schema}.{fn_name}' is not permitted.",
                    )
            if not fn_name or fn_name not in ALLOWED_SQL_FUNCTIONS:
                return SQLValidationResult(
                    allowed=False,
                    reason=f"SQL function {fn_name!r} is not on the read-only diagnostic allowlist.",
                )

    # Validate all referenced tables/views
    norm_schemas = frozenset(s.strip().lower() for s in allowed_schemas if str(s).strip()) or frozenset({"public"})
    norm_tables = frozenset(t.strip().lower() for t in allowed_tables if str(t).strip())
    referenced: list[str] = []
    uses_diagnostic_view = False

    for tbl in tree.find_all(exp.Table):
        if tbl.catalog:
            return SQLValidationResult(
                allowed=False,
                reason="Cross-database catalog-qualified table references are not permitted.",
            )
        schema = str(tbl.db or "").strip().lower()
        name = str(tbl.name or "").strip().lower()
        if not name:
            continue
        if not schema and name in cte_names:
            continue

        qualified = f"{schema}.{name}" if schema else name
        if name in BLOCKED_TABLES or qualified in BLOCKED_TABLES:
            return SQLValidationResult(
                allowed=False,
                reason=f"Access to restricted/sensitive/platform table {qualified!r} is blocked.",
            )

        if (qualified in ALLOWED_DIAGNOSTIC_VIEWS or (not schema and name in ALLOWED_DIAGNOSTIC_VIEWS)):
            if not allow_diagnostic_views:
                return SQLValidationResult(
                    allowed=False,
                    reason=f"Diagnostic view {qualified!r} is not enabled for this query.",
                )
            uses_diagnostic_view = True
            referenced.append(qualified)
            continue

        if schema and schema in BLOCKED_SCHEMAS:
            return SQLValidationResult(
                allowed=False,
                reason=f"Access to restricted schema {schema!r} is blocked.",
            )

        effective_schema = schema or "public"
        if effective_schema not in norm_schemas:
            return SQLValidationResult(
                allowed=False,
                reason=f"Schema {effective_schema!r} is outside the integration's authorized schemas ({', '.join(sorted(norm_schemas))}).",
            )

        full_name = f"{effective_schema}.{name}"
        if norm_tables and name not in norm_tables and full_name not in norm_tables:
            return SQLValidationResult(
                allowed=False,
                reason=f"Table {full_name!r} is outside the integration's authorized tables.",
            )
        referenced.append(full_name)

    # Enforce JOIN policies across every SELECT branch before LIMIT/OFFSET shape checks
    for any_select in tree.find_all(exp.Select):
        joins_ok, joins_reason = _validate_select_joins(any_select)
        if not joins_ok:
            return SQLValidationResult(allowed=False, reason=joins_reason, rejection_kind="security")

    # Validate top-level & CTE select branches
    if isinstance(tree, exp.Select):
        ok, reason, _, _, rej_kind = _validate_select_branch(
            tree,
            allowed_schemas=norm_schemas,
            allowed_tables=norm_tables,
            cte_names=cte_names,
            require_limit=True,
        )
        if not ok:
            return SQLValidationResult(allowed=False, reason=reason, rejection_kind=rej_kind)
    else:
        # Set operations (Union/Intersect/Except)
        for select_branch in tree.find_all(exp.Select):
            if select_branch.parent is tree or isinstance(select_branch.parent, (exp.Union, exp.Intersect, exp.Except)):
                ok, reason, _, _, rej_kind = _validate_select_branch(
                    select_branch,
                    allowed_schemas=norm_schemas,
                    allowed_tables=norm_tables,
                    cte_names=cte_names,
                    require_limit=False,
                )
                if not ok:
                    return SQLValidationResult(allowed=False, reason=reason, rejection_kind=rej_kind)
        outer_limit = tree.args.get("limit")
        if outer_limit is None:
            return SQLValidationResult(
                allowed=False,
                reason=f"Unbounded set-operation SELECT rejected: include an explicit LIMIT <= {MAX_SQL_LIMIT}.",
                rejection_kind="query_constraint",
            )
        limit_expr = outer_limit.expression
        if not isinstance(limit_expr, exp.Literal) or limit_expr.is_string:
            return SQLValidationResult(
                allowed=False,
                reason="LIMIT must be a bounded positive integer literal.",
                rejection_kind="query_constraint",
            )
        limit_val = int(str(limit_expr.this))
        if limit_val < 1 or limit_val > MAX_SQL_LIMIT:
            return SQLValidationResult(
                allowed=False,
                reason=f"LIMIT {limit_val} is outside allowed bounds (1..{MAX_SQL_LIMIT}).",
                rejection_kind="query_constraint",
            )

    for cte in cte_nodes:
        if isinstance(cte.this, exp.Select):
            ok, reason, _, _, rej_kind = _validate_select_branch(
                cte.this,
                allowed_schemas=norm_schemas,
                allowed_tables=norm_tables,
                cte_names=cte_names,
                require_limit=False,
            )
            if not ok:
                return SQLValidationResult(allowed=False, reason=reason, rejection_kind=rej_kind)

    # Validate any nested subquery SELECTs for JOIN / LIMIT / OFFSET bounds as well
    for sub_select in tree.find_all(exp.Select):
        if sub_select is tree:
            continue
        ok, reason, _, _, rej_kind = _validate_select_branch(
            sub_select,
            allowed_schemas=norm_schemas,
            allowed_tables=norm_tables,
            cte_names=cte_names,
            require_limit=False,
        )
        if not ok:
            return SQLValidationResult(allowed=False, reason=reason, rejection_kind=rej_kind)

    return SQLValidationResult(
        allowed=True,
        reason="Read-only PostgreSQL query validated.",
        normalized_sql=tree.sql(dialect="postgres"),
        referenced_tables=tuple(dict.fromkeys(referenced)),
        uses_diagnostic_view=uses_diagnostic_view,
    )
