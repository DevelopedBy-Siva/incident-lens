"""Lightweight deterministic evidence aggregation and diversity selection.

Groups structurally similar retrieved evidence records before passing context
to an LLM without dropping or altering underlying stored EvidenceRecords.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Sequence

from app.shared.schemas import EvidenceRecord

_NUMERIC_DIAGNOSTIC_KEYS = (
    "elapsed_ms",
    "duration_ms",
    "configured_timeout_ms",
    "db_duration_ms",
    "latency_ms",
    "value",
    "total",
    "amount",
    "available",
    "quantity",
    "session_count",
    "wait_seconds",
    "elapsed_seconds",
)
_NOISY_COMPACT_KEYS = frozenset({"service_version", "startTimeMs", "startTimeUnixNano"})
_NOISY_SPAN_ATTR_PREFIXES = ("resource.telemetry.sdk.",)
_NOISY_SPAN_ATTR_KEYS = frozenset({
    "resource.service.instance.id",
    "resource.service.version",
    "scope.name",
    "scope.version",
    "http.flavor",
    "http.user_agent",
    "net.host.port",
    "net.peer.port",
})


def _compact_span_attributes(attrs: Mapping[str, Any], source: Any = None) -> dict[str, Any]:
    """Strip low-signal OTel SDK/transport attributes only for LLM prompt compaction."""
    cleaned: dict[str, Any] = {}
    for k, v in attrs.items():
        if v is None or v == "":
            continue
        key = str(k)
        if key in _NOISY_SPAN_ATTR_KEYS or key.startswith(_NOISY_SPAN_ATTR_PREFIXES):
            continue
        if key == "resource.service.name" and source and str(v) == str(source):
            continue
        cleaned[key] = v[:197] + "..." if isinstance(v, str) and len(v) > 200 else v
    return cleaned
_UUID_OR_HEX_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b[0-9a-f]{12,}\b",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(r"\b\d+(?:\.\d+)?\b")


def _as_dict(rec: EvidenceRecord | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(rec, EvidenceRecord):
        return rec.model_dump(mode="json")
    return dict(rec)


def _parse_json_content(rec: Mapping[str, Any]) -> dict[str, Any] | None:
    raw = str(rec.get("content") or rec.get("summary") or "").strip()
    if raw.startswith("{") and raw.endswith("}"):
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                return loaded
        except (TypeError, ValueError):
            return None
    return None


def _parse_ts(value: Any) -> str | None:
    if isinstance(value, datetime):
        dt = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            dt = parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            return value.strip()
    return None


def _normalized_level(parsed: Mapping[str, Any] | None, meta: Mapping[str, Any]) -> str:
    raw = (
        (parsed or {}).get("level")
        or (parsed or {}).get("severity")
        or meta.get("level")
        or meta.get("severity")
        or ""
    )
    lvl = str(raw).strip().lower()
    if lvl == "warning":
        return "warn"
    if lvl == "fatal":
        return "critical"
    return lvl


def _normalize_message_skeleton(text: str) -> str:
    cleaned = _UUID_OR_HEX_RE.sub("<ID>", " ".join(text.split()))
    cleaned = _NUMBER_RE.sub("<N>", cleaned)
    return cleaned.strip()[:140]


def compact_evidence_record_for_llm(rec: EvidenceRecord | Mapping[str, Any]) -> dict[str, Any]:
    """Extract compact, high-signal fields from an evidence record for LLM context."""
    rec_dict = _as_dict(rec)
    source_type = str(rec_dict.get("source_type") or "")
    source = rec_dict.get("source")
    outer_ts = _parse_ts(rec_dict.get("timestamp"))
    compact: dict[str, Any] = {
        "evidence_id": rec_dict.get("evidence_id"),
        "source_type": source_type,
        "source": source,
    }
    if outer_ts:
        compact["timestamp"] = outer_ts

    raw_content = str(rec_dict.get("content") or rec_dict.get("summary") or "").strip()
    parsed_json = _parse_json_content(rec_dict)

    if parsed_json is not None:
        filtered: dict[str, Any] = {}
        row_payload = parsed_json.get("row") if isinstance(parsed_json.get("row"), dict) else None
        source_map = {**{k: v for k, v in parsed_json.items() if k != "row"}, **(row_payload or {})}
        if source_type == "db_schema":
            raw_columns = parsed_json.get("column_definitions") or (row_payload or {}).get("columns") or []
            definitions = []
            for col in raw_columns:
                if isinstance(col, Mapping):
                    name = col.get("name") or col.get("column_name")
                    if not name:
                        continue
                    entry = {"name": str(name)}
                    col_type = col.get("type") or col.get("data_type") or col.get("udt_name")
                    if col_type:
                        entry["type"] = str(col_type)
                    if col.get("primary_key") is True or col.get("is_primary_key") is True:
                        entry["primary_key"] = True
                    definitions.append(entry)
                elif isinstance(col, str) and col.strip():
                    definitions.append({"name": col.strip()})
            if definitions:
                filtered["column_definitions"] = definitions[:32]
        for k, v in source_map.items():
            if source_type == "db_schema" and k in {"columns", "column_definitions"}:
                continue
            if v is None or v == "":
                continue
            if k in _NOISY_COMPACT_KEYS:
                continue
            if k == "line" and isinstance(v, str) and v.strip().startswith("{") and ("message" in source_map or "event_name" in source_map):
                continue
            if k == "structuredMetadata" and ("level" in source_map or "severity" in source_map):
                continue
            if k == "timestamp" and outer_ts:
                continue
            if k == "attributes" and isinstance(v, Mapping) and source_type in {"trace", "traces"}:
                compact_attrs = _compact_span_attributes(v, source=source)
                if compact_attrs:
                    filtered[k] = compact_attrs
                continue
            if k == "service_name" and v == source:
                continue
            if k == "serviceName" and v == source:
                continue
            if k == "environment" and str(v).strip().lower() == "unknown":
                continue
            if isinstance(v, str) and len(v) > 200:
                filtered[k] = v[:197] + "..."
            else:
                filtered[k] = v
        if not filtered:
            filtered = {
                k: (v[:197] + "..." if isinstance(v, str) and len(v) > 200 else v)
                for k, v in list(source_map.items())[:8]
                if v not in (None, "")
            }
        compact["data"] = filtered
    else:
        content_cap = 1600 if source_type in {"code", "change"} else 320
        if len(raw_content) > content_cap:
            if source_type in {"code", "change"}:
                footer_idx = raw_content.rfind("\n# Excerpt lines ")
                if footer_idx != -1:
                    footer = raw_content[footer_idx:]
                    head_budget = max(240, content_cap - len(footer) - 18)
                    compact["content"] = f"{raw_content[:head_budget].rstrip()}\n...[truncated]{footer}"[:content_cap]
                else:
                    compact["content"] = raw_content[: content_cap - 18] + "\n...[truncated]"
            else:
                compact["content"] = f"{raw_content[:210]} ... {raw_content[-90:]}"
        else:
            compact["content"] = raw_content

    meta = rec_dict.get("metadata")
    if isinstance(meta, dict):
        if source_type in {"metric", "metrics", "get_metrics"}:
            metric_name = meta.get("metric_name") or meta.get("query")
            metric_value = meta.get("value")
            if isinstance(metric_name, dict):
                metric_name = metric_name.get("__name__") or metric_name.get("name")
            if isinstance(metric_name, str) and metric_name.strip():
                compact.setdefault("data", {})["metric"] = metric_name
            elif isinstance(compact.get("data"), dict) and isinstance(compact["data"].get("metric"), dict):
                compact["data"].pop("metric", None)
            if (
                isinstance(compact.get("data"), dict)
                and meta.get("series_sample_count")
                and meta.get("series_peak") is not None
            ):
                # Summary stats replace the verbose raw [[ts, val], ...] array in LLM prompts.
                compact["data"].pop("values", None)
            if metric_value not in (None, ""):
                try:
                    compact.setdefault("data", {})["value"] = round(float(metric_value), 4)
                except (TypeError, ValueError):
                    compact.setdefault("data", {})["value"] = metric_value
            if meta.get("unit"):
                compact.setdefault("data", {})["unit"] = meta["unit"]
            if meta.get("series_peak") is not None:
                compact.setdefault("data", {})["series_peak"] = meta["series_peak"]
            if meta.get("series_min") is not None:
                compact.setdefault("data", {})["series_min"] = meta["series_min"]
            for key in (
                "series_sample_count", "series_first_value", "series_first_at",
                "series_peak_at", "series_last_at", "series_nonzero_first_at",
                "series_nonzero_last_at", "series_timeline",
                "series_change", "series_direction", "metric_kind", "interpretation_note",
            ):
                if meta.get(key) is not None:
                    compact.setdefault("data", {})[key] = meta[key]
            if isinstance(meta.get("labels"), Mapping) and meta["labels"]:
                compact.setdefault("data", {})["labels"] = dict(meta["labels"])
        useful_meta = {
            k: v
            for k, v in meta.items()
            if k not in {"provider", "integration"}
            and v not in (None, "", [], {})
            and not (k == "environment" and str(v).strip().lower() == "unknown")
        }
        if useful_meta:
            compact["metadata"] = useful_meta
    return compact


def extract_record_trace_id(rec: EvidenceRecord | Mapping[str, Any]) -> str:
    """Return a record's trace ID from metadata or parsed content."""
    rec_dict = _as_dict(rec)
    meta = rec_dict.get("metadata") if isinstance(rec_dict.get("metadata"), Mapping) else {}
    tid = str(meta.get("trace_id") or meta.get("traceId") or meta.get("traceID") or "").strip()
    if tid:
        return tid
    parsed = _parse_json_content(rec_dict) or {}
    return str(parsed.get("trace_id") or parsed.get("traceId") or parsed.get("traceID") or "").strip()


def _span_duration_ms(rec_dict: Mapping[str, Any], parsed: Mapping[str, Any], meta: Mapping[str, Any]) -> float | None:
    def _clean(val: Any) -> float | None:
        if val is None or isinstance(val, bool):
            return None
        try:
            num = float(val)
        except (TypeError, ValueError):
            return None
        if num < 0.0 or num > 86_400_000.0:
            return None
        return num

    for candidate in (
        meta.get("span_duration_ms"),
        meta.get("duration_ms"),
        parsed.get("duration_ms"),
        parsed.get("durationMs"),
        parsed.get("duration"),
    ):
        cleaned = _clean(candidate)
        if cleaned is not None:
            return cleaned
    dur_nanos = parsed.get("durationNanos") or parsed.get("duration_nanos")
    if dur_nanos is not None:
        try:
            return _clean(float(dur_nanos) / 1_000_000.0)
        except (TypeError, ValueError):
            return None
    return None


def summarize_traces_for_llm(
    records: Sequence[EvidenceRecord | Mapping[str, Any]],
    *,
    max_traces_detailed: int = 8,
    max_child_spans: int = 3,
) -> tuple[list[str], set[str]]:
    """Build compact per-trace summaries across ALL retrieved trace spans without dropping traces."""
    by_trace: dict[str, list[dict[str, Any]]] = defaultdict(list)
    uncorrelated: list[dict[str, Any]] = []
    for rec in records:
        rec_dict = _as_dict(rec)
        if str(rec_dict.get("source_type") or "").lower() not in {"trace", "traces"}:
            continue
        tid = extract_record_trace_id(rec_dict)
        if tid:
            by_trace[tid].append(rec_dict)
        else:
            uncorrelated.append(rec_dict)

    if not by_trace and not uncorrelated:
        return [], set()

    def _trace_summary(tid: str, items: list[dict[str, Any]]) -> tuple[str, str, list[str]]:
        parsed_rows: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any], float | None, bool, bool]] = []
        for item in items:
            meta = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
            parsed = _parse_json_content(item) or {}
            dur = _span_duration_ms(item, parsed, meta)
            parent = str(meta.get("parent_span_id") or parsed.get("parentId") or parsed.get("parent_span_id") or "").strip()
            is_root = (not parent) or parent in {"0000000000000000", "[REDACTED_PAN]"}
            status_val = str(parsed.get("status") or meta.get("severity") or "").strip().lower()
            attrs = parsed.get("attributes") if isinstance(parsed.get("attributes"), Mapping) else {}
            http_status = attrs.get("http.status_code") or attrs.get("http.response.status_code") or meta.get("result")
            try:
                http_err = http_status is not None and int(http_status) >= 400
            except (TypeError, ValueError):
                http_err = False
            events = parsed.get("events") if isinstance(parsed.get("events"), list) else []
            has_err = (
                status_val in {"error", "status_code_error"}
                or http_err
                or any(isinstance(ev, Mapping) and any(t in str(ev.get("name") or "").lower() for t in ("exception", "error", "timeout")) for ev in events)
            )
            parsed_rows.append((item, parsed, dict(meta), dur, is_root, has_err))

        roots = [r for r in parsed_rows if r[4]]
        root_row = max(roots, key=lambda r: r[3] or 0.0) if roots else max(parsed_rows, key=lambda r: r[3] or 0.0)
        r_item, r_parsed, r_meta, r_dur, _, _ = root_row
        r_name = str(r_meta.get("operation_name") or r_parsed.get("name") or r_parsed.get("rootTraceName") or r_item.get("summary") or "span")
        r_dur_txt = f"{r_dur:.1f}ms" if r_dur is not None else "n/a"
        ts_list = sorted(ts for item in items if (ts := _parse_ts(item.get("timestamp"))))
        ts_tag = f" @{ts_list[0][11:19]}Z" if ts_list and len(ts_list[0]) >= 19 else ""
        r_attrs = r_parsed.get("attributes") if isinstance(r_parsed.get("attributes"), Mapping) else {}
        r_status = r_attrs.get("http.status_code") or r_attrs.get("http.response.status_code") or r_meta.get("result")
        r_status_txt = f" (status={r_status})" if r_status not in (None, "", "unset") else ""

        children = [r for r in parsed_rows if r is not root_row]
        children.sort(key=lambda r: (int(r[5]), r[3] or 0.0), reverse=True)
        highlighted = children[:max_child_spans]
        # Prefer showing spans that are errors or >= 5ms (or at least the top 1 child if all are fast).
        shown_children = [
            c for idx, c in enumerate(highlighted)
            if idx == 0 or c[5] or (c[3] or 0.0) >= 5.0
        ]
        omitted_count = max(0, len(children) - len(shown_children))

        child_bits: list[str] = []
        sig_parts = [r_name]
        for c_item, c_parsed, c_meta, c_dur, _, c_err in shown_children:
            c_name = str(c_meta.get("operation_name") or c_parsed.get("name") or c_item.get("summary") or "span")
            c_dur_txt = f"{c_dur:.1f}ms" if c_dur is not None else "n/a"
            attrs = _compact_span_attributes(c_parsed.get("attributes") or {}, source=c_item.get("source")) if isinstance(c_parsed.get("attributes"), Mapping) else {}
            key_attrs = [
                f"{k}={attrs[k]}"
                for k in sorted(attrs)
                if k in {"payment.mode", "http.status_code", "http.route", "db.system", "db.operation", "error.type", "exception.type"}
            ]
            if c_err:
                key_attrs.append("ERROR")
            attr_txt = f" ({', '.join(key_attrs[:3])})" if key_attrs else ""
            child_bits.append(f"{c_name}={c_dur_txt}[{c_item.get('evidence_id')}]{attr_txt}")
            sig_parts.append(c_name)

        line = f"trace {tid}{ts_tag} ({len(items)} spans): root {r_name}={r_dur_txt}{r_status_txt}[{r_item.get('evidence_id')}]"
        if child_bits:
            line += "; key spans: " + ", ".join(child_bits)
        if omitted_count:
            fast_omitted = sum(1 for c in children[len(shown_children):] if not c[5] and (c[3] or 0.0) < 10.0)
            if fast_omitted == omitted_count:
                line += f" (+{omitted_count} fast <10ms non-error spans)"
            else:
                line += f" (+{omitted_count} other spans)"
        pattern_sig = "|".join(sig_parts)
        return line, pattern_sig, [str(r_item.get("evidence_id") or "")]

    summaries_with_sig = [_trace_summary(tid, items) for tid, items in sorted(by_trace.items())]
    lines: list[str] = []
    sig_counts: dict[str, int] = defaultdict(int)
    for _, sig, _ in summaries_with_sig:
        sig_counts[sig] += 1

    if len(summaries_with_sig) > 1 and len(sig_counts) == 1:
        only_sig = next(iter(sig_counts))
        lines.append(
            f"TRACE SUMMARY ({len(summaries_with_sig)} retrieved traces — all share the same operation/bottleneck pattern '{only_sig.replace('|', ' -> ')}'; additional traces corroborate the same mechanism):"
        )
    else:
        lines.append(f"TRACE SUMMARY ({len(summaries_with_sig)} retrieved trace(s)):")
    for line, _, _ in summaries_with_sig[:max_traces_detailed]:
        lines.append(f"  * {line}")
    if len(summaries_with_sig) > max_traces_detailed:
        extra_ids = [tid for tid in sorted(by_trace.keys())[max_traces_detailed:]]
        lines.append(f"  * (+{len(extra_ids)} additional retrieved trace(s) sharing recorded patterns: {', '.join(extra_ids[:6])})")
    if uncorrelated:
        lines.append(f"  * ({len(uncorrelated)} trace span(s) without trace_id)")
    return lines, set(by_trace.keys())


def record_pattern_key(rec: EvidenceRecord | Mapping[str, Any]) -> str:
    """Compute a structural pattern key for grouping equivalent evidence events."""
    rec_dict = _as_dict(rec)
    source_type = str(rec_dict.get("source_type") or "")
    source = str(rec_dict.get("source") or "")
    meta = rec_dict.get("metadata") if isinstance(rec_dict.get("metadata"), dict) else {}
    parsed = _parse_json_content(rec_dict)
    if source_type in {"db_record", "db_schema", "db_diagnostic", "db_log", "db_advisor"}:
        schema_name = str((parsed or {}).get("schema") or meta.get("schema_name") or "").strip()
        table_name = str((parsed or {}).get("table") or meta.get("table_name") or "").strip()
        obs_kind = str((parsed or {}).get("observation_kind") or meta.get("observation_kind") or "").strip()
        status = str(meta.get("status") or ((parsed or {}).get("row") or {}).get("status") or "").strip()
        if source_type == "db_log":
            msg = str(((parsed or {}).get("row") or {}).get("event_message") or rec_dict.get("summary") or "")
            return f"db_log|{source}|{_normalize_message_skeleton(msg)}".lower()
        return "|".join([source_type, source, schema_name, table_name, obs_kind, status]).lower()
    if parsed is not None:
        level = _normalized_level(parsed, meta)
        event_or_msg = str(
            parsed.get("event_name")
            or _normalize_message_skeleton(str(parsed.get("message") or parsed.get("msg") or ""))
        )
        error_type = str(parsed.get("error_type") or parsed.get("error_code") or parsed.get("error") or "")
        downstream = str(parsed.get("downstream") or parsed.get("peer") or parsed.get("dependency") or "")
        status = str(parsed.get("status_code") or parsed.get("payment_status") or parsed.get("result") or "")
        route = str(parsed.get("route") or "")
        return "|".join(
            [source_type, source, level, event_or_msg, error_type, downstream, status, route]
        ).lower()

    metric_name = str(meta.get("metric") or "")
    if source_type == "metric" and metric_name:
        return f"metric|{source}|{metric_name}".lower()

    raw_text = str(rec_dict.get("content") or rec_dict.get("summary") or "")
    return f"{source_type}|{source}|{_normalize_message_skeleton(raw_text).lower()}"


def find_cross_service_correlation_ids(
    records: Iterable[EvidenceRecord | Mapping[str, Any]],
) -> tuple[set[str], set[str]]:
    """Return (correlation_ids, trace_ids) observed across 2+ distinct services."""
    corr_services: dict[str, set[str]] = defaultdict(set)
    trace_services: dict[str, set[str]] = defaultdict(set)
    for rec in records:
        rec_dict = _as_dict(rec)
        svc = str(rec_dict.get("source") or "").strip().lower()
        if not svc:
            continue
        meta = rec_dict.get("metadata") if isinstance(rec_dict.get("metadata"), dict) else {}
        parsed = _parse_json_content(rec_dict) or {}
        row = parsed.get("row") if isinstance(parsed.get("row"), dict) else {}
        corr = str(
            parsed.get("correlation_id")
            or parsed.get("correlationId")
            or row.get("correlation_id")
            or meta.get("correlation_id")
            or meta.get("correlationId")
            or ""
        ).strip()
        trace = str(
            parsed.get("trace_id")
            or parsed.get("traceId")
            or meta.get("trace_id")
            or meta.get("traceId")
            or ""
        ).strip()
        if corr:
            corr_services[corr].add(svc)
        if trace:
            trace_services[trace].add(svc)
    shared_corr = {k for k, svcs in corr_services.items() if len(svcs) >= 2}
    shared_trace = {k for k, svcs in trace_services.items() if len(svcs) >= 2}
    return shared_corr, shared_trace


def _signal_priority_score(rec: Mapping[str, Any]) -> int:
    """Rank diagnostic signals ahead of routine info HTTP access logs."""
    source_type = str(rec.get("source_type") or "").lower()
    if source_type in {"code", "change", "db_record", "db_diagnostic", "trace", "alert", "deployment", "deploy"}:
        return 4
    if source_type in {"metric", "metrics", "get_metrics", "db_schema", "db_advisor", "db_log"}:
        return 5 if source_type in {"metric", "metrics", "get_metrics"} else 3
    meta = rec.get("metadata") if isinstance(rec.get("metadata"), Mapping) else {}
    parsed = _parse_json_content(rec) or {}
    level = _normalized_level(parsed, meta)
    if level in {"error", "critical"}:
        return 4
    if level == "warn":
        return 3
    if any(
        parsed.get(k) or meta.get(k)
        for k in ("error_type", "error_code", "exception", "payment_status")
    ):
        return 3
    event_name = str(parsed.get("event_name") or meta.get("event_name") or "").lower()
    if event_name == "http.request.completed":
        return 0
    return 1


def aggregate_evidence_records(
    records: Sequence[EvidenceRecord | Mapping[str, Any]],
    *,
    max_groups: int = 12,
    max_sample_ids: int = 3,
) -> list[dict[str, Any]]:
    """Deterministically group retrieved evidence records with counts and numeric stats."""
    if not records:
        return []

    shared_corr, shared_trace = find_cross_service_correlation_ids(records)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        rec_dict = _as_dict(rec)
        grouped[record_pattern_key(rec_dict)].append(rec_dict)

    summaries: list[dict[str, Any]] = []
    for pkey, items in grouped.items():
        first_rec = items[0]
        meta0 = first_rec.get("metadata") if isinstance(first_rec.get("metadata"), dict) else {}
        parsed0 = _parse_json_content(first_rec)

        timestamps = [ts for item in items if (ts := _parse_ts(item.get("timestamp")))]
        timestamps_sorted = sorted(timestamps)

        corr_ids: list[str] = []
        trace_ids: list[str] = []
        environments: list[str] = []
        numeric_buckets: dict[str, list[float]] = defaultdict(list)
        scored_items: list[tuple[tuple[int, float, str], dict[str, Any]]] = []

        for item in items:
            meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
            parsed = _parse_json_content(item) or {}
            corr = str(
                parsed.get("correlation_id")
                or parsed.get("correlationId")
                or meta.get("correlation_id")
                or meta.get("correlationId")
                or ""
            ).strip()
            trace = str(
                parsed.get("trace_id")
                or parsed.get("traceId")
                or meta.get("trace_id")
                or meta.get("traceId")
                or ""
            ).strip()
            env = str(parsed.get("environment") or meta.get("environment") or "").strip()
            if corr and corr not in corr_ids:
                corr_ids.append(corr)
            if trace and trace not in trace_ids:
                trace_ids.append(trace)
            if env and env.lower() != "unknown" and env not in environments:
                environments.append(env)

            max_metric_val = 0.0
            for num_key in _NUMERIC_DIAGNOSTIC_KEYS:
                val = parsed.get(num_key)
                if val is None and num_key == "value":
                    val = meta.get("value")
                if isinstance(val, (int, float, str)) and not isinstance(val, bool):
                    try:
                        fval = float(val)
                    except (TypeError, ValueError):
                        continue
                    numeric_buckets[num_key].append(fval)
                    if fval > max_metric_val:
                        max_metric_val = fval

            cross_hit = 1 if (corr in shared_corr or trace in shared_trace) else 0
            eid = str(item.get("evidence_id") or "")
            scored_items.append(((cross_hit, max_metric_val, _parse_ts(item.get("timestamp")) or ""), {"eid": eid, "item": item}))

        # Prioritize shared cross-service correlation IDs and extreme numeric values
        corr_ids.sort(key=lambda c: (0 if c in shared_corr else 1, c))
        trace_ids.sort(key=lambda t: (0 if t in shared_trace else 1, t))

        scored_items.sort(key=lambda entry: entry[0], reverse=True)
        rep_ids: list[str] = []
        # Include top scored (shared corr / max metric), earliest, and latest if distinct
        for _, entry in scored_items:
            eid = entry["eid"]
            if eid and eid not in rep_ids:
                rep_ids.append(eid)
            if len(rep_ids) >= max_sample_ids:
                break
        if len(items) > 1 and len(rep_ids) < max_sample_ids:
            for boundary_item in (items[0], items[-1]):
                eid = str(boundary_item.get("evidence_id") or "")
                if eid and eid not in rep_ids:
                    rep_ids.append(eid)
                if len(rep_ids) >= max_sample_ids:
                    break

        numeric_stats: dict[str, dict[str, Any]] = {}
        for num_key, vals in numeric_buckets.items():
            numeric_stats[num_key] = {
                "min": round(min(vals), 2),
                "max": round(max(vals), 2),
                "avg": round(sum(vals) / len(vals), 2),
                "count": len(vals),
            }

        summary_obj: dict[str, Any] = {
            "service": str(first_rec.get("source") or ""),
            "source_type": str(first_rec.get("source_type") or ""),
            "observed_count": len(items),
            "representative_evidence_ids": rep_ids,
        }
        level = _normalized_level(parsed0, meta0)
        if level:
            summary_obj["severity"] = level
        if parsed0 is not None:
            row0 = parsed0.get("row") if isinstance(parsed0.get("row"), dict) else {}
            merged0 = {**parsed0, **row0}
            for attr in (
                "event_name", "error_type", "error_code", "downstream", "payment_status", "status_code", "route",
                "observation_kind", "schema", "table", "status", "transaction_created_at", "current_observed_status",
            ):
                val = merged0.get(attr)
                if val not in (None, ""):
                    summary_obj[attr] = val
            if str(first_rec.get("source_type") or "") == "db_schema":
                raw_cols = parsed0.get("column_definitions") or meta0.get("column_definitions") or row0.get("columns") or []
                col_tokens: list[str] = []
                for col in raw_cols[:32]:
                    if isinstance(col, Mapping):
                        c_name = str(col.get("name") or col.get("column_name") or "").strip()
                        if not c_name:
                            continue
                        c_type = str(col.get("type") or col.get("data_type") or col.get("udt_name") or "").strip().lower()
                        col_tokens.append(f"{c_name}:{c_type}" if c_type else c_name)
                    elif isinstance(col, str) and col.strip():
                        col_tokens.append(col.strip())
                if col_tokens:
                    summary_obj["columns"] = ",".join(col_tokens)
            msg = str(merged0.get("message") or merged0.get("msg") or merged0.get("event_message") or merged0.get("title") or "").strip()
            if msg:
                summary_obj["message"] = msg[:140]
        else:
            if meta0.get("metric"):
                summary_obj["metric"] = meta0.get("metric")
            summary_obj["sample_summary"] = str(first_rec.get("summary") or "")[:140]

        if str(first_rec.get("source_type") or "") in {"metric", "metrics", "get_metrics"}:
            metric_name = meta0.get("metric_name") or meta0.get("query")
            if isinstance(metric_name, dict):
                metric_name = metric_name.get("__name__") or metric_name.get("name")
            if isinstance(metric_name, str) and metric_name.strip():
                summary_obj["metric"] = metric_name
            if meta0.get("value") not in (None, ""):
                try:
                    summary_obj["latest_value"] = round(float(meta0["value"]), 4)
                except (TypeError, ValueError):
                    summary_obj["latest_value"] = meta0["value"]
            if meta0.get("unit"):
                summary_obj["unit"] = meta0["unit"]
            if meta0.get("series_peak") is not None:
                summary_obj["series_peak"] = meta0["series_peak"]
            if meta0.get("series_min") is not None:
                summary_obj["series_min"] = meta0["series_min"]
            for key in ("series_sample_count", "series_first_value", "series_change", "series_direction"):
                if meta0.get(key) is not None:
                    summary_obj[key] = meta0[key]
            if first_rec.get("summary"):
                summary_obj["sample_summary"] = str(first_rec.get("summary") or "")[:140]

        if environments:
            summary_obj["environments"] = environments[:3]
        if timestamps_sorted:
            summary_obj["first_seen"] = timestamps_sorted[0]
            summary_obj["last_seen"] = timestamps_sorted[-1]
        if numeric_stats:
            summary_obj["numeric_stats"] = numeric_stats
            if str(first_rec.get("source_type") or "") not in {"metric", "metrics", "get_metrics"} and any(
                k in numeric_stats for k in ("elapsed_ms", "duration_ms", "latency_ms", "db_duration_ms")
            ):
                summary_obj["numeric_stats_note"] = "retrieved_sample_only_not_percentile"
        if corr_ids:
            summary_obj["correlation_ids"] = corr_ids[:4]
        if trace_ids:
            summary_obj["trace_ids"] = trace_ids[:3]

        group_signal = max((_signal_priority_score(item) for item in items), default=1)
        summaries.append((
            -group_signal,
            -(1 if any(c in shared_corr for c in corr_ids) else 0),
            -len(items),
            pkey,
            summary_obj,
        ))

    summaries.sort(key=lambda t: (t[0], t[1], t[2], t[3]))
    if len(summaries) <= max_groups:
        return [entry[4] for entry in summaries]

    # Preserve cross-source diversity (metric, trace, code, db_*, alert, log) before filling remaining slots by priority.
    selected: list[dict[str, Any]] = []
    seen_group_indices: set[int] = set()
    seen_source_types: set[str] = set()
    for idx, entry in enumerate(summaries):
        st = str(entry[4].get("source_type") or "").lower()
        if st and st not in seen_source_types:
            selected.append(entry[4])
            seen_group_indices.add(idx)
            seen_source_types.add(st)
            if len(selected) >= max_groups:
                return selected
    for idx, entry in enumerate(summaries):
        if idx in seen_group_indices:
            continue
        selected.append(entry[4])
        if len(selected) >= max_groups:
            break
    return selected


def select_diverse_records_for_llm(
    raw_recs: Sequence[Mapping[str, Any]],
    *,
    seen_llm_ids: set[str],
    shared_correlation_ids: set[str] | None = None,
    shared_trace_ids: set[str] | None = None,
    max_records: int = 3,
    max_chars: int = 1200,
) -> tuple[list[dict[str, Any]], int, int, int]:
    """Select compact, diverse, correlation-preserving records for LLM context."""
    shared_corr = shared_correlation_ids or set()
    shared_trace = shared_trace_ids or set()
    new_compacts: list[tuple[str, float, int, dict[str, Any]]] = []
    dup_count = 0

    for rec in raw_recs:
        if not isinstance(rec, Mapping):
            continue
        eid = str(rec.get("evidence_id") or "").strip()
        if eid and eid in seen_llm_ids:
            dup_count += 1
            continue
        compact = compact_evidence_record_for_llm(rec)
        pkey = record_pattern_key(rec)
        data = compact.get("data") if isinstance(compact.get("data"), dict) else {}
        meta = compact.get("metadata") if isinstance(compact.get("metadata"), dict) else {}
        corr = str(data.get("correlation_id") or meta.get("correlation_id") or "").strip()
        trace = str(data.get("trace_id") or meta.get("trace_id") or "").strip()
        cross_hit = 1 if (corr in shared_corr or trace in shared_trace) else 0
        signal_score = _signal_priority_score(rec)
        max_num = 0.0
        for num_key in _NUMERIC_DIAGNOSTIC_KEYS:
            val = data.get(num_key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                max_num = max(max_num, float(val))
        new_compacts.append((pkey, max_num, (signal_score * 2) + cross_hit, compact))

    if not new_compacts:
        return [], 0, dup_count, 0

    # Group by pattern key and pick the best representative per distinct pattern first.
    by_pattern: dict[str, list[tuple[int, float, dict[str, Any]]]] = defaultdict(list)
    for pkey, max_num, priority_hit, compact in new_compacts:
        by_pattern[pkey].append((priority_hit, max_num, compact))

    prioritized_reps: list[tuple[int, dict[str, Any]]] = []
    overflow_reps: list[dict[str, Any]] = []
    for pkey in sorted(by_pattern.keys()):
        entries = by_pattern[pkey]
        max_priority = max(e[0] for e in entries)
        best_priority_entries = [e for e in entries if e[0] == max_priority]
        first_entry = best_priority_entries[0]
        prioritized_reps.append((first_entry[0], first_entry[2]))
        outlier_entry = max(entries, key=lambda item: (item[0], item[1]))
        if outlier_entry[2].get("evidence_id") != first_entry[2].get("evidence_id"):
            overflow_reps.append(outlier_entry[2])
        for entry in entries:
            eid = entry[2].get("evidence_id")
            if eid not in {first_entry[2].get("evidence_id"), outlier_entry[2].get("evidence_id")}:
                overflow_reps.append(entry[2])

    prioritized_reps.sort(key=lambda item: item[0], reverse=True)
    ordered = [item[1] for item in prioritized_reps] + overflow_reps
    selected: list[dict[str, Any]] = []
    running_chars = 0
    for compact in ordered[:max_records]:
        serialized = json.dumps(compact, separators=(",", ":"), default=str)
        if running_chars + len(serialized) > max_chars and selected:
            break
        selected.append(compact)
        running_chars += len(serialized)
        eid = str(compact.get("evidence_id") or "").strip()
        if eid:
            seen_llm_ids.add(eid)

    omitted_similar = max(0, len(new_compacts) - len(selected))
    return selected, len(new_compacts), dup_count, omitted_similar


def build_evidence_digest_for_llm(
    records: Sequence[EvidenceRecord | Mapping[str, Any]],
    *,
    max_groups: int = 10,
    max_chars: int = 2400,
) -> dict[str, Any]:
    """Build a bounded digest where every citation ID is paired with its source content."""
    if not records:
        return {"total_collected": 0, "groups": [], "evidence": [], "valid_evidence_ids": []}
    shared_corr, shared_trace = find_cross_service_correlation_ids(records)
    groups = aggregate_evidence_records(records, max_groups=max_groups, max_sample_ids=3)
    sorted_records = sorted(
        (_as_dict(rec) for rec in records),
        key=lambda rec: (
            6 if str(rec.get("source_type") or "").lower() in {"metric", "metrics", "get_metrics"}
            else 5 if str(rec.get("source_type") or "").lower() == "trace"
            else 4 if _signal_priority_score(rec) >= 4
            else 3 if str(rec.get("source_type") or "").lower() in {"deployment", "deploy"}
            else _signal_priority_score(rec),
            _signal_priority_score(rec),
        ),
        reverse=True,
    )
    group_rep_ids: list[str] = []
    for g in groups:
        for rep_id in g.get("representative_evidence_ids") or []:
            if rep_id and rep_id not in group_rep_ids:
                group_rep_ids.append(str(rep_id))
    by_id = {str(rec.get("evidence_id") or "").strip(): rec for rec in sorted_records if str(rec.get("evidence_id") or "").strip()}
    metric_trends: dict[str, str] = {}
    for group in groups:
        if str(group.get("source_type") or "").lower() not in {"metric", "metrics", "get_metrics"}:
            continue
        metric_stats = (group.get("numeric_stats") or {}).get("value") if isinstance(group.get("numeric_stats"), Mapping) else None
        if not isinstance(metric_stats, Mapping) or int(metric_stats.get("count") or 0) < 2:
            continue
        trend = f"{metric_stats.get('min')}..{metric_stats.get('max')} n={metric_stats.get('count')}"
        for rep_id in group.get("representative_evidence_ids") or []:
            metric_trends[str(rep_id)] = trend
    # Lead with one representative from each diagnostic family, then include
    # additional metric series and samples if the bounded prompt has room.
    type_order = (
        "metric", "metrics", "get_metrics", "trace", "log", "deployment", "deploy",
        "code", "change", "alert", "db_record", "db_diagnostic", "db_schema", "db_advisor", "db_log",
    )
    reps_by_type: dict[str, list[list[str]]] = defaultdict(list)
    for group in groups:
        ids = [str(eid) for eid in group.get("representative_evidence_ids") or [] if str(eid) in by_id]
        if ids:
            reps_by_type.setdefault(str(group.get("source_type") or "").lower(), []).append(ids)
    interleaved: list[str] = []
    for source_type in type_order:
        family_groups = reps_by_type.get(source_type, [])
        if family_groups:
            interleaved.append(family_groups[0][0])
    for source_type in type_order:
        family_groups = reps_by_type.get(source_type, [])
        interleaved.extend(group[0] for group in family_groups[1:] if group)
    for group_index in range(max((len(items) for items in reps_by_type.values()), default=0)):
        for source_type in type_order:
            family_groups = reps_by_type.get(source_type, [])
            if group_index < len(family_groups):
                interleaved.extend(family_groups[group_index][1:])
    candidate_ids = list(dict.fromkeys([
        *interleaved,
        *(str(rec.get("evidence_id") or "").strip() for rec in sorted_records),
    ]))
    evidence_items: list[dict[str, Any]] = []
    for evidence_id in candidate_ids:
        rec = by_id.get(evidence_id)
        if rec is None:
            continue
        compact = compact_evidence_record_for_llm(rec)
        item: dict[str, Any] = {
            "evidence_id": evidence_id,
            "source_type": compact.get("source_type"),
            "source": compact.get("source"),
        }
        if item["source_type"] in {"metric", "metrics", "get_metrics"}:
            item["data"] = compact.get("data") or {"summary": str(rec.get("summary") or "")[:100]}
            if evidence_id in metric_trends and isinstance(item["data"], dict):
                item["data"]["trend"] = metric_trends[evidence_id]
        elif compact.get("data") and item["source_type"] not in {"code", "change"}:
            item["data"] = compact["data"]
        else:
            cap = 400 if item["source_type"] in {"code", "change"} else 180
            item["content"] = (compact.get("content") or str(rec.get("content") or rec.get("summary") or ""))[:cap]
            if item["source_type"] in {"deployment", "deploy"}:
                item["summary"] = str(rec.get("summary") or "")[:100]
        evidence_items.append(item)

    # Group statistics add useful trend/context, while citation IDs are carried
    # only by content-bearing evidence entries below.
    compact_groups = []
    for group in groups:
        compact_group = {k: v for k, v in group.items() if k != "representative_evidence_ids"}
        compact_groups.append(compact_group)
    digest: dict[str, Any] = {
        "total_collected": len(records),
        "services": sorted({str(_as_dict(rec).get("source") or "") for rec in records if _as_dict(rec).get("source")}),
        "shared_correlation_ids": sorted(shared_corr)[:5],
        "shared_trace_ids": sorted(shared_trace)[:5],
        "groups": [],
        "evidence": evidence_items,
    }
    while len(json.dumps(digest, separators=(",", ":"), default=str)) > max_chars and len(digest["evidence"]) > 1:
        digest["evidence"].pop()
    digest["valid_evidence_ids"] = [str(item["evidence_id"]) for item in digest["evidence"]]
    while len(json.dumps(digest, separators=(",", ":"), default=str)) > max_chars and len(digest["evidence"]) > 0:
        digest["evidence"].pop()
        digest["valid_evidence_ids"] = [str(item["evidence_id"]) for item in digest["evidence"]]
    for group in compact_groups:
        digest["groups"].append(group)
        if len(json.dumps(digest, separators=(",", ":"), default=str)) > max_chars:
            digest["groups"].pop()
            break
    return digest


REPORT_CONTRACT = (
    "REPORT JSON SCHEMA (one object only; omit unused optional fields):\n"
    "{\n"
    '  "diagnosis_status": "supported" | "likely" | "inconclusive",\n'
    '  "severity": "low" | "medium" | "high" | "critical",\n'
    '  "disposition": "NO_ACTION" | "OBSERVE" | "NEEDS_DEV" | "NEEDS_ONCALL" | "ESCALATE",\n'
    '  "confidence": 0.0-1.0,\n'
    '  "summary": "1-2 concise sentences covering observed symptom, mechanism/dependency, and timing",\n'
    '  "root_cause": "Best evidence-supported mechanism when supported or likely; null when inconclusive",\n'
    '  "observed_facts": ["[ev-...] concise observation preserving values, IDs, and timestamps (max 5)"],\n'
    '  "hypotheses": ["unresolved, competing, or rejected explanations worth recording (max 4)"],\n'
    '  "uncertainties": ["remaining open gaps, timing caveats, or missing telemetry (max 4)"],\n'
    '  "supporting_evidence_ids": ["exact retrieved ev-* IDs only"],\n'
    '  "recommended_remediation": ["concise non-destructive next step targeting real gaps (max 3)"]\n'
    "}\n"
    "Severity: low=benign/no impact; medium=localized degradation; high=repeated failures/SLO breach; critical=widespread/data/security.\n"
    "Disposition: NO_ACTION=benign; OBSERVE=monitor; NEEDS_DEV=contained engineering fix; NEEDS_ONCALL=active ops action; ESCALATE=urgent coordinated response.\n"
    "Use 'supported' ONLY when retrieved evidence establishes the causal mechanism explaining the alert "
    "(not merely restating that the alert metric spiked) and matches both the reported symptom outcome and timeframe. "
    "Use 'likely' when the error/latency mechanism is evidenced while its underlying triggering cause or timing link remains unconfirmed. "
    "Use 'inconclusive' when telemetry only confirms the symptom, fails to distinguish explanations, or lacks enough signal to isolate a mechanism. "
    "Never cite [untrusted_incident], prompt tags, or placeholder IDs as ev-* evidence citations; cite ONLY exact [ev-*] IDs from RETRIEVED EVIDENCE. "
    "BEFORE_BREACH and DURING_BREACH are internal prompt temporal markers — write natural phrases ('before breach onset' / 'during the breach window') instead of echoing raw uppercase tags."
)


def log_pattern_label(rec: EvidenceRecord) -> str:
    """Short human-readable grouping label for a log record's event/error pattern."""
    meta = rec.metadata if isinstance(rec.metadata, Mapping) else {}
    ev_name = str(meta.get("event_name") or "").strip()
    err_type = str(meta.get("error_type") or "").strip()
    severity = str(meta.get("severity") or "").strip().lower()
    result = str(meta.get("result") or "").strip().lower()
    base = ev_name or str(meta.get("message") or rec.summary or "log").strip()[:48]
    if err_type:
        return f"{base} ({err_type})"
    if severity or result:
        return f"{base} ({'/'.join(p for p in (severity, result) if p)})"
    return base


def format_evidence_for_prompt(
    records: Sequence[EvidenceRecord],
    *,
    extra_secrets: Sequence[str] = (),
    attempted_trace_ids: Mapping[str, str] | None = None,
    log_query_truncated: bool = False,
    max_records: int = 30,
    breach_start: datetime | None = None,
) -> str:
    """Shared deterministic prompt evidence formatter used by single-call and hybrid workflows."""
    from app.shared.langsmith import sanitize_sensitive_text

    if not records:
        return "(none)"

    ordered = sorted(
        records,
        key=lambda rec: (
            rec.timestamp is None,
            rec.timestamp or datetime.max.replace(tzinfo=timezone.utc),
            rec.evidence_id,
        ),
    )
    shared_corr, shared_trace = find_cross_service_correlation_ids(ordered)
    lines: list[str] = []
    if shared_corr or shared_trace:
        corr_text = ", ".join(sorted(shared_corr)[:8]) or "none"
        trace_text = ", ".join(sorted(shared_trace)[:8]) or "none"
        lines.append(f"Shared cross-service IDs: correlation=[{corr_text}], trace=[{trace_text}].")

    trace_summary_lines, fetched_trace_ids = summarize_traces_for_llm(ordered)
    attempted_map = dict(attempted_trace_ids or {})
    for tid in fetched_trace_ids:
        attempted_map[tid] = "retrieved"
    all_fetched = fetched_trace_ids | {tid for tid, st in attempted_map.items() if st == "retrieved"}

    non_trace_records: list[EvidenceRecord] = []
    log_timestamps: list[datetime] = []
    log_trace_patterns: list[tuple[str, str]] = []
    inspected_patterns: set[str] = set()
    observed_durations_ms: list[float] = []
    metric_notes: list[str] = []

    for rec in ordered:
        st = str(rec.source_type or "").lower()
        if st in {"trace", "traces"}:
            continue
        non_trace_records.append(rec)
        meta = rec.metadata if isinstance(rec.metadata, Mapping) else {}
        if st in {"log", "logs"}:
            if rec.timestamp is not None:
                dt = rec.timestamp if rec.timestamp.tzinfo else rec.timestamp.replace(tzinfo=timezone.utc)
                log_timestamps.append(dt.astimezone(timezone.utc))
            tid = extract_record_trace_id(rec)
            if tid:
                pat = log_pattern_label(rec)
                if tid in all_fetched:
                    inspected_patterns.add(pat)
                log_trace_patterns.append((tid, pat))
            dur = meta.get("duration_ms")
            if isinstance(dur, (int, float)) and not isinstance(dur, bool) and 0 < dur <= 86_400_000:
                observed_durations_ms.append(float(dur))
        if st in {"metric", "metrics", "get_metrics"} and meta.get("interpretation_note"):
            m_name = str(meta.get("metric_name") or meta.get("query") or rec.evidence_id)
            note = f"{m_name}: {meta['interpretation_note']}"
            if note not in metric_notes:
                metric_notes.append(note)

    if log_timestamps:
        span_note = " (truncated at query limit)" if log_query_truncated else ""
        lines.append(
            f"Retrieved log span: {min(log_timestamps).strftime('%Y-%m-%dT%H:%M:%SZ')} .. "
            f"{max(log_timestamps).strftime('%Y-%m-%dT%H:%M:%SZ')}{span_note}."
        )
    if all_fetched:
        preview = ", ".join(sorted(all_fetched)[:8])
        more = f" (+{len(all_fetched) - 8} more)" if len(all_fetched) > 8 else ""
        lines.append(f"Retrieved trace_id(s): {preview}{more}.")
    attempted_non_ok = sorted(f"{tid} ({st})" for tid, st in attempted_map.items() if st != "retrieved")
    if attempted_non_ok:
        lines.append(f"Attempted trace_id(s) without spans: {', '.join(attempted_non_ok[:6])}.")

    seen_leads: set[str] = set()
    uninspected_leads: list[str] = []
    same_pattern_counts: dict[str, int] = {}
    for tid, pat in log_trace_patterns:
        if tid in all_fetched or tid in attempted_map or tid in seen_leads:
            continue
        seen_leads.add(tid)
        if pat in inspected_patterns:
            same_pattern_counts[pat] = same_pattern_counts.get(pat, 0) + 1
        else:
            uninspected_leads.append(f"{tid} [{pat}]")
    if uninspected_leads:
        lines.append(f"Unfetched trace_id(s) observed in logs: {', '.join(uninspected_leads[:6])}.")
    if same_pattern_counts:
        summary = ", ".join(f"{p} ({n})" for p, n in sorted(same_pattern_counts.items()))
        lines.append(f"Additional unfetched trace_id(s) matching already-inspected patterns: {summary}.")

    if metric_notes:
        lines.append("Metric semantics: " + " | ".join(metric_notes[:3]))
    if observed_durations_ms:
        avg_ms = sum(observed_durations_ms) / len(observed_durations_ms)
        lines.append(
            f"Log duration_ms sample (n={len(observed_durations_ms)}, not a percentile): "
            f"min={min(observed_durations_ms):.1f}ms, max={max(observed_durations_ms):.1f}ms, avg={avg_ms:.1f}ms."
        )

    def _priority(rec: EvidenceRecord) -> int:
        st = str(rec.source_type or "").lower()
        if st in {"metric", "metrics", "get_metrics"}:
            return 0
        if st in {"alert", "alerts", "deployment", "deploy", "code", "change"}:
            return 1
        if st.startswith("db_"):
            return 2
        if st in {"log", "logs"}:
            lvl = str((rec.metadata or {}).get("severity") or "").lower()
            return 3 if lvl in {"error", "critical", "fatal"} else 4 if lvl in {"warn", "warning"} else 5
        return 6

    inline_pool = non_trace_records if trace_summary_lines else ordered
    if len(inline_pool) <= max_records:
        selected = inline_pool
    else:
        ranked = sorted(
            inline_pool,
            key=lambda rec: (
                _priority(rec),
                rec.timestamp is None,
                rec.timestamp or datetime.max.replace(tzinfo=timezone.utc),
                rec.evidence_id,
            ),
        )
        # Ensure high-signal diversity: reserve up to 2 records per priority bucket
        # (e.g., error logs, alerts/deploys/code, DB diagnostics, warn logs, metrics)
        # so a flood of filler records from one source never starves other signals.
        reserved: list[EvidenceRecord] = []
        reserved_ids: set[str] = set()
        bucket_counts: dict[int, int] = {}
        for rec in ranked:
            if len(reserved) >= max_records:
                break
            bucket = _priority(rec)
            if bucket_counts.get(bucket, 0) < 2:
                reserved.append(rec)
                reserved_ids.add(rec.evidence_id)
                bucket_counts[bucket] = bucket_counts.get(bucket, 0) + 1
        for rec in ranked:
            if len(reserved) >= max_records:
                break
            if rec.evidence_id not in reserved_ids:
                reserved.append(rec)
                reserved_ids.add(rec.evidence_id)
        selected = sorted(
            reserved,
            key=lambda rec: (
                rec.timestamp is None,
                rec.timestamp or datetime.max.replace(tzinfo=timezone.utc),
                rec.evidence_id,
            ),
        )

    max_chars = 600 if len(selected) <= 20 else 440
    for rec in selected:
        ts = rec.timestamp.isoformat() if rec.timestamp else "unknown"
        compact = compact_evidence_record_for_llm(rec)
        if rec.source_type == "db_schema":
            body = json.dumps(compact.get("data") or {}, separators=(",", ":"), default=str)
            limit = 1800
        else:
            payload = compact.get("data")
            if isinstance(payload, Mapping) and payload:
                cleaned_data = {
                    k: v
                    for k, v in payload.items()
                    if k not in {"labels", "structuredMetadata", "line"} and v not in (None, "", [], {})
                }
                body = sanitize_sensitive_text(
                    json.dumps(cleaned_data, separators=(",", ":"), ensure_ascii=False, default=str),
                    extra_secrets=extra_secrets,
                )
            else:
                body = sanitize_sensitive_text(rec.content or rec.summary, extra_secrets=extra_secrets)
            limit = max_chars
        if len(body) > limit:
            body = body[:limit] + "..."
        obs_kind = (rec.metadata or {}).get("observation_kind")
        is_query_time_snapshot = obs_kind in {
            "current_rule_state",
            "current_database_state",
            "current_performance_diagnostics",
        }
        kind_tag = f", {obs_kind}" if is_query_time_snapshot else ""
        temporal_tag = ""
        if not is_query_time_snapshot and breach_start is not None and rec.timestamp is not None:
            onset = breach_start.replace(tzinfo=timezone.utc) if breach_start.tzinfo is None else breach_start.astimezone(timezone.utc)
            observed = rec.timestamp.replace(tzinfo=timezone.utc) if rec.timestamp.tzinfo is None else rec.timestamp.astimezone(timezone.utc)
            temporal_tag = ", BEFORE_BREACH" if observed < onset else ", DURING_BREACH"
        lines.append(f"- [{rec.evidence_id}] ({rec.source_type}, {rec.source}, {ts}{kind_tag}{temporal_tag}): {body}")

    omitted = len(inline_pool) - len(selected)
    if omitted > 0:
        lines.append(f"- (... {omitted} additional lower-priority record(s) omitted from inline view; full set retained for audit)")
    if trace_summary_lines:
        lines.extend(trace_summary_lines)
    return "\n".join(lines)
