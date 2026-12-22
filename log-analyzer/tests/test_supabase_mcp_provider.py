from __future__ import annotations

import pytest

from app.serving.supabase_mcp_provider import (
    SupabaseMCPMappingError,
    build_supabase_remote_arguments,
)


def test_database_log_sql_uses_the_requested_incident_window():
    schema = {
        "type": "object",
        "properties": {"sql": {"type": "string"}},
        "required": ["sql"],
    }
    args, metadata = build_supabase_remote_arguments(
        "get_database_logs",
        "query_logs",
        schema,
        {
            "log_source": "postgres",
            "time_range": {
                "start": "2026-12-16T10:00:00Z",
                "end": "2026-12-16T10:05:00Z",
            },
        },
        {"allowed_log_sources": ["postgres"]},
    )
    assert "source = 'postgres_logs'" in args["sql"]
    assert "timestamp >= '2026-12-16T10:00:00.000000Z'" in args["sql"]
    assert "timestamp <= '2026-12-16T10:05:00.000000Z'" in args["sql"]
    assert metadata["time_range"] == {
        "start": "2026-12-16T10:00:00.000000Z",
        "end": "2026-12-16T10:05:00.000000Z",
    }


def test_database_log_mapping_fails_closed_without_bounded_remote_arguments():
    request = {
        "log_source": "postgres",
        "time_range": {
            "start": "2026-12-16T10:00:00Z",
            "end": "2026-12-16T10:05:00Z",
        },
    }
    with pytest.raises(SupabaseMCPMappingError, match="cannot enforce the incident time range"):
        build_supabase_remote_arguments(
            "get_database_logs",
            "get_logs",
            {"type": "object", "properties": {"service": {"type": "string"}}},
            request,
            {"allowed_log_sources": ["postgres"]},
        )


def test_database_log_mapping_rejects_invalid_or_oversized_windows():
    schema = {"type": "object", "properties": {"sql": {"type": "string"}}}
    for time_range in (
        {"start": "2026-12-16T10:00:00Z", "end": "2026-12-16T09:00:00Z"},
        {"start": "2026-12-15T00:00:00Z", "end": "2026-12-16T10:00:00Z"},
    ):
        with pytest.raises(SupabaseMCPMappingError):
            build_supabase_remote_arguments(
                "get_database_logs",
                "query_logs",
                schema,
                {"log_source": "postgres", "time_range": time_range},
                {"allowed_log_sources": ["postgres"]},
            )
