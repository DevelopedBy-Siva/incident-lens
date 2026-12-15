"""Provider-neutral lifecycle span helpers for IncidentLens operations."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

_SAFE_METADATA_FIELDS = {
    "action_count",
    "candidate_count",
    "decision_source",
    "environment",
    "error_type",
    "incident_id",
    "input_tokens",
    "log_count",
    "output_tokens",
    "policy_result",
    "project_id",
    "record_count",
    "result",
    "source",
    "status",
}


class _NoOpSpan:
    def set_tag(self, *_args, **_kwargs):
        return self

    def set_metric(self, *_args, **_kwargs):
        return self


def safe_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Return low-cardinality metadata that cannot contain credentials."""
    cleaned: dict[str, Any] = {}
    for key, value in (metadata or {}).items():
        if key not in _SAFE_METADATA_FIELDS or value is None:
            continue
        if isinstance(value, (str, bool, int, float)):
            cleaned[key] = value
    return cleaned


@dataclass
class TelemetrySpan:
    """Small adapter for lifecycle spans."""

    span: Any = None

    def tag(self, key: str, value: Any) -> None:
        values = safe_metadata({key: value})
        if key not in values:
            return
        if self.span is not None:
            self.span.set_tag(key, values[key])

    def tags(self, metadata: Mapping[str, Any] | None) -> None:
        values = safe_metadata(metadata)
        for key, value in values.items():
            if self.span is not None:
                self.span.set_tag(key, value)

    def metrics(self, metrics: Mapping[str, int | float | None]) -> None:
        values = {
            key: value
            for key, value in metrics.items()
            if value is not None and isinstance(value, (int, float))
        }
        for key, value in values.items():
            if self.span is not None:
                self.span.set_metric(key, value)


@contextmanager
def trace_operation(
    name: str,
    *,
    plane: str,
    metadata: Mapping[str, Any] | None = None,
) -> Iterator[TelemetrySpan]:
    """Create a lifecycle span for an IncidentLens operation."""
    _ = (name, plane, metadata)
    yield TelemetrySpan(span=_NoOpSpan())
