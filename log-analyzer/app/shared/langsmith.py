"""LangSmith tracing configuration and metadata sanitization."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from app.shared.incident_policy import POLICY_VERSION

try:
    from langsmith import trace as _langsmith_trace
except ImportError:  # Keep unit tests importable if langsmith is absent.
    _langsmith_trace = None


DEFAULT_LANGSMITH_ENDPOINT = "https://api.smith.langchain.com"
DEFAULT_LANGSMITH_PROJECT = "incident-lens"

_SAFE_TRACE_METADATA_FIELDS = frozenset(
    {
        "diagnosis_status",
        "duration_ms",
        "environment",
        "error_type",
        "execution_status",
        "guardrail_result",
        "incident_id",
        "input_tokens",
        "investigation_id",
        "model_calls",
        "model_name",
        "model_provider",
        "output_tokens",
        "project_id",
        "prompt_version",
        "result_count",
        "source",
        "step",
        "tool_calls",
        "tool_name",
        "tool_status",
        "total_tokens",
        "workflow_name",
    }
)

_SENSITIVE_KEY_FRAGMENTS = (
    "api_key",
    "apikey",
    "auth_token",
    "authorization",
    "connection_string",
    "cookie",
    "credential",
    "database_url",
    "dsn",
    "password",
    "private_key",
    "secret",
    "token",
    "webhook",
)

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{12,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(authorization\s*[:=]\s*basic\s+)[A-Za-z0-9+/=]{8,}"), r"\1[REDACTED]"),
    # Database connection strings with embedded credentials
    (
        re.compile(
            r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss)(?:\+[a-z0-9_]+)?://)([^\s:@/]+):([^\s@/]+)@"
        ),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    # Provider / platform API tokens (OpenAI, Anthropic, Groq, LangSmith, GitHub, Grafana, AWS)
    (
        re.compile(
            r"\b(sk-(?:proj-|ant-)?[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9]{16,}|ls__[A-Za-z0-9_-]{12,}|gh[pous]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|gl(?:c|sa)_[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    # JWT tokens
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    # Generic key/value secrets
    (
        re.compile(
            r"(?i)\b((?:api[-_]?key|app[-_]?key|auth[-_]?token|secret|password|token|webhook_secret|dsn|database_url)\s*[:=]\s*['\"]?)([^\s'\",;]{6,})"
        ),
        r"\1[REDACTED]",
    ),
    # Payment identifiers, PANs, SSNs, and customer email PII
    (re.compile(r"\b(?:pi|pm|ch|tok|cus|card)_[A-Za-z0-9]{10,}\b"), "[REDACTED_PAYMENT_ID]"),
    # PANs may contain spaces/hyphens, but decimal telemetry must never be
    # interpreted as a card number (including a long fractional component).
    (re.compile(r"(?<![\d.])(?:\d[ -]?){13,16}(?![\d.])"), "[REDACTED_PAN]"),
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
)

_CORRELATION_FIELD_PATTERN = re.compile(
    r"(?i)(\b(?:request|correlation|trace|span)[_-]?id[\"']?\s*[:=]\s*[\"']?)"
    r"([A-Za-z0-9_.:-]{4,128})"
)


def sanitize_sensitive_text(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Scrub credentials, DSNs, bearer tokens, API keys, payment IDs, and PII from strings."""
    # Preserve opaque observability identifiers before the generic PAN scrubber
    # sees digit-heavy request IDs as payment card numbers.
    protected_ids: list[str] = []

    def _protect_identifier(match: re.Match[str]) -> str:
        protected_ids.append(match.group(2))
        return f"{match.group(1)}__IL_CORRELATION_ID_{len(protected_ids) - 1}__"

    cleaned = _CORRELATION_FIELD_PATTERN.sub(_protect_identifier, text)
    for secret in extra_secrets:
        token = str(secret or "").strip()
        if len(token) >= 6 and token in cleaned:
            cleaned = cleaned.replace(token, "[REDACTED_SECRET]")
    for pattern, replacement in _REDACTION_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    for index, identifier in enumerate(protected_ids):
        cleaned = cleaned.replace(f"__IL_CORRELATION_ID_{index}__", identifier)
    return cleaned


_SAFE_METRIC_TOKEN_KEYS = frozenset(
    {
        "input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "cached_tokens",
        "total_tokens",
        "max_total_tokens",
    }
)


def _is_dropped_sensitive_entry(key: str, value: Any) -> bool:
    if key in _SAFE_METRIC_TOKEN_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
        return False
    return _is_sensitive_key(key)


def sanitize_payload(
    value: Any,
    *,
    extra_secrets: Sequence[str] = (),
) -> Any:
    """Recursively sanitize dicts, lists, and strings for safe LLM or LangSmith use."""
    if isinstance(value, Mapping):
        return {
            str(k): sanitize_payload(v, extra_secrets=extra_secrets)
            for k, v in value.items()
            if not _is_dropped_sensitive_entry(str(k), v)
        }
    if isinstance(value, (list, tuple)):
        return [sanitize_payload(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, str):
        return sanitize_sensitive_text(value, extra_secrets=extra_secrets)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return sanitize_sensitive_text(str(value), extra_secrets=extra_secrets)


def _enabled(value: str | None) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _is_sensitive_key(key: str) -> bool:
    lowered = key.strip().lower()
    return any(fragment in lowered for fragment in _SENSITIVE_KEY_FRAGMENTS)


def _sanitize_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {
            str(k): _sanitize_value(v)
            for k, v in value.items()
            if not _is_sensitive_key(str(k))
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    if isinstance(value, str):
        return sanitize_sensitive_text(value)
    if isinstance(value, (bool, int, float)) or value is None:
        return value
    return sanitize_sensitive_text(str(value))


@dataclass(frozen=True)
class LangSmithSettings:
    """Non-secret configuration view for LangSmith observability."""

    enabled: bool = False
    project: str = DEFAULT_LANGSMITH_PROJECT
    endpoint: str = DEFAULT_LANGSMITH_ENDPOINT
    api_key: str | None = field(default=None, repr=False)


def configured_langsmith_settings() -> LangSmithSettings:
    """Load LangSmith settings from environment variables."""
    enabled = _enabled(os.getenv("LANGSMITH_TRACING")) or _enabled(
        os.getenv("LANGCHAIN_TRACING_V2")
    )
    api_key = (
        os.getenv("LANGSMITH_API_KEY") or os.getenv("LANGCHAIN_API_KEY") or ""
    ).strip() or None
    project = (
        os.getenv("LANGSMITH_PROJECT")
        or os.getenv("LANGCHAIN_PROJECT")
        or DEFAULT_LANGSMITH_PROJECT
    ).strip() or DEFAULT_LANGSMITH_PROJECT
    endpoint = (
        os.getenv("LANGSMITH_ENDPOINT")
        or os.getenv("LANGCHAIN_ENDPOINT")
        or DEFAULT_LANGSMITH_ENDPOINT
    ).strip() or DEFAULT_LANGSMITH_ENDPOINT
    return LangSmithSettings(
        enabled=enabled,
        project=project,
        endpoint=endpoint,
        api_key=api_key,
    )


def sanitize_trace_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Allow only explicit non-secret trace metadata fields with scalar values."""
    cleaned: dict[str, Any] = {}
    for raw_key, value in (metadata or {}).items():
        key = str(raw_key)
        if key not in _SAFE_TRACE_METADATA_FIELDS or _is_sensitive_key(key):
            continue
        if value is None:
            continue
        if isinstance(value, (str, bool, int, float)):
            cleaned[key] = value
    return cleaned


def langsmith_run_config(
    *,
    investigation_id: str,
    workflow_name: str,
    model_name: str,
    model_provider: str | None = None,
    prompt_version: str = POLICY_VERSION,
    extra_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a LangChain/LangGraph RunnableConfig with sanitized trace metadata."""
    merged: dict[str, Any] = dict(extra_metadata or {})
    merged.update(
        {
            "investigation_id": investigation_id,
            "workflow_name": workflow_name,
            "model_name": model_name,
            "model_provider": model_provider,
            "prompt_version": prompt_version,
        }
    )
    metadata = sanitize_trace_metadata(merged)
    tags = [
        tag
        for tag in dict.fromkeys(
            [workflow_name, model_provider or "", model_name, prompt_version]
        )
        if tag
    ]
    return {
        "run_name": workflow_name,
        "tags": tags,
        "metadata": metadata,
    }


@contextmanager
def trace_workflow(
    *,
    investigation_id: str,
    workflow_name: str,
    model_name: str,
    model_provider: str | None = None,
    prompt_version: str = POLICY_VERSION,
    inputs: Mapping[str, Any] | None = None,
    extra_metadata: Mapping[str, Any] | None = None,
    run_type: str = "chain",
) -> Iterator[Any]:
    """Open a LangSmith trace span when tracing and credentials are configured."""
    settings = configured_langsmith_settings()
    config = langsmith_run_config(
        investigation_id=investigation_id,
        workflow_name=workflow_name,
        model_name=model_name,
        model_provider=model_provider,
        prompt_version=prompt_version,
        extra_metadata=extra_metadata,
    )
    if not (settings.enabled and settings.api_key and _langsmith_trace is not None):
        yield None
        return

    sanitized_inputs = _sanitize_value(inputs) if inputs is not None else None
    with _langsmith_trace(
        name=workflow_name,
        run_type=run_type,  # type: ignore[arg-type]
        project_name=settings.project,
        inputs=sanitized_inputs,
        tags=config["tags"],
        metadata=config["metadata"],
    ) as run:
        yield run


@dataclass
class ToolTraceHandle:
    """Allows callers to record tool outcome metrics on an active LangSmith run."""

    run: Any = None

    def record_outcome(
        self,
        *,
        status: str,
        result_count: int,
        duration_ms: float,
        evidence_ids: list[str],
        error: str | None = None,
    ) -> None:
        if self.run is None:
            return
        meta = sanitize_trace_metadata(
            {
                "tool_status": status,
                "result_count": result_count,
                "duration_ms": round(duration_ms, 3),
            }
        )
        meta["evidence_ids"] = list(evidence_ids)
        if hasattr(self.run, "add_metadata"):
            self.run.add_metadata(meta)
        outputs = sanitize_payload(
            {
                "status": status,
                "result_count": result_count,
                "duration_ms": round(duration_ms, 3),
                "evidence_ids": list(evidence_ids),
            }
        )
        safe_error = sanitize_sensitive_text(error) if error else None
        if hasattr(self.run, "end"):
            self.run.end(outputs=outputs, error=safe_error)


@contextmanager
def trace_tool_call(
    *,
    tool_name: str,
    arguments: Mapping[str, Any] | None = None,
    investigation_id: str = "standalone",
    workflow_name: str = "investigation_tools",
    model_name: str = "deterministic",
    prompt_version: str = POLICY_VERSION,
) -> Iterator[ToolTraceHandle]:
    """Trace an investigation tool call in LangSmith with sanitized arguments and outcome."""
    settings = configured_langsmith_settings()
    metadata = sanitize_trace_metadata(
        {
            "investigation_id": investigation_id,
            "workflow_name": workflow_name,
            "model_name": model_name,
            "prompt_version": prompt_version,
            "tool_name": tool_name,
        }
    )
    if not (settings.enabled and settings.api_key and _langsmith_trace is not None):
        yield ToolTraceHandle(run=None)
        return

    sanitized_inputs = _sanitize_value(dict(arguments or {}))
    with _langsmith_trace(
        name=tool_name,
        run_type="tool",
        project_name=settings.project,
        inputs=sanitized_inputs,
        tags=[workflow_name, tool_name],
        metadata=metadata,
    ) as run:
        yield ToolTraceHandle(run=run)


@contextmanager
def trace_stage(
    *,
    stage_name: str,
    investigation_id: str,
    workflow_name: str,
    model_name: str = "deterministic",
    model_provider: str | None = None,
    prompt_version: str = POLICY_VERSION,
    inputs: Mapping[str, Any] | None = None,
    run_type: str = "chain",
) -> Iterator[Any]:
    """Trace an internal workflow stage (evidence_retrieval, report_generation, validation)."""
    settings = configured_langsmith_settings()
    metadata = sanitize_trace_metadata(
        {
            "investigation_id": investigation_id,
            "workflow_name": workflow_name,
            "model_name": model_name,
            "model_provider": model_provider,
            "prompt_version": prompt_version,
            "step": stage_name,
        }
    )
    if not (settings.enabled and settings.api_key and _langsmith_trace is not None):
        yield None
        return

    sanitized_inputs = _sanitize_value(dict(inputs or {})) if inputs is not None else None
    with _langsmith_trace(
        name=stage_name,
        run_type=run_type,  # type: ignore[arg-type]
        project_name=settings.project,
        inputs=sanitized_inputs,
        tags=[workflow_name, stage_name],
        metadata=metadata,
    ) as run:
        yield run
