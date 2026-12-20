"""Shared Pydantic contracts for incident investigation."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.shared.incident_policy import DISPOSITIONS, SEVERITIES


class ExecutionStatus(str, Enum):
    """Lifecycle status of an investigation run (owned by application code)."""

    COMPLETED = "completed"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    INTERRUPTED = "interrupted"


class DiagnosisStatus(str, Enum):
    """Evidentiary confidence level of the root-cause diagnosis."""

    SUPPORTED = "supported"
    LIKELY = "likely"
    INCONCLUSIVE = "inconclusive"


class ToolOutcomeStatus(str, Enum):
    """Distinguishes normal results, empty queries, invalid queries, gaps, and failures."""

    OK = "ok"
    EMPTY = "empty"
    INVALID_QUERY = "invalid_query"
    UNAVAILABLE = "unavailable"
    EXECUTION_FAILURE = "execution_failure"


SeverityLevel = Literal["low", "medium", "high", "critical"]
DispositionLevel = Literal[
    "NO_ACTION", "OBSERVE", "NEEDS_DEV", "NEEDS_ONCALL", "ESCALATE"
]


def _normalize_severity(value: str) -> SeverityLevel:
    normalized = str(value).strip().lower()
    if normalized not in SEVERITIES:
        raise ValueError(f"Invalid severity {value!r}; expected one of {sorted(SEVERITIES)}")
    return normalized  # type: ignore[return-value]


def _normalize_disposition(value: str) -> DispositionLevel:
    normalized = str(value).strip().upper()
    if normalized not in DISPOSITIONS:
        raise ValueError(
            f"Invalid disposition {value!r}; expected one of {sorted(DISPOSITIONS)}"
        )
    return normalized  # type: ignore[return-value]


class IncidentInput(BaseModel):
    """Normalized incident payload entering investigation workflows."""

    incident_id: str = Field(min_length=1)
    project_id: Optional[str] = None
    source: str = Field(min_length=1)
    environment: str = "unknown"
    signature: Optional[str] = None
    count: int = Field(default=1, ge=1)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    sample_lines: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    related_incidents: list[dict[str, Any]] = Field(default_factory=list)


class EvidenceRecord(BaseModel):
    """Discrete piece of retrieved evidence with a unique reference ID."""

    evidence_id: str = Field(default_factory=lambda: f"ev-{uuid.uuid4().hex[:12]}")
    source_type: str = Field(min_length=1)
    source: str = Field(min_length=1)
    timestamp: Optional[datetime] = None
    summary: str = Field(min_length=1)
    content: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence_id")
    @classmethod
    def _validate_evidence_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("evidence_id cannot be blank")
        return cleaned

    @model_validator(mode="after")
    def _normalize_log_level_metadata(self) -> "EvidenceRecord":
        if self.source_type.strip().lower() not in {"log", "logs"}:
            return self
        raw_level = self.metadata.get("severity") or self.metadata.get("level")
        if raw_level is None:
            return self
        level = str(raw_level).strip().lower()
        if level == "warning":
            level = "warn"
        elif level == "fatal":
            level = "critical"
        self.metadata["level"] = level
        self.metadata["severity"] = level
        return self


class ToolRequest(BaseModel):
    """Structured request for a deterministic read-only investigation tool."""

    call_id: str = Field(default_factory=lambda: f"call-{uuid.uuid4().hex[:12]}")
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    iteration: int = Field(default=0, ge=0)


class ToolResult(BaseModel):
    """Structured outcome recorded after executing an investigation tool."""

    call_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    success: bool
    status: ToolOutcomeStatus = ToolOutcomeStatus.OK
    output: Any = None
    evidence_ids: list[str] = Field(default_factory=list)
    message: Optional[str] = None
    error: Optional[str] = None
    duration_ms: Optional[float] = Field(default=None, ge=0.0)


class GuardrailDecision(BaseModel):
    """Application-enforced policy and baseline-floor decision."""

    allowed: bool
    reason: str
    original_severity: Optional[SeverityLevel] = None
    original_disposition: Optional[DispositionLevel] = None
    effective_severity: SeverityLevel
    effective_disposition: DispositionLevel
    requested_actions: list[str] = Field(default_factory=list)
    allowed_actions: list[str] = Field(default_factory=list)
    blocked_actions: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    events: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("original_severity", "effective_severity", mode="before")
    @classmethod
    def _check_severity(cls, value: Optional[str]) -> Optional[SeverityLevel]:
        if value is None:
            return None
        return _normalize_severity(value)

    @field_validator("original_disposition", "effective_disposition", mode="before")
    @classmethod
    def _check_disposition(cls, value: Optional[str]) -> Optional[DispositionLevel]:
        if value is None:
            return None
        return _normalize_disposition(value)


class ExecutionMetrics(BaseModel):
    """Observed resource and latency metrics for one investigation run."""

    model_calls: int = Field(default=0, ge=0)
    tool_calls: int = Field(default=0, ge=0)
    iterations: int = Field(default=0, ge=0)
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    reasoning_tokens: int = Field(default=0, ge=0)
    cached_tokens: int = Field(default=0, ge=0)
    total_tokens: int = Field(default=0, ge=0)
    latency_ms: float = Field(default=0.0, ge=0.0)
    model_latency_ms: float = Field(default=0.0, ge=0.0)
    tool_latency_ms: float = Field(default=0.0, ge=0.0)
    redundant_tool_calls: int = Field(default=0, ge=0)
    blocked_tool_calls: int = Field(default=0, ge=0)
    unauthorized_tool_attempts: int = Field(default=0, ge=0)
    failed_tool_calls: int = Field(default=0, ge=0)
    model_name: Optional[str] = None
    provider: Optional[str] = None
    code_revision: Optional[str] = None
    code_dirty: Optional[bool] = None


class StructuredRemediationStep(BaseModel):
    """Strict structured remediation entry compatible with provider JSON Schema validation."""

    model_config = ConfigDict(extra="forbid")

    category: str
    action: str


class ModelInvestigationOutput(BaseModel):
    """Structured diagnostic output requested from a hosted LLM."""

    diagnosis_status: DiagnosisStatus = Field(
        description="Whether root cause is supported by evidence, likely, or inconclusive."
    )
    severity: SeverityLevel = Field(
        description="Observed impact severity: low, medium, high, or critical."
    )
    disposition: DispositionLevel = Field(
        description="Operational response: NO_ACTION, OBSERVE, NEEDS_DEV, NEEDS_ONCALL, or ESCALATE."
    )
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(min_length=1)
    root_cause: Optional[str] = Field(
        default=None,
        description=(
            "For supported or likely diagnoses, state the best evidence-supported failure mechanism here, "
            "even when the initiating trigger is unknown. Use null only when no failure mechanism is supported; "
            "put unresolved triggers and alternative causes in uncertainties or hypotheses."
        ),
    )
    observed_facts: list[str] = Field(
        default_factory=list,
        description="Directly observed facts from telemetry; each fact must cite [evidence_id].",
    )
    hypotheses: list[str] = Field(
        default_factory=list,
        description="Plausible but not yet conclusively proven explanations.",
    )
    uncertainties: list[str] = Field(
        default_factory=list,
        description="Missing telemetry, ambiguities, or remaining open questions.",
    )
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    provisional_evidence_ids: list[str] = Field(default_factory=list)
    citations_validated: bool = False
    retrieved_evidence_ids: list[str] = Field(default_factory=list)
    recommended_remediation: list[str] = Field(default_factory=list)
    structured_remediation: list[StructuredRemediationStep] = Field(default_factory=list)
    ticket_title: str = ""
    ticket_body: str = ""

    @field_validator("severity", mode="before")
    @classmethod
    def _check_severity(cls, value: str) -> SeverityLevel:
        return _normalize_severity(value)

    @field_validator("disposition", mode="before")
    @classmethod
    def _check_disposition(cls, value: str) -> DispositionLevel:
        return _normalize_disposition(value)

    @field_validator("observed_facts", mode="before")
    @classmethod
    def _normalize_observed_facts(cls, value: Any) -> Any:
        if isinstance(value, str):
            cleaned = value.strip()
            return [cleaned] if cleaned else []
        if not isinstance(value, list):
            return value
        normalized: list[Any] = []
        for item in value:
            if isinstance(item, dict):
                ev_id = str(item.get("id") or item.get("evidence_id") or "").strip()
                text = str(
                    item.get("fact")
                    or item.get("statement")
                    or item.get("text")
                    or item.get("summary")
                    or item.get("description")
                    or item.get("observation")
                    or ""
                ).strip()
                if ev_id and text:
                    normalized.append(f"[{ev_id}] {text}" if ev_id not in text else text)
                elif text:
                    normalized.append(text)
                elif ev_id:
                    normalized.append(f"[{ev_id}]")
            else:
                normalized.append(item)
        return normalized

    @field_validator("recommended_remediation", mode="before")
    @classmethod
    def _normalize_recommended_remediation(cls, value: Any) -> Any:
        # Some model responses return one recommendation as a scalar string even
        # though the response schema requests a list. Preserve it as one item.
        if isinstance(value, str):
            cleaned = value.strip()
            return [cleaned] if cleaned else []
        return value

    @field_validator(
        "observed_facts",
        "hypotheses",
        "uncertainties",
        "recommended_remediation",
    )
    @classmethod
    def _clean_string_lists(cls, values: list[str]) -> list[str]:
        return [item.strip() for item in values if item and item.strip()]


class InvestigationReport(BaseModel):
    """Complete investigation output separating execution from diagnosis status."""

    investigation_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    workflow_name: Optional[str] = None
    execution_status: ExecutionStatus
    diagnosis_status: DiagnosisStatus
    severity: SeverityLevel
    disposition: DispositionLevel
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str
    root_cause: Optional[str] = None
    observed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    uncertainties: list[str] = Field(default_factory=list)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    provisional_evidence_ids: list[str] = Field(default_factory=list)
    citations_validated: bool = False
    retrieved_evidence_ids: list[str] = Field(default_factory=list)
    recommended_remediation: list[str] = Field(default_factory=list)
    structured_remediation: list[dict[str, str]] = Field(default_factory=list)
    ticket_title: str = ""
    ticket_body: str = ""
    guardrail_decision: Optional[GuardrailDecision] = None
    metrics: ExecutionMetrics = Field(default_factory=ExecutionMetrics)
    error_message: Optional[str] = None

    @field_validator("severity", mode="before")
    @classmethod
    def _check_severity(cls, value: str) -> SeverityLevel:
        return _normalize_severity(value)

    @field_validator("disposition", mode="before")
    @classmethod
    def _check_disposition(cls, value: str) -> DispositionLevel:
        return _normalize_disposition(value)


def model_investigation_output_contract() -> str:
    """Return a compact, complete prompt contract derived from the Pydantic schema."""
    schema = ModelInvestigationOutput.model_json_schema()
    definitions = schema.get("$defs") or {}

    def compact(node: Any, depth: int = 0) -> Any:
        if not isinstance(node, dict) or depth > 5:
            return node
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            name = ref.rsplit("/", 1)[-1]
            resolved = compact(definitions.get(name) or {}, depth + 1)
            return resolved
        keys = ("type", "enum", "anyOf", "items", "properties", "required", "minimum", "maximum", "minLength", "additionalProperties")
        result = {key: node[key] for key in keys if key in node}
        for key in ("anyOf",):
            if key in result:
                result[key] = [compact(value, depth + 1) for value in result[key]]
        if isinstance(result.get("items"), dict):
            result["items"] = compact(result["items"], depth + 1)
        if isinstance(result.get("properties"), dict):
            result["properties"] = {
                name: compact(value, depth + 1)
                for name, value in result["properties"].items()
            }
        return result

    properties = schema.get("properties") or {}
    required = list(schema.get("required") or [])
    key_diagnostic_fields = [
        name for name in ("root_cause", "observed_facts", "supporting_evidence_ids", "uncertainties")
        if name in properties and name not in set(required)
    ]
    contract = {
        "required": required,
        "required_when_diagnosed": key_diagnostic_fields,
        "optional_may_be_omitted": [
            name for name in properties
            if name not in set(required) and name not in set(key_diagnostic_fields)
        ],
        "json_schema": {
            "type": schema.get("type", "object"),
            "required": required,
            "properties": {name: compact(value) for name, value in properties.items()},
        },
    }
    return json.dumps(contract, separators=(",", ":"))
