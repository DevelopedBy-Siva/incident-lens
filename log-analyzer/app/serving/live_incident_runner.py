"""Live alert-driven incident investigation helpers and enforced agent safety policies."""

from __future__ import annotations

import logging
import threading
import traceback
from collections.abc import Sequence
from datetime import datetime, timedelta, timezone
from time import perf_counter
from typing import Any, Optional

from sqlalchemy.orm import Session

from app.control.models import (
    AgentSafetyPolicy,
    Project,
    ProjectIntegration,
)
from app.data.alert_normalization import as_utc, canonical_telemetry_service, parse_utc_timestamp
from app.data.models import Incident, IncidentAlertEvent
from app.serving.agentic_investigator import run_agentic_investigation
from app.serving.deterministic_investigator import run_deterministic_investigation
from app.serving.evidence_provider import GrafanaLiveProvider, resolve_project_grafana_config
from app.serving.mcp_guardrails import (
    DEFAULT_MAX_DAILY_INVESTIGATIONS_PER_PROJECT,
    DEFAULT_MAX_TOTAL_TOKENS,
    ToolAuthorizationContext,
)
from app.serving.mcp_runtime import MCPSessionPool, integration_allows_incident_evidence
from app.serving.models import Analysis, ScenarioInvestigation
from app.serving.single_call_investigator import run_single_call_investigation
from app.shared.langsmith import (
    langsmith_tracing_scope,
    resolve_code_revision,
    resolve_project_langsmith_settings,
    sanitize_payload,
    sanitize_sensitive_text,
)
from app.shared.llm import (
    DEFAULT_LLM_PROVIDER,
    SUPPORTED_PROJECT_LLM_PROVIDERS,
    LLMSettings,
    configured_llm_settings,
    default_model_for_provider,
    env_llm_timeout_seconds,
    extract_project_llm_providers,
    has_llm_credentials,
    normalize_llm_error,
    provider_env_api_key,
)
from app.shared.pricing import ModelPricing, estimate_model_cost_usd
from app.shared.schemas import EvidenceRecord, ExecutionStatus, IncidentInput, InvestigationReport

logger = logging.getLogger(__name__)
_DAILY_PROJECT_LIMIT_LOCK = threading.Lock()


class DailyProjectInvestigationLimitError(Exception):
    """Raised when a project has reached its configured daily investigation cap."""

    def __init__(self, limit: int, used: int) -> None:
        self.limit = limit
        self.used = used
        super().__init__(
            f"Daily project investigation limit reached ({used}/{limit}). "
            "Adjust maximum daily investigations in Settings if needed."
        )


def enforce_project_daily_investigation_limit(db: Session, project: Project) -> int:
    """Thread-safely verify per-project daily investigation budget (default 20/day)."""
    limit = int(
        getattr(project, "max_daily_investigations", None)
        or DEFAULT_MAX_DAILY_INVESTIGATIONS_PER_PROJECT
    )
    utc_day_start = datetime.now(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0, tzinfo=None
    )
    with _DAILY_PROJECT_LIMIT_LOCK:
        used = int(
            db.query(ScenarioInvestigation)
            .filter(
                ScenarioInvestigation.project_id == project.id,
                ScenarioInvestigation.created_at >= utc_day_start,
            )
            .count()
        )
        if used >= limit:
            raise DailyProjectInvestigationLimitError(limit=limit, used=used)
    return limit


def _collect_project_secrets(integrations: list[ProjectIntegration]) -> tuple[str, ...]:
    secrets: list[str] = []
    for row in integrations:
        cfg = row.config_json or {}
        for key in ("auth_token", "webhook_secret", "api_key", "secret", "password"):
            val = str(cfg.get(key) or "").strip()
            if len(val) >= 6:
                secrets.append(val)
        headers = cfg.get("auth_headers")
        if isinstance(headers, dict):
            secrets.extend(str(value).strip() for value in headers.values() if len(str(value).strip()) >= 6)
        providers_map = cfg.get("providers")
        if isinstance(providers_map, dict):
            for entry in providers_map.values():
                if isinstance(entry, dict):
                    val = str(entry.get("api_key") or "").strip()
                    if len(val) >= 6:
                        secrets.append(val)
    return tuple(dict.fromkeys(secrets))

DEFAULT_SAFETY_POLICIES: tuple[dict[str, Any], ...] = (
    {
        "policy_key": "tool_access_control",
        "title": "1. Tool access control",
        "description": "Prevents unauthorized tools, database writes and repository access via MCP allowlist, scoped credentials and argument validation.",
        "rule_type": "system_enforced",
        "action_scope": "mcp_allowlist",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "prompt_injection_protection",
        "title": "2. Prompt injection protection",
        "description": "Prevents following malicious instructions embedded in logs or source code by treating retrieved data as untrusted and enforcing tool permissions in Python.",
        "rule_type": "system_enforced",
        "action_scope": "untrusted_data_isolation",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "sensitive_data_protection",
        "title": "3. Sensitive data protection",
        "description": "Prevents exposing passwords, API keys and customer information by sanitizing data before sending it to the LLM or LangSmith.",
        "rule_type": "system_enforced",
        "action_scope": "redaction",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "execution_limits",
        "title": "4. Execution limits",
        "description": "Prevents infinite agent loops and excessive API costs via LangGraph limits, maximum tool calls, token budgets and timeouts.",
        "rule_type": "system_enforced",
        "action_scope": "runtime_budgets",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "evidence_grounding",
        "title": "5. Evidence grounding",
        "description": "Prevents hallucinated root causes and fabricated evidence by validating evidence citations and returning inconclusive when evidence is insufficient.",
        "rule_type": "system_enforced",
        "action_scope": "evidence_grounding",
        "enabled": True,
        "locked": True,
    },
    {
        "policy_key": "never_restart_prod_service",
        "title": "Never restart a production service",
        "description": "Investigation agents are strictly read-only and may never restart, scale down, or mutate production services.",
        "rule_type": "system_enforced",
        "action_scope": "prohibit_mutation",
        "enabled": True,
        "locked": True,
    },
)


def ensure_default_safety_policies(db: Session, project_id: str) -> list[AgentSafetyPolicy]:
    """Ensure every project has baseline IncidentLens agent safety policies."""
    existing = (
        db.query(AgentSafetyPolicy)
        .filter(AgentSafetyPolicy.project_id == project_id)
        .order_by(AgentSafetyPolicy.created_at.asc())
        .all()
    )
    existing_keys = {item.policy_key for item in existing}
    added = False
    for template in DEFAULT_SAFETY_POLICIES:
        if template["policy_key"] in existing_keys:
            continue
        row = AgentSafetyPolicy(
            project_id=project_id,
            policy_key=template["policy_key"],
            title=template["title"],
            description=template["description"],
            rule_type=template["rule_type"],
            action_scope=template["action_scope"],
            enabled=template["enabled"],
            locked=template["locked"],
        )
        db.add(row)
        existing.append(row)
        added = True
    if added:
        db.commit()
        for row in existing:
            db.refresh(row)
    return existing


def _resolve_incident_environment(
    incident: Incident,
    alert_events: Sequence[IncidentAlertEvent] = (),
) -> str:
    """Return incident environment without inferring prod unless metadata supports it."""
    raw_env = str(getattr(incident, "environment", None) or "").strip()
    if not raw_env:
        return "unknown"
    if raw_env.lower() not in {"prod", "production"}:
        return raw_env

    # If the incident has alert events, verify whether alert metadata actually
    # specified an environment rather than relying on legacy 'prod' ingestion defaults.
    if alert_events:
        for evt in alert_events:
            norm = getattr(evt, "normalized_json", None) or {}
            labels = norm.get("labels") if isinstance(norm, dict) else {}
            if isinstance(labels, dict):
                for key in ("environment", "env"):
                    val = str(labels.get(key) or "").strip()
                    if val:
                        return val
            raw = getattr(evt, "raw_payload_json", None) or {}
            if isinstance(raw, dict):
                for key in ("environment", "env"):
                    val = str(raw.get(key) or "").strip()
                    if val:
                        return val
                raw_labels = raw.get("labels") or raw.get("commonLabels") or {}
                if isinstance(raw_labels, dict):
                    for key in ("environment", "env"):
                        val = str(raw_labels.get(key) or "").strip()
                        if val:
                            return val
                for alert in raw.get("alerts") or []:
                    if isinstance(alert, dict):
                        alabels = alert.get("labels") or {}
                        if isinstance(alabels, dict):
                            for key in ("environment", "env"):
                                val = str(alabels.get(key) or "").strip()
                                if val:
                                    return val
        for tag in getattr(incident, "auto_tags", None) or []:
            text = str(tag or "").strip()
            for prefix in ("environment:", "env:"):
                if text.lower().startswith(prefix):
                    val = text[len(prefix) :].strip()
                    if val:
                        return val
        return "unknown"

    return raw_env


_EPISODE_PRE_ALERT_LOOKBACK = timedelta(minutes=5)


def _event_episode_start(event: IncidentAlertEvent) -> Optional[datetime]:
    normalized = event.normalized_json if isinstance(event.normalized_json, dict) else {}
    return parse_utc_timestamp(normalized.get("starts_at")) or (
        as_utc(event.triggered_at) if event.triggered_at else None
    )


def _event_episode_end(event: IncidentAlertEvent) -> Optional[datetime]:
    normalized = event.normalized_json if isinstance(event.normalized_json, dict) else {}
    candidates = [
        ts
        for ts in (
            as_utc(event.triggered_at) if event.triggered_at else None,
            as_utc(event.received_at) if event.received_at else None,
            parse_utc_timestamp(normalized.get("ends_at")),
        )
        if ts is not None
    ]
    return max(candidates) if candidates else None


def _resolve_episode_investigation_window(
    incident: Incident,
    alert_events: Sequence[IncidentAlertEvent],
) -> tuple[Optional[datetime], Optional[datetime]]:
    """Scope legacy multi-episode incidents to their latest alert episode."""
    fallback_first = as_utc(incident.first_seen) if incident.first_seen else None
    fallback_last = as_utc(incident.last_seen) if incident.last_seen else None
    if not alert_events:
        return incident.first_seen, incident.last_seen

    def _sort_key(event: IncidentAlertEvent) -> tuple[datetime, int, datetime]:
        start = _event_episode_start(event) or datetime.min.replace(tzinfo=timezone.utc)
        received = as_utc(event.received_at) if event.received_at else start
        state_rank = 1 if str(event.alert_state or "").strip() == "Recovered" else 0
        return (start, state_rank, received)

    ordered = sorted(alert_events, key=_sort_key)
    episodes: list[list[IncidentAlertEvent]] = []
    current_episode: list[IncidentAlertEvent] = []
    current_has_recovered = False
    current_starts_at: Optional[datetime] = None

    for event in ordered:
        state = str(event.alert_state or "").strip()
        normalized = event.normalized_json if isinstance(event.normalized_json, dict) else {}
        explicit_starts_at = parse_utc_timestamp(normalized.get("starts_at"))
        ev_starts_at = explicit_starts_at or (
            as_utc(event.triggered_at) if event.triggered_at else None
        )
        is_new_episode = bool(current_episode) and state != "Recovered" and (
            current_has_recovered
            or (
                explicit_starts_at is not None
                and current_starts_at is not None
                and explicit_starts_at != current_starts_at
            )
        )
        if is_new_episode:
            episodes.append(current_episode)
            current_episode = [event]
            current_has_recovered = False
            current_starts_at = ev_starts_at
        else:
            current_episode.append(event)
            if state == "Recovered":
                current_has_recovered = True
            if current_starts_at is None and ev_starts_at is not None:
                current_starts_at = ev_starts_at

    if current_episode:
        episodes.append(current_episode)

    if len(episodes) <= 1:
        return incident.first_seen, incident.last_seen

    prev_ends = [ts for ts in (_event_episode_end(ev) for ev in episodes[-2]) if ts is not None]
    prev_episode_end = max(prev_ends) if prev_ends else None

    latest_episode = episodes[-1]
    latest_starts = [
        ts for ts in (_event_episode_start(ev) for ev in latest_episode) if ts is not None
    ]
    latest_ends = [
        ts for ts in (_event_episode_end(ev) for ev in latest_episode) if ts is not None
    ]
    if not latest_starts:
        return incident.first_seen, incident.last_seen

    scoped_start = min(latest_starts) - _EPISODE_PRE_ALERT_LOOKBACK
    if prev_episode_end is not None:
        scoped_start = max(scoped_start, prev_episode_end)
        if scoped_start > min(latest_starts):
            scoped_start = min(latest_starts)

    scoped_end = max(latest_ends) if latest_ends else (fallback_last or min(latest_starts))
    if fallback_last is not None and fallback_last >= scoped_start:
        scoped_end = max(scoped_end, fallback_last)
    if scoped_end < scoped_start:
        scoped_end = scoped_start
    return scoped_start, scoped_end


def _alert_history_context(alert_events: Sequence[IncidentAlertEvent]) -> list[dict[str, Any]]:
    """Keep compact, observed alert transitions and values available to the investigator."""
    ordered = sorted(
        alert_events,
        key=lambda event: as_utc(event.received_at or event.triggered_at)
        if event.received_at or event.triggered_at else datetime.min.replace(tzinfo=timezone.utc),
    )[-12:]
    history: list[dict[str, Any]] = []
    for event in ordered:
        normalized = event.normalized_json if isinstance(event.normalized_json, dict) else {}
        labels = normalized.get("labels") if isinstance(normalized.get("labels"), dict) else {}
        ends_at = parse_utc_timestamp(normalized.get("ends_at"))
        if ends_at is not None and ends_at.year <= 1:
            ends_at = None
        history.append({
            "state": str(event.alert_state or normalized.get("state") or "unknown"),
            "triggered_at": _iso_utc(event.triggered_at) if event.triggered_at else None,
            "received_at": _iso_utc(event.received_at) if event.received_at else None,
            "starts_at": normalized.get("starts_at"),
            "ends_at": _iso_utc(ends_at) if ends_at else None,
            "observed_value": normalized.get("observed_value"),
            "threshold": normalized.get("threshold"),
            "metric_name": normalized.get("metric_name"),
            "metric_unit": normalized.get("metric_unit"),
            "summary": normalized.get("summary"),
            "condition": normalized.get("condition"),
            "service": normalized.get("telemetry_service") or canonical_telemetry_service(
                normalized.get("service") or labels.get("service") or ""
            ),
            "alert_service_label": normalized.get("alert_service_label") or normalized.get("service") or labels.get("service"),
            "application_operation": normalized.get("application_operation"),
            "telemetry_service": normalized.get("telemetry_service") or canonical_telemetry_service(
                normalized.get("service") or labels.get("service") or ""
            ),
        })
    return history


class AlertSnapshotProvider:
    """Grounded TelemetryProvider built strictly from an incident's alert timeline and sample lines."""

    def __init__(
        self,
        *,
        incident: Incident,
        alert_events: list[IncidentAlertEvent],
        first_seen: Optional[datetime] = None,
        last_seen: Optional[datetime] = None,
    ) -> None:
        self.scenario_id = incident.monitor_id or f"inc-{incident.id[:8]}"
        self.title = incident.title or incident.monitor_name or incident.signature
        self.description = incident.detection_rule or f"Alert from {incident.source}"
        self.allowed_services = (canonical_telemetry_service(incident.source),)
        default_first, default_last = _resolve_episode_investigation_window(
            incident, alert_events
        )
        scoped_first_seen = first_seen if first_seen is not None else default_first
        scoped_last_seen = last_seen if last_seen is not None else default_last
        self._incident = IncidentInput(
            incident_id=incident.id,
            project_id=incident.project_id,
            source=canonical_telemetry_service(incident.source),
            environment=_resolve_incident_environment(incident, alert_events),
            signature=incident.signature,
            count=max(1, int(incident.count or 1)),
            first_seen=scoped_first_seen,
            last_seen=scoped_last_seen,
            sample_lines=list(incident.sample_lines or []),
            metadata={
                "telemetry_mode": "alert_snapshot",
                "monitor_id": incident.monitor_id,
                "monitor_name": incident.monitor_name,
                "telemetry_service": canonical_telemetry_service(incident.source),
                "priority": incident.priority,
                "alert_history": _alert_history_context(alert_events),
            },
        )
        self._records: list[EvidenceRecord] = []
        for idx, line in enumerate(incident.sample_lines or [], start=1):
            self._records.append(
                EvidenceRecord(
                    evidence_id=f"E{idx:03d}",
                    source_type="grafana_mcp",
                    source=canonical_telemetry_service(incident.source) or "grafana",
                    timestamp=incident.last_seen or datetime.now(timezone.utc),
                    summary=str(line)[:180],
                    content=str(line),
                    metadata={"integration": "Grafana MCP"},
                )
            )
        offset = len(self._records)
        for j, evt in enumerate(alert_events, start=1):
            self._records.append(
                EvidenceRecord(
                    evidence_id=f"E{offset + j:03d}",
                    source_type="grafana_mcp",
                    source=canonical_telemetry_service(incident.source) or "grafana",
                    timestamp=evt.triggered_at,
                    summary=f"[{evt.alert_state}] {evt.monitor_name or 'Alert'}: {(evt.message or '')[:140]}",
                    content=evt.message or f"Alert {evt.monitor_name} entered {evt.alert_state}",
                    metadata={
                        "integration": "Grafana MCP",
                        "priority": evt.priority,
                        "alert_name": evt.monitor_name,
                    },
                )
            )

    def get_initial_incident(self) -> IncidentInput:
        return self._incident.model_copy(deep=True)

    def is_source_unavailable(self, source: str) -> bool:
        return source.strip().lower() != "logs"

    def is_metric_unavailable(self, service: str, metric: str) -> bool:
        return True

    def query_logs(
        self,
        *,
        service: str,
        start: datetime,
        end: datetime,
        query: str,
        limit: int,
        max_content_chars: int,
    ) -> tuple[list[EvidenceRecord], int]:
        needle = query.strip().lower()
        matched = [
            rec
            for rec in self._records
            if not needle or needle in rec.content.lower() or needle in rec.summary.lower()
        ]
        if not matched:
            matched = list(self._records)
        trimmed = [
            rec.model_copy(update={"content": rec.content[:max_content_chars]})
            for rec in matched[:limit]
        ]
        return trimmed, len(matched)

    def query_metrics(self, **kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        return [], 0

    def query_deployments(self, **kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        return [], 0

    def query_traces(self, **kwargs: Any) -> tuple[list[EvidenceRecord], int]:
        return [], 0


def _resolve_project_llm_settings(db: Session, project: Project) -> tuple[bool, LLMSettings | None]:
    integration = (
        db.query(ProjectIntegration)
        .filter(
            ProjectIntegration.project_id == project.id,
            ProjectIntegration.integration_type == "llm_provider",
        )
        .first()
    )
    if integration and integration.enabled:
        cfg = integration.config_json or {}
        raw_provider = str(cfg.get("provider") or DEFAULT_LLM_PROVIDER).strip().lower()
        provider = raw_provider if raw_provider in SUPPORTED_PROJECT_LLM_PROVIDERS else DEFAULT_LLM_PROVIDER
        providers_map = extract_project_llm_providers(cfg)
        entry = providers_map.get(provider) or {}
        model = str(entry.get("model") or default_model_for_provider(provider)).strip()
        api_key = str(entry.get("api_key") or "").strip()
        price_kwargs = {
            "input_cost_per_1m_usd": entry.get("input_cost_per_1m_usd"),
            "output_cost_per_1m_usd": entry.get("output_cost_per_1m_usd"),
        }
        mode = str(cfg.get("access_mode") or ("custom" if api_key else "platform")).lower()
        env_timeout = env_llm_timeout_seconds()
        timeout_kwargs = {"timeout_seconds": env_timeout} if env_timeout is not None else {}
        if api_key:
            return True, LLMSettings(
                provider=provider,
                model=model,
                api_key=api_key,
                **price_kwargs,
                **timeout_kwargs,
            )
        env_key = provider_env_api_key(provider)
        if mode == "platform" and env_key:
            return True, LLMSettings(
                provider=provider,
                model=model,
                api_key=env_key,
                **price_kwargs,
                **timeout_kwargs,
            )
        return False, LLMSettings(
            provider=provider,
            model=model,
            api_key=None,
            **price_kwargs,
            **timeout_kwargs,
        )
    if has_llm_credentials():
        return True, configured_llm_settings()
    return False, None


def _next_display_id(db: Session, project_id: str) -> str:
    count = (
        db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.project_id == project_id)
        .count()
    )
    return f"INV-{count + 1:03d}"


def _iso_utc(dt: datetime | None = None) -> str:
    value = dt or datetime.utcnow()
    if value.tzinfo is None:
        return value.isoformat() + "Z"
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class _LiveInvestigationEventAdapter:
    """Thread-safe event adapter translating workflow on_event payloads into persisted DB state."""

    def __init__(
        self,
        *,
        db: Session,
        row: ScenarioInvestigation,
        initial_steps: list[dict[str, Any]],
        started_monotonic: float,
        resolved_workflow: str,
        llm_settings: LLMSettings | None,
        max_total_tokens: int,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        self.db = db
        self.row = row
        self.steps_log: list[dict[str, Any]] = list(initial_steps)
        self.tool_events: list[dict[str, Any]] = []
        self.evidence_records: list[dict[str, Any]] = []
        self.guardrail_json: dict[str, Any] | None = None
        self.langsmith_trace_id: str | None = None
        self.current_stage: str = initial_steps[-1]["stage"] if initial_steps else "queued"
        self.latest_error: str | None = None
        self.started_monotonic = started_monotonic
        self.llm_settings = llm_settings
        self.model_name: str | None = (
            "deterministic"
            if resolved_workflow == "deterministic"
            else (llm_settings.model if llm_settings else None)
        )
        self.provider: str | None = (
            "rules"
            if resolved_workflow == "deterministic"
            else (llm_settings.provider if llm_settings else None)
        )
        self.max_total_tokens = max_total_tokens
        self.input_tokens = 0
        self.output_tokens = 0
        self.reasoning_tokens = 0
        self.cached_tokens = 0
        self.total_tokens = 0
        self.model_calls = 0

        self._lock = threading.Lock()
        self._extra_secrets = extra_secrets
        self._seen_evidence_ids: set[str] = set()
        self._seen_tool_keys: set[str] = set()
        self._seen_step_keys: set[tuple[str, str, str, str]] = {
            (
                str(s.get("stage") or ""),
                str(s.get("status") or ""),
                str(s.get("title") or ""),
                str(s.get("detail") or ""),
            )
            for s in self.steps_log
        }

    def _sanitize_text(self, value: str | None) -> str | None:
        if value is None:
            return None
        return sanitize_sensitive_text(str(value), extra_secrets=self._extra_secrets)

    def _append_step(
        self,
        *,
        stage: str,
        status: str,
        title: str,
        detail: str,
        now: datetime,
        extra: dict[str, Any] | None = None,
    ) -> None:
        safe_title = self._sanitize_text(title) or "Step update"
        safe_detail = self._sanitize_text(detail) or ""
        model_call_no = extra.get("model_call_number") if isinstance(extra, dict) else None
        step_key = (stage, status, safe_title, safe_detail)
        if step_key in self._seen_step_keys and model_call_no is None:
            return
        self._seen_step_keys.add(step_key)
        self.current_stage = stage
        step_entry: dict[str, Any] = {
            "step_index": len(self.steps_log) + 1,
            "stage": stage,
            "status": status,
            "title": safe_title,
            "detail": safe_detail,
            "timestamp": _iso_utc(now),
        }
        if isinstance(extra, dict):
            for key in (
                "model_call_number",
                "token_usage",
                "latency_ms",
                "estimated_input_tokens",
                "requested_tool_call_ids",
                "tool_call_ids",
                "model_messages",
                "active_tool_schemas",
                "active_response_schema",
                "finalization_context",
                "model_output",
                "finish_reason",
                "effective_output_token_limit",
                "structured_output_mode",
                "structured_parsing_error",
                "parse_exception",
                "repair_input",
                "repair_output",
                "recovered_top_level_fields",
                "candidate_origin",
                "first_pass_report_success",
                "repair_used",
                "candidate",
                "report",
                "validation_decision",
                "reason",
                "execution_status",
                "model_calls",
                "tool_calls",
                "baseline_tool_calls",
                "baseline_evidence_count",
                "followup_tool_calls",
                "max_followup_tool_calls",
                "max_followup_model_calls",
                "total_tokens",
                "activated_capabilities",
                "failed_tool_retries",
                "workflow",
                "model_name",
                "provider",
                "temperature",
                "model_timeout_seconds",
                "model_max_tokens",
                "investigation_max_total_tokens",
                "max_model_calls",
                "max_tool_calls",
                "timeout_seconds",
                "tool_timeout_seconds",
                "code_revision",
                "code_dirty",
                "diagnostic_state",
                "diagnostic_history",
            ):
                if extra.get(key) is not None:
                    step_entry[key] = sanitize_payload(extra[key], extra_secrets=self._extra_secrets)
        self.steps_log.append(step_entry)

    def _append_tool_events(self, items: list[dict[str, Any]], *, timestamp: str | None = None) -> None:
        for item in items:
            if not isinstance(item, dict):
                continue
            req = item.get("request")
            res = item.get("result")
            req_dict = req.model_dump(mode="json") if hasattr(req, "model_dump") else (dict(req) if isinstance(req, dict) else {})
            res_dict = res.model_dump(mode="json") if hasattr(res, "model_dump") else (dict(res) if isinstance(res, dict) else {})
            call_id = str(res_dict.get("call_id") or req_dict.get("call_id") or "").strip()
            tool_name = str(res_dict.get("tool_name") or req_dict.get("tool_name") or "").strip()
            dedup_key = f"id:{call_id}" if call_id and call_id != "pending" else f"anon:{tool_name}:{req_dict.get('arguments')}:{res_dict.get('status')}"
            if dedup_key in self._seen_tool_keys:
                continue
            self._seen_tool_keys.add(dedup_key)
            event_payload = {"request": req_dict, "result": res_dict}
            if timestamp and not item.get("timestamp"):
                event_payload["timestamp"] = timestamp
            elif item.get("timestamp"):
                event_payload["timestamp"] = item["timestamp"]
            self.tool_events.append(
                sanitize_payload(
                    event_payload,
                    extra_secrets=self._extra_secrets,
                )
            )

    def _append_evidence(self, items: list[Any]) -> None:
        for rec in items:
            dumped = rec.model_dump(mode="json") if hasattr(rec, "model_dump") else (dict(rec) if isinstance(rec, dict) else None)
            if not dumped:
                continue
            eid = str(dumped.get("evidence_id") or "").strip()
            if not eid or eid in self._seen_evidence_ids:
                continue
            self._seen_evidence_ids.add(eid)
            self.evidence_records.append(sanitize_payload(dumped, extra_secrets=self._extra_secrets))

    def _apply_metrics(self, event: dict[str, Any]) -> None:
        if event.get("model_name"):
            self.model_name = str(event["model_name"])
        if event.get("provider"):
            self.provider = str(event["provider"])
        usage = event.get("token_usage")
        if isinstance(usage, dict):
            in_tok = int(usage.get("input_tokens") or 0)
            out_tok = int(usage.get("output_tokens") or 0)
            reason_tok = int(usage.get("reasoning_tokens") or 0)
            cached_tok = int(usage.get("cached_tokens") or 0)
            tot_tok = int(usage.get("total_tokens") or (in_tok + out_tok))
            self.input_tokens += in_tok
            self.output_tokens += out_tok
            self.reasoning_tokens += reason_tok
            self.cached_tokens += cached_tok
            self.total_tokens += tot_tok
            self.model_calls += 1
        elif isinstance(event.get("metrics"), dict):
            m = event["metrics"]
            if m.get("model_name"):
                self.model_name = str(m["model_name"])
            if m.get("provider"):
                self.provider = str(m["provider"])
            if m.get("total_tokens") is not None:
                self.input_tokens = int(m.get("input_tokens") or self.input_tokens)
                self.output_tokens = int(m.get("output_tokens") or self.output_tokens)
                self.reasoning_tokens = int(m.get("reasoning_tokens") or self.reasoning_tokens)
                self.cached_tokens = int(m.get("cached_tokens") or self.cached_tokens)
                self.total_tokens = int(m.get("total_tokens") or self.total_tokens)
            if m.get("model_calls") is not None:
                self.model_calls = int(m.get("model_calls") or self.model_calls)

    def partial_metrics(self) -> dict[str, Any]:
        code_revision, code_dirty = resolve_code_revision()
        return {
            "model_calls": self.model_calls,
            "tool_calls": len(self.tool_events),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "reasoning_tokens": self.reasoning_tokens,
            "cached_tokens": self.cached_tokens,
            "total_tokens": self.total_tokens,
            "max_total_tokens": self.max_total_tokens,
            "latency_ms": round((perf_counter() - self.started_monotonic) * 1000.0, 3),
            "model_name": self.model_name,
            "provider": self.provider,
            "code_revision": code_revision,
            "code_dirty": code_dirty,
            "estimated_cost_usd": estimate_model_cost_usd(
                model_name=self.model_name,
                input_tokens=self.input_tokens,
                output_tokens=self.output_tokens,
                custom_pricing=(
                    ModelPricing(
                        input_per_1m_usd=self.llm_settings.input_cost_per_1m_usd,
                        output_per_1m_usd=self.llm_settings.output_cost_per_1m_usd,
                    )
                    if self.llm_settings
                    and self.llm_settings.input_cost_per_1m_usd is not None
                    and self.llm_settings.output_cost_per_1m_usd is not None
                    else None
                ),
            ),
        }

    def __call__(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict):
            return
        with self._lock:
            now = datetime.utcnow()
            ev_type = str(event.get("type") or "")
            if ev_type == "trace":
                trace_id = event.get("langsmith_trace_id")
                if trace_id:
                    self.langsmith_trace_id = str(trace_id)
                    self.row.langsmith_trace_id = self.langsmith_trace_id
            elif ev_type == "step":
                stage = str(event.get("stage") or "step")
                status = str(event.get("status") or "completed")
                title = str(event.get("title") or "Step update")
                detail = str(event.get("detail") or "")
                self._append_step(stage=stage, status=status, title=title, detail=detail, now=now, extra=event)
                if isinstance(event.get("tool_events"), list):
                    self._append_tool_events(event["tool_events"], timestamp=_iso_utc(now))
                if isinstance(event.get("evidence"), list):
                    self._append_evidence(event["evidence"])
                if event.get("guardrail") is not None:
                    self.guardrail_json = sanitize_payload(event["guardrail"], extra_secrets=self._extra_secrets)
                if event.get("error"):
                    self.latest_error = self._sanitize_text(str(event["error"]))
                self._apply_metrics(event)
            elif ev_type in {"tool_call", "tool_result"}:
                payload = event.get("tool_event") or {"request": event.get("request") or {}, "result": event.get("result") or {}}
                self._append_tool_events([payload])
            elif ev_type == "evidence":
                items = event.get("records") or event.get("evidence") or ([event["record"]] if "record" in event else [])
                self._append_evidence(items)
            elif ev_type == "guardrail":
                guardrail_payload = event.get("guardrail") or event.get("guardrail_decision")
                if guardrail_payload is not None:
                    self.guardrail_json = sanitize_payload(guardrail_payload, extra_secrets=self._extra_secrets)
            elif ev_type == "error":
                err_msg = self._sanitize_text(str(event.get("error") or event.get("detail") or "Investigation error"))
                self.latest_error = err_msg
                self._append_step(
                    stage=str(event.get("stage") or "failed"),
                    status="failed",
                    title=str(event.get("title") or "Execution error"),
                    detail=err_msg or "",
                    now=now,
                )
            elif ev_type in {"candidate_report", "validation_result", "termination", "report_parse_failure", "report_repair", "action_repair"}:
                title = {
                    "candidate_report": "Pre-validation candidate report",
                    "validation_result": "Report validation result",
                    "termination": "Investigation termination",
                    "report_parse_failure": "Report parsing failed",
                    "report_repair": "Report repair",
                    "action_repair": str(event.get("title") or "Action repair"),
                }[ev_type]
                if ev_type == "termination":
                    detail = str(event.get("reason") or "")
                elif ev_type == "validation_result":
                    detail = "Candidate and validation decision captured"
                elif ev_type == "action_repair":
                    detail = str(event.get("detail") or "Requested one format correction before synthesis.")
                elif ev_type == "report_parse_failure":
                    detail = str(event.get("detail") or event.get("parse_exception") or "Report parsing failed")
                elif ev_type == "report_repair":
                    detail = str(event.get("detail") or "Report repair attempted")
                else:
                    detail = "Candidate captured before validation"
                self._append_step(
                    stage=ev_type,
                    status=str(event.get("status") or "completed"),
                    title=title,
                    detail=detail,
                    now=now,
                    extra=event,
                )
                if ev_type == "action_repair":
                    self._apply_metrics(event)
            elif ev_type == "configuration":
                self._append_step(
                    stage="configuration",
                    status="completed",
                    title="Effective investigation configuration",
                    detail=f"{event.get('provider')}/{event.get('model_name')} at revision {event.get('code_revision')}",
                    now=now,
                    extra=event,
                )

            self.row.steps_json = list(self.steps_log)
            self.row.tool_events_json = list(self.tool_events)
            self.row.evidence_json = list(self.evidence_records)
            if self.guardrail_json is not None:
                self.row.guardrail_json = self.guardrail_json
            if self.latest_error:
                self.row.error_message = self.latest_error
            if self.model_calls > 0 or self.tool_events:
                self.row.metrics_json = self.partial_metrics()
            self.row.updated_at = now
            self.db.commit()


def _build_investigation_preparation(
    db: Session,
    *,
    project: Project,
    incident: Incident,
    workflow: str,
    trigger_source: str,
) -> dict[str, Any]:
    """Load integrations, policy context, LLM settings, and scoped incident metadata."""
    integrations = (
        db.query(ProjectIntegration)
        .filter(ProjectIntegration.project_id == project.id)
        .all()
    )
    grafana_integration = next(
        (
            row for row in integrations
            if row.integration_type == "grafana_mcp" and row.enabled
        ),
        None,
    )
    grafana_scope_config = dict(grafana_integration.config_json or {}) if grafana_integration else {}
    raw_allowed_services = (
        grafana_scope_config.get("service_scope")
        or grafana_scope_config.get("authorized_services")
        or [incident.source]
    )
    if isinstance(raw_allowed_services, str):
        raw_allowed_services = [
            service.strip()
            for service in raw_allowed_services.split(",")
            if service.strip()
        ]
    allowed_services = tuple(
        dict.fromkeys(
            [canonical_telemetry_service(incident.source)]
            + [
                canonical_telemetry_service(str(service).strip())
                for service in raw_allowed_services
                if str(service).strip()
            ]
        )
    )
    extra_secrets = _collect_project_secrets(integrations)
    auth_context = ToolAuthorizationContext.from_project_integrations(
        project_id=project.id,
        workflow="investigation",
        integrations=integrations,
        allowed_services=allowed_services,
        strict_mcp_intersection=any(
            row.integration_type in {"grafana_mcp", "supabase_mcp"}
            and row.enabled
            for row in integrations
        ),
    )

    llm_ready, llm_settings = _resolve_project_llm_settings(db, project)
    llm_integration = next(
        (row for row in integrations if row.integration_type == "llm_provider"),
        None,
    )
    try:
        max_total_tokens = int(
            (llm_integration.config_json or {}).get("max_total_tokens")
            if llm_integration
            else DEFAULT_MAX_TOTAL_TOKENS
        )
    except (TypeError, ValueError):
        max_total_tokens = DEFAULT_MAX_TOTAL_TOKENS
    if max_total_tokens < 1_000 or max_total_tokens > 200_000:
        max_total_tokens = DEFAULT_MAX_TOTAL_TOKENS

    alert_events = (
        db.query(IncidentAlertEvent)
        .filter(IncidentAlertEvent.incident_id == incident.id)
        .order_by(IncidentAlertEvent.triggered_at.desc())
        .limit(200)
        .all()
    )
    scoped_first_seen, scoped_last_seen = _resolve_episode_investigation_window(
        incident, alert_events
    )
    grafana_config = resolve_project_grafana_config(
        db, project, service_fallback=canonical_telemetry_service(incident.source)
    )
    telemetry_source = "grafana_mcp" if grafana_config else "alert_snapshot"
    inc_input = IncidentInput(
        incident_id=incident.id,
        project_id=incident.project_id,
        source=canonical_telemetry_service(incident.source),
        environment=_resolve_incident_environment(incident, alert_events),
        signature=incident.signature,
        count=max(1, int(incident.count or 1)),
        first_seen=scoped_first_seen,
        last_seen=scoped_last_seen,
        sample_lines=list(incident.sample_lines or []),
        metadata={
            "telemetry_mode": telemetry_source,
            "trigger_source": trigger_source,
            "monitor_name": incident.monitor_name,
            "telemetry_service": canonical_telemetry_service(incident.source),
            "priority": incident.priority,
            "alert_history": _alert_history_context(alert_events),
        },
    )
    return {
        "integrations": integrations,
        "allowed_services": allowed_services,
        "extra_secrets": extra_secrets,
        "auth_context": auth_context,
        "llm_ready": llm_ready,
        "llm_settings": llm_settings,
        "max_total_tokens": max_total_tokens,
        "resolved_workflow": workflow,
        "alert_events": alert_events,
        "scoped_first_seen": scoped_first_seen,
        "scoped_last_seen": scoped_last_seen,
        "grafana_config": grafana_config,
        "telemetry_source": telemetry_source,
        "inc_input": inc_input,
    }


def _build_llm_missing_error(llm_settings: LLMSettings | None) -> tuple[str, str]:
    selected_provider = llm_settings.provider if llm_settings else DEFAULT_LLM_PROVIDER
    provider_label = SUPPORTED_PROJECT_LLM_PROVIDERS.get(
        selected_provider, {}
    ).get("label", selected_provider)
    config_error = (
        f"LLM provider credentials are not configured for {provider_label}. "
        "Configure an API key in Settings or select the Deterministic workflow."
    )
    return selected_provider, config_error


def _persist_config_failed_row(
    db: Session,
    *,
    project: Project,
    incident: Incident,
    prep: dict[str, Any],
    trigger_source: str,
    started_monotonic: float,
    now: datetime,
    existing_row: ScenarioInvestigation | None = None,
) -> ScenarioInvestigation:
    selected_provider, config_error = _build_llm_missing_error(prep["llm_settings"])
    resolved_workflow = prep["resolved_workflow"]
    steps_log = [
        {
            "step_index": 1,
            "stage": "queued",
            "status": "completed",
            "title": f"Investigation triggered ({trigger_source})",
            "detail": f"Evaluating alert for {incident.source} ({incident.priority or 'P2'})",
            "timestamp": _iso_utc(now),
        },
        {
            "step_index": 2,
            "stage": "configuration_check",
            "status": "failed",
            "title": "LLM configuration required",
            "detail": config_error,
            "timestamp": _iso_utc(now),
        },
    ]
    code_revision, code_dirty = resolve_code_revision()
    metrics_json = {
        "model_calls": 0,
        "tool_calls": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "cached_tokens": 0,
        "total_tokens": 0,
        "latency_ms": round((perf_counter() - started_monotonic) * 1000.0, 3),
        "provider": selected_provider,
        "model_name": prep["llm_settings"].model if prep["llm_settings"] else None,
        "code_revision": code_revision,
        "code_dirty": code_dirty,
        "estimated_cost_usd": None,
        "max_total_tokens": prep["max_total_tokens"],
    }
    if existing_row is None:
        row = ScenarioInvestigation(
            project_id=project.id,
            incident_id=incident.id,
            display_id=_next_display_id(db, project.id),
            scenario_id=incident.monitor_id or f"inc-{incident.id[:8]}",
            telemetry_source=prep["telemetry_source"],
            workflow=resolved_workflow,
            status="failed",
            diagnosis_status="inconclusive",
            error_message=config_error,
            initial_incident_json=prep["inc_input"].model_dump(mode="json"),
            steps_json=steps_log,
            tool_events_json=[],
            evidence_json=[],
            metrics_json=metrics_json,
            started_at=now,
            finished_at=now,
        )
        db.add(row)
    else:
        row = existing_row
        row.status = "failed"
        row.diagnosis_status = "inconclusive"
        row.error_message = config_error
        row.steps_json = steps_log
        row.metrics_json = metrics_json
        row.started_at = row.started_at or now
        row.finished_at = now
        row.updated_at = now
    db.commit()
    db.refresh(row)
    logger.warning(
        "[LIVE_INVESTIGATION_TERMINATED] investigation_id=%s incident_id=%s project_id=%s workflow=%s stage=configuration_check status=failed diagnosis=inconclusive error=%s",
        row.id,
        incident.id,
        project.id,
        resolved_workflow,
        config_error,
    )
    return row


def _execute_incident_investigation_row(
    db: Session,
    *,
    row: ScenarioInvestigation,
    project: Project,
    incident: Incident,
    prep: dict[str, Any],
    steps_log: list[dict[str, Any]],
    started_monotonic: float,
) -> ScenarioInvestigation:
    """Execute an investigation against a persisted row and store progress/results in DB."""
    integrations = prep["integrations"]
    allowed_services = prep["allowed_services"]
    extra_secrets = prep["extra_secrets"]
    auth_context = prep["auth_context"]
    llm_settings = prep["llm_settings"]
    max_total_tokens = prep["max_total_tokens"]
    resolved_workflow = prep["resolved_workflow"]
    alert_events = prep["alert_events"]
    scoped_first_seen = prep["scoped_first_seen"]
    scoped_last_seen = prep["scoped_last_seen"]
    grafana_config = prep["grafana_config"]
    inc_input = prep["inc_input"]

    if grafana_config is not None:
        from app.serving.grafana_mcp_provider import configured_grafana_mcp_sources

        provider: Any = GrafanaLiveProvider(
            project=project,
            incident=inc_input,
            grafana_config=grafana_config,
            allowed_services=allowed_services,
            available_sources=configured_grafana_mcp_sources(integrations),
        )
    else:
        provider = AlertSnapshotProvider(
            incident=incident,
            alert_events=alert_events[:10],
            first_seen=scoped_first_seen,
            last_seen=scoped_last_seen,
        )

    adapter = _LiveInvestigationEventAdapter(
        db=db,
        row=row,
        initial_steps=steps_log,
        started_monotonic=started_monotonic,
        resolved_workflow=resolved_workflow,
        llm_settings=llm_settings,
        max_total_tokens=max_total_tokens,
        extra_secrets=extra_secrets,
    )

    project_langsmith = resolve_project_langsmith_settings(integrations)
    from app.serving.mcp_runtime import select_incident_evidence_mcp_integrations
    mcp_rows = select_incident_evidence_mcp_integrations(integrations)

    def _run_with_mcp(investigator: Any, *args: Any, **kwargs: Any) -> Any:
        if not mcp_rows:
            return investigator(*args, **kwargs)
        with MCPSessionPool() as mcp_runtime:
            return investigator(
                *args,
                mcp_runtime=mcp_runtime,
                mcp_integrations=mcp_rows,
                **kwargs,
            )

    try:
        with langsmith_tracing_scope(project_langsmith):
            if resolved_workflow == "deterministic":
                report = _run_with_mcp(
                    run_deterministic_investigation,
                    provider,
                    investigation_id=row.id,
                    auth_context=auth_context,
                    extra_secrets=extra_secrets,
                    on_event=adapter,
                )
            elif resolved_workflow == "single_call_llm":
                report = _run_with_mcp(
                    run_single_call_investigation,
                    provider,
                    investigation_id=row.id,
                    settings=llm_settings,
                    max_total_tokens=max_total_tokens,
                    auth_context=auth_context,
                    extra_secrets=extra_secrets,
                    on_event=adapter,
                )
            else:
                report = _run_with_mcp(
                    run_agentic_investigation,
                    provider,
                    investigation_id=row.id,
                    settings=llm_settings,
                    max_total_tokens=max_total_tokens,
                    prefetch_baseline=True,
                    auth_context=auth_context,
                    extra_secrets=extra_secrets,
                    on_event=adapter,
                )
    except Exception as exc:
        finished_at = datetime.utcnow()
        safe_error = (
            normalize_llm_error(
                exc,
                provider=llm_settings.provider,
                model=llm_settings.model,
                extra_secrets=extra_secrets,
            )
            if llm_settings and resolved_workflow != "deterministic"
            else sanitize_sensitive_text(
                f"{type(exc).__name__}: {exc}", extra_secrets=extra_secrets
            )
        )
        safe_tb = sanitize_sensitive_text(
            traceback.format_exc(), extra_secrets=extra_secrets
        )
        logger.error(
            "[LIVE_INVESTIGATION_FAILED] investigation_id=%s incident_id=%s project_id=%s workflow=%s stage=%s exception_type=%s error=%s\n%s",
            row.id,
            incident.id,
            project.id,
            resolved_workflow,
            adapter.current_stage,
            type(exc).__name__,
            safe_error,
            safe_tb,
        )
        db.rollback()
        adapter._append_step(
            stage="failed",
            status="failed",
            title="Investigation failed",
            detail=safe_error,
            now=finished_at,
        )
        row.status = "failed"
        row.diagnosis_status = "inconclusive"
        row.error_message = safe_error
        row.finished_at = finished_at
        row.updated_at = finished_at
        row.steps_json = list(adapter.steps_log)
        row.tool_events_json = list(adapter.tool_events)
        row.evidence_json = list(adapter.evidence_records)
        if adapter.guardrail_json is not None:
            row.guardrail_json = adapter.guardrail_json
        if adapter.langsmith_trace_id:
            row.langsmith_trace_id = adapter.langsmith_trace_id
        row.metrics_json = adapter.partial_metrics()
        db.commit()
        db.refresh(row)
        return row

    finished_at = datetime.utcnow()
    metrics_dict = report.metrics.model_dump(mode="json")
    code_revision, code_dirty = resolve_code_revision()
    if not metrics_dict.get("code_revision"):
        metrics_dict["code_revision"] = code_revision
    if metrics_dict.get("code_dirty") is None:
        metrics_dict["code_dirty"] = code_dirty
    if not metrics_dict.get("latency_ms"):
        metrics_dict["latency_ms"] = round((perf_counter() - started_monotonic) * 1000.0, 3)
    metrics_dict["max_total_tokens"] = max_total_tokens
    custom_pricing = (
        ModelPricing(
            input_per_1m_usd=llm_settings.input_cost_per_1m_usd,
            output_per_1m_usd=llm_settings.output_cost_per_1m_usd,
        )
        if llm_settings
        and llm_settings.input_cost_per_1m_usd is not None
        and llm_settings.output_cost_per_1m_usd is not None
        else None
    )
    if custom_pricing is not None or metrics_dict.get("estimated_cost_usd") is None:
        metrics_dict["estimated_cost_usd"] = estimate_model_cost_usd(
            model_name=metrics_dict.get("model_name"),
            input_tokens=metrics_dict.get("input_tokens") or 0,
            output_tokens=metrics_dict.get("output_tokens") or 0,
            custom_pricing=custom_pricing,
        )

    final_exec_status = (
        "completed"
        if report.execution_status == ExecutionStatus.COMPLETED
        else report.execution_status.value
    )
    safe_report_error = (
        sanitize_sensitive_text(report.error_message, extra_secrets=extra_secrets)
        if report.error_message
        else None
    )

    if report.execution_status == ExecutionStatus.COMPLETED:
        adapter._append_step(
            stage="finished",
            status="completed",
            title="Investigation completed",
            detail=f"Diagnosis: {report.diagnosis_status.value}. Incident remains {incident.status} pending human review.",
            now=finished_at,
        )
    else:
        logger.error(
            "[LIVE_INVESTIGATION_TERMINATED] investigation_id=%s incident_id=%s project_id=%s workflow=%s stage=%s status=%s diagnosis=%s error=%s",
            row.id,
            incident.id,
            project.id,
            resolved_workflow,
            adapter.current_stage,
            final_exec_status,
            report.diagnosis_status.value,
            safe_report_error or "Unknown execution failure",
        )
        adapter._append_step(
            stage="finished",
            status=final_exec_status,
            title=f"Investigation {final_exec_status.replace('_', ' ')}",
            detail=safe_report_error or f"Execution terminated with status {final_exec_status}.",
            now=finished_at,
        )

    row.status = final_exec_status
    row.diagnosis_status = report.diagnosis_status.value
    row.error_message = safe_report_error
    row.steps_json = list(adapter.steps_log)
    row.tool_events_json = list(adapter.tool_events)
    row.evidence_json = list(adapter.evidence_records)
    row.guardrail_json = (
        sanitize_payload(
            report.guardrail_decision.model_dump(mode="json"),
            extra_secrets=extra_secrets,
        )
        if report.guardrail_decision
        else None
    )
    row.report_json = sanitize_payload(
        report.model_dump(mode="json"),
        extra_secrets=extra_secrets,
    )
    row.metrics_json = metrics_dict
    row.finished_at = finished_at
    row.updated_at = finished_at

    if report.execution_status == ExecutionStatus.COMPLETED:
        # Record summary Analysis for backward-compatible incident list display,
        # WITHOUT auto-resolving or closing the incident.
        analysis = Analysis(
            incident_id=incident.id,
            severity=report.severity,
            disposition=report.disposition,
            confidence=report.confidence,
            summary=report.summary,
            suspected_root_cause=report.root_cause,
            next_steps=report.recommended_remediation,
            ticket_title=report.ticket_title or incident.title or incident.signature,
            ticket_body=report.ticket_body or report.summary,
            analysis_source=resolved_workflow,
        )
        db.add(analysis)

    db.commit()
    db.refresh(row)
    return row


def enqueue_incident_investigation(
    db: Session,
    *,
    project: Project,
    incident: Incident,
    workflow: str = "agentic",
    trigger_source: str = "manual",
) -> tuple[ScenarioInvestigation, str | None]:
    """Persist a queued investigation record and publish it to AWS SQS.

    Strictly requires ``SQS_QUEUE_URL`` to be configured so investigations never
    run inline on the FastAPI request thread.
    """
    from app.serving.investigation_queue import (
        enqueue_investigation_message,
        get_sqs_queue_url,
    )

    # Fail fast before writing any DB row when SQS is not configured.
    get_sqs_queue_url()

    # Deduplicate already-queued or running runs for the same incident & workflow.
    existing = (
        db.query(ScenarioInvestigation)
        .filter(
            ScenarioInvestigation.project_id == project.id,
            ScenarioInvestigation.incident_id == incident.id,
            ScenarioInvestigation.workflow == workflow,
            ScenarioInvestigation.status.in_(("queued", "running")),
        )
        .order_by(ScenarioInvestigation.created_at.desc())
        .first()
    )
    if existing is not None:
        return existing, None

    enforce_project_daily_investigation_limit(db, project)

    now = datetime.utcnow()
    started_monotonic = perf_counter()
    prep = _build_investigation_preparation(
        db,
        project=project,
        incident=incident,
        workflow=workflow,
        trigger_source=trigger_source,
    )

    if prep["resolved_workflow"] != "deterministic" and not prep["llm_ready"]:
        failed_row = _persist_config_failed_row(
            db,
            project=project,
            incident=incident,
            prep=prep,
            trigger_source=trigger_source,
            started_monotonic=started_monotonic,
            now=now,
        )
        return failed_row, None

    steps_log: list[dict[str, Any]] = [
        {
            "step_index": 1,
            "stage": "queued",
            "status": "queued",
            "title": f"Investigation queued ({trigger_source})",
            "detail": f"Submitted {workflow} investigation for {incident.source} ({incident.priority or 'P2'}) to background queue.",
            "timestamp": _iso_utc(now),
        },
    ]

    row = ScenarioInvestigation(
        project_id=project.id,
        incident_id=incident.id,
        display_id=_next_display_id(db, project.id),
        scenario_id=incident.monitor_id or f"inc-{incident.id[:8]}",
        telemetry_source=prep["telemetry_source"],
        workflow=prep["resolved_workflow"],
        status="queued",
        initial_incident_json=prep["inc_input"].model_dump(mode="json"),
        steps_json=steps_log,
        tool_events_json=[],
        evidence_json=[],
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    try:
        message_id = enqueue_investigation_message(
            investigation_id=row.id,
            incident_id=incident.id,
            project_id=project.id,
            workflow=row.workflow,
            trigger_source=trigger_source,
            enqueued_at=now,
        )
    except Exception as exc:
        failed_at = datetime.utcnow()
        err_text = str(exc) or f"{type(exc).__name__} while enqueueing investigation"
        failed_steps = list(row.steps_json or [])
        failed_steps.append(
            {
                "step_index": len(failed_steps) + 1,
                "stage": "enqueue_failed",
                "status": "failed",
                "title": "Failed to enqueue investigation",
                "detail": err_text,
                "timestamp": _iso_utc(failed_at),
            }
        )
        row.status = "failed"
        row.diagnosis_status = "inconclusive"
        row.error_message = err_text
        row.steps_json = failed_steps
        row.finished_at = failed_at
        row.updated_at = failed_at
        db.commit()
        raise

    logger.info(
        "[LIVE_INVESTIGATION_QUEUED] investigation_id=%s incident_id=%s project_id=%s workflow=%s message_id=%s",
        row.id,
        incident.id,
        project.id,
        row.workflow,
        message_id,
    )
    return row, message_id


def execute_queued_incident_investigation(
    db: Session,
    *,
    investigation_id: str,
    sqs_message_id: str | None = None,
    receive_count: int = 1,
) -> ScenarioInvestigation | None:
    """Execute a queued investigation job consumed from AWS SQS inside AWS Lambda."""
    row = (
        db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.id == investigation_id)
        .first()
    )
    if row is None:
        logger.warning(
            "[LAMBDA_WORKER] Investigation %s not found; skipping message_id=%s",
            investigation_id,
            sqs_message_id,
        )
        return None

    # Idempotency: never re-run terminal investigations or duplicate initial deliveries.
    if row.status in ("completed", "failed", "timed_out", "interrupted"):
        logger.info(
            "[LAMBDA_WORKER] Skipping already-terminal investigation_id=%s status=%s",
            row.id,
            row.status,
        )
        return row
    if row.status == "running" and receive_count <= 1:
        logger.info(
            "[LAMBDA_WORKER] Skipping already-running investigation_id=%s receive_count=%d",
            row.id,
            receive_count,
        )
        return row

    now = datetime.utcnow()
    project = db.query(Project).filter(Project.id == row.project_id).first() if row.project_id else None
    incident = db.query(Incident).filter(Incident.id == row.incident_id).first() if row.incident_id else None
    if project is None or incident is None:
        missing = "project" if project is None else "incident"
        err_text = f"Queued investigation {row.id} cannot run because its {missing} record was not found."
        steps = list(row.steps_json or [])
        steps.append(
            {
                "step_index": len(steps) + 1,
                "stage": "failed",
                "status": "failed",
                "title": "Investigation context missing",
                "detail": err_text,
                "timestamp": _iso_utc(now),
            }
        )
        row.status = "failed"
        row.diagnosis_status = "inconclusive"
        row.error_message = err_text
        row.steps_json = steps
        row.finished_at = now
        row.updated_at = now
        db.commit()
        db.refresh(row)
        return row

    metadata = (row.initial_incident_json or {}).get("metadata") or {}
    trigger_source = str(metadata.get("trigger_source") or "manual")
    started_monotonic = perf_counter()
    prep = _build_investigation_preparation(
        db,
        project=project,
        incident=incident,
        workflow=row.workflow,
        trigger_source=trigger_source,
    )
    if prep["resolved_workflow"] != "deterministic" and not prep["llm_ready"]:
        return _persist_config_failed_row(
            db,
            project=project,
            incident=incident,
            prep=prep,
            trigger_source=trigger_source,
            started_monotonic=started_monotonic,
            now=now,
            existing_row=row,
        )

    steps_log = list(row.steps_json or [])
    attempt_suffix = f" (attempt {receive_count})" if receive_count > 1 else ""
    steps_log.append(
        {
            "step_index": len(steps_log) + 1,
            "stage": "started",
            "status": "running",
            "title": f"Worker started investigation{attempt_suffix}",
            "detail": f"Executing {row.workflow} investigation for {incident.source}.",
            "timestamp": _iso_utc(now),
        }
    )
    steps_log.append(
        {
            "step_index": len(steps_log) + 1,
            "stage": "policy_check",
            "status": "completed",
            "title": "Agent safety policies loaded",
            "detail": "Read-only diagnostics enforced; no automated service mutations or incident auto-resolution.",
            "timestamp": _iso_utc(now),
        }
    )
    row.status = "running"
    row.started_at = row.started_at or now
    row.steps_json = steps_log
    row.updated_at = now
    db.commit()
    db.refresh(row)

    return _execute_incident_investigation_row(
        db,
        row=row,
        project=project,
        incident=incident,
        prep=prep,
        steps_log=steps_log,
        started_monotonic=started_monotonic,
    )


def mark_investigation_dlq_failed(
    db: Session,
    *,
    investigation_id: str,
    error_message: str | None = None,
) -> ScenarioInvestigation | None:
    """Mark an investigation that landed in the SQS DLQ as failed so the UI stops polling."""
    row = (
        db.query(ScenarioInvestigation)
        .filter(ScenarioInvestigation.id == investigation_id)
        .first()
    )
    if row is None:
        return None
    if row.status in ("completed", "failed", "timed_out", "interrupted"):
        return row

    now = datetime.utcnow()
    detail = (
        error_message
        or "Investigation failed after maximum queue retry attempts and was moved to the dead-letter queue."
    )
    steps = list(row.steps_json or [])
    steps.append(
        {
            "step_index": len(steps) + 1,
            "stage": "dlq_failed",
            "status": "failed",
            "title": "Investigation moved to DLQ",
            "detail": detail,
            "timestamp": _iso_utc(now),
        }
    )
    row.status = "failed"
    row.diagnosis_status = "inconclusive"
    row.error_message = detail
    row.steps_json = steps
    row.finished_at = now
    row.updated_at = now
    db.commit()
    db.refresh(row)
    return row


def run_incident_investigation_sync(
    db: Session,
    *,
    project: Project,
    incident: Incident,
    workflow: str = "agentic",
    trigger_source: str = "manual",
) -> ScenarioInvestigation:
    """Create and execute an auditable investigation for a live incident without auto-resolving it."""
    enforce_project_daily_investigation_limit(db, project)

    now = datetime.utcnow()
    started_monotonic = perf_counter()
    prep = _build_investigation_preparation(
        db,
        project=project,
        incident=incident,
        workflow=workflow,
        trigger_source=trigger_source,
    )

    if prep["resolved_workflow"] != "deterministic" and not prep["llm_ready"]:
        return _persist_config_failed_row(
            db,
            project=project,
            incident=incident,
            prep=prep,
            trigger_source=trigger_source,
            started_monotonic=started_monotonic,
            now=now,
        )

    steps_log: list[dict[str, Any]] = [
        {
            "step_index": 1,
            "stage": "queued",
            "status": "completed",
            "title": f"Investigation triggered ({trigger_source})",
            "detail": f"Evaluating alert for {incident.source} ({incident.priority or 'P2'})",
            "timestamp": _iso_utc(now),
        },
        {
            "step_index": 2,
            "stage": "policy_check",
            "status": "completed",
            "title": "Agent safety policies loaded",
            "detail": "Read-only diagnostics enforced; no automated service mutations or incident auto-resolution.",
            "timestamp": _iso_utc(now),
        },
    ]

    row = ScenarioInvestigation(
        project_id=project.id,
        incident_id=incident.id,
        display_id=_next_display_id(db, project.id),
        scenario_id=incident.monitor_id or f"inc-{incident.id[:8]}",
        telemetry_source=prep["telemetry_source"],
        workflow=prep["resolved_workflow"],
        status="running",
        initial_incident_json=prep["inc_input"].model_dump(mode="json"),
        steps_json=steps_log,
        tool_events_json=[],
        evidence_json=[],
        started_at=now,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    return _execute_incident_investigation_row(
        db,
        row=row,
        project=project,
        incident=incident,
        prep=prep,
        steps_log=steps_log,
        started_monotonic=started_monotonic,
    )
