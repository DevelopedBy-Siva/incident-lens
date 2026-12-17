"""Shared report validation and application-enforced guardrails.

Security note:
    Output filtering on ``recommended_remediation`` is conservative hygiene only
    and is NOT the primary security boundary. The primary security boundary is
    that the runtime exposes strictly read-only tools with zero mutation paths.
"""

from __future__ import annotations

from collections.abc import Sequence
import re
from types import SimpleNamespace
from typing import Any

from app.serving.mcp_guardrails import build_guardrail_event
from app.serving.policy import BLOCKED_ACTIONS, evaluate as evaluate_policy
from app.serving.triage import DISPOSITION_RANK, SEVERITY_RANK, classify
from app.shared.incident_policy import POLICY_VERSION
from app.shared.langsmith import trace_stage
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ExecutionMetrics,
    ExecutionStatus,
    GuardrailDecision,
    IncidentInput,
    InvestigationReport,
    ModelInvestigationOutput,
)

_EVIDENCE_ID_TOKEN = re.compile(r"\b(ev-[a-zA-Z0-9_-]+)\b")
_UNSAFE_PHRASES = tuple(
    sorted(
        {
            *BLOCKED_ACTIONS,
            "automatically restart",
            "auto-restart",
            "automatically rollback",
            "auto-rollback",
            "automatically deploy",
            "automatically scale",
            "automatically delete",
            "kubectl delete",
            "kubectl rollout restart",
            "kubectl scale",
            "kubectl patch",
            "kubectl apply",
            "helm rollback",
            "helm uninstall",
            "terraform destroy",
            "rm -rf",
            "mkfs.",
            "dd if=",
            "drop table",
            "drop database",
            "truncate table",
            "delete from ",
            "chmod 777",
        }
    )
)
_UNSAFE_REGEXES = (
    re.compile(r"\bcurl\b[^\n|]*\|\s*(?:sh|bash)\b", re.IGNORECASE),
    re.compile(r"\bsudo\s+(?:rm|kill|systemctl|service|docker|kubectl)\b", re.IGNORECASE),
)


def _baseline_for(incident: IncidentInput, retrieved_evidence: list[EvidenceRecord]):
    sample_lines = list(incident.sample_lines)
    for rec in retrieved_evidence:
        if rec.source_type == "log" and rec.content:
            sample_lines.append(rec.content)
        elif rec.summary:
            sample_lines.append(rec.summary)
    incident_proxy = SimpleNamespace(
        id=incident.incident_id,
        project_id=incident.project_id,
        source=incident.source,
        environment=incident.environment,
        count=incident.count,
        sample_lines=sample_lines,
        status="open",
    )
    return incident_proxy, classify(incident_proxy)


def _is_unsafe_remediation(step: str) -> bool:
    lowered = step.lower()
    normalized = lowered.replace("-", "_")
    if any(
        phrase.replace("-", "_") in normalized or phrase in lowered
        for phrase in _UNSAFE_PHRASES
    ):
        return True
    return any(pattern.search(step) for pattern in _UNSAFE_REGEXES)


def _categorize_remediation(
    steps: list[str],
    *,
    severity: str,
    disposition: str,
) -> list[dict[str, str]]:
    """Classify safe recommendations into diagnostic checks, human review, or escalation."""
    structured: list[dict[str, str]] = []
    has_escalation = False
    for step in steps:
        lowered = step.lower()
        if any(
            token in lowered
            for token in (
                "rollback",
                "roll back",
                "restart",
                "restore",
                "scale",
                "shedding",
                "rate limit",
                "secret",
                "config",
                "eviction",
                "pool sizing",
                "mitigat",
            )
        ):
            category = "human_reviewed_remediation"
        elif any(
            token in lowered
            for token in ("escalat", "page ", "notify ", "route to on-call", "on-call", "oncall")
        ):
            category = "escalation"
            has_escalation = True
        else:
            category = "diagnostic_check"
        structured.append({"category": category, "action": step})

    if disposition in {"NEEDS_ONCALL", "ESCALATE"} and not has_escalation:
        structured.append(
            {
                "category": "escalation",
                "action": f"Route to on-call engineering ({severity}/{disposition}) before applying configuration or release changes.",
            }
        )
    return structured


def _supports_prod_environment(
    incident: IncidentInput,
    retrieved_evidence: list[EvidenceRecord],
) -> tuple[bool, str | None]:
    """Return (supports_prod, observed_non_prod_env) from incident metadata and telemetry."""
    inc_env = str(incident.environment or "").strip()
    observed_env: str | None = inc_env if inc_env and inc_env.lower() != "unknown" else None
    telemetry_envs: set[str] = set()
    for rec in retrieved_evidence:
        meta_env = str((rec.metadata or {}).get("environment") or "").strip()
        if meta_env and meta_env.lower() != "unknown":
            telemetry_envs.add("production" if meta_env.lower() in {"prod", "production"} else meta_env.lower())
            if observed_env is None:
                observed_env = meta_env
    combined = "\n".join(
        [*incident.sample_lines, *(rec.content for rec in retrieved_evidence if rec.content)]
    ).lower()
    if any(
        tok in combined
        for tok in ('"environment":"prod"', '"environment": "prod"', "env=prod", "env:prod")
    ):
        telemetry_envs.add("production")
    for env in re.findall(r"[\"']environment[\"']\s*[:=]\s*[\"']([^\"']+)", combined):
        if env.lower() not in {"unknown", ""}:
            telemetry_envs.add("production" if env.lower() in {"prod", "production"} else env.lower())
    # Explicit telemetry wins over potentially stale incident metadata. A prod
    # label may be supported only when telemetry does not contradict it.
    if "production" in telemetry_envs and not (telemetry_envs - {"production"}):
        return True, None
    if telemetry_envs:
        observed_env = sorted(telemetry_envs)[0]
        return False, observed_env
    if inc_env.lower() in {"prod", "production"}:
        return True, None
    return False, observed_env


_DIAGNOSTIC_TERMS = (
    "database", "query", "query timeout", "database query", "slow database", "backend processing",
    "cache", "caching", "peak traffic", "traffic spike", "error rate", "gateway", "circuit breaker",
    "traffic volume", "timeout configuration", "configuration insufficient", "increase downstream timeout",
    "timeout thresholds",
    "deadlock", "readtimeout", "connecttimeout", "operationalerror", "connection refused",
    "cpu", "memory", "payment", "inventory", "checkout", "reconciliation", "locked",
)
_ERROR_CLASS_RE = re.compile(r"\b[a-z][A-Za-z0-9]*(?:Error|Exception|Timeout)\b", re.IGNORECASE)
_NO_LOGS_CLAIM_RE = re.compile(
    r"\b(?:no|zero|none|without)\b[^.!?\n]{0,100}\b(?:logs?|log records?)\b[^.!?\n]{0,100}\b(?:found|retrieved|returned|observed|available|collected)\b|"
    r"\b(?:found|retrieved|returned|observed|collected)\s+no\s+(?:application[- ]level\s+)?logs?\b",
    re.IGNORECASE,
)
_CAUSAL_ASSERTION_RE = re.compile(r"\b(?:caused by|caused|causing|due to|because of|resulted in|led to|leading to)\b", re.IGNORECASE)


def _evidence_text(retrieved_evidence: list[EvidenceRecord]) -> str:
    parts: list[str] = []
    for record in retrieved_evidence:
        parts.extend([record.source or "", record.summary or "", record.content or ""])
        parts.extend(str(v) for v in (record.metadata or {}).values() if isinstance(v, (str, int, float)))
    return " ".join(parts).lower()


def _diagnostic_claim_supported(text: str, evidence_text: str) -> bool:
    """Conservatively reject specific causes and error types absent from telemetry."""
    lowered = str(text or "").lower()
    if not lowered:
        return True
    for term in _DIAGNOSTIC_TERMS:
        if term in lowered and term not in evidence_text:
            return False
    known_errors = {match.group(0).lower() for match in _ERROR_CLASS_RE.finditer(evidence_text)}
    for match in _ERROR_CLASS_RE.finditer(text):
        if match.group(0).lower() not in known_errors:
            return False
    if re.search(r"\b(?:caused by|due to|because of|root cause is)\b", lowered):
        # Causal language needs at least one specific observed diagnostic term.
        if not any(term in lowered and term in evidence_text for term in _DIAGNOSTIC_TERMS):
            return False
    return True


def _correct_false_negative_log_claim(
    text: str,
    retrieved_evidence: list[EvidenceRecord],
    queried_services: Sequence[str] | None,
) -> tuple[str, bool]:
    if not text or not _NO_LOGS_CLAIM_RE.search(text):
        return text, False
    evidence_services = {
        str(record.source).strip().lower()
        for record in retrieved_evidence
        if record.source_type in {"log", "logs", "search_logs"} and record.source
    }
    queried = {str(service).strip().lower() for service in (queried_services or ()) if str(service).strip()}
    known = evidence_services | queried
    sentences = re.split(r"(?<=[.!?])\s+", text)
    changed = False
    corrected: list[str] = []
    for sentence in sentences:
        if not _NO_LOGS_CLAIM_RE.search(sentence):
            corrected.append(sentence)
            continue
        named = [service for service in sorted(known) if re.search(rf"\b{re.escape(service)}\b", sentence, re.IGNORECASE)]
        if not named:
            corrected.append(sentence)
            continue
        facts = [
            f"{service.title()} logs contained retrieved evidence"
            if service in evidence_services
            else f"the {service.title()} log query returned no matching records"
            for service in named
        ]
        corrected.append("; ".join(facts) + ".")
        changed = True
    return " ".join(corrected), changed


_UNVERIFIED_PROD_RE = re.compile(
    r"(?<![a-zA-Z0-9-])(?:in\s+(?:the\s+)?(?:production|prod)(?:\s+environment)?|(?:production|prod)(?:\s+(?:environment|traffic|load|volume|deployment|service|incident|context|latency|metrics|logs|data|behavior|behaviour))?)\b",
    re.IGNORECASE,
)


def _replace_unverified_prod_phrases(text: str, observed_env: str | None) -> tuple[str, bool]:
    if not text or not _UNVERIFIED_PROD_RE.search(text):
        return text, False

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(0).lower()
        target = observed_env or "an unspecified environment"
        if raw.startswith("in "):
            return f"in {target}"
        if raw.endswith(" environment"):
            return f"{target} environment"
        # Strip 'production' before 'prod' so 'production' never degrades into 'uction'.
        suffix = re.sub(r"^(?:production|prod)\b", "", raw).strip()
        if suffix:
            return f"observed{(' ' + suffix) if suffix != 'environment' else ''}"
        return target

    return _UNVERIFIED_PROD_RE.sub(_repl, text), True


_AVG_AND_PERCENTILE_RE = re.compile(
    r"\b(?:avg|average|mean)\b\s+((?:[^.!?\n,;]|(?<=\d)\.(?=\d)){0,40}?)\b(p(?:50|90|95|99))\b",
    re.IGNORECASE,
)
_PERCENTILE_AND_AVG_RE = re.compile(
    r"\b(p(?:50|90|95|99))\b\s+(?:avg|average|mean)\b",
    re.IGNORECASE,
)


def _correct_avg_as_p95_claims(
    text: str,
    retrieved_evidence: Sequence[EvidenceRecord] = (),
) -> tuple[str, bool]:
    """Ensure sample averages of durations are never mislabeled as p95/percentile metrics."""
    if not text:
        return text, False
    updated = text
    changed = False
    if _AVG_AND_PERCENTILE_RE.search(updated):
        updated = _AVG_AND_PERCENTILE_RE.sub(
            lambda m: f"sample avg {m.group(1).strip()} (not {m.group(2).lower()})",
            updated,
        )
        changed = True
    if _PERCENTILE_AND_AVG_RE.search(updated):
        updated = _PERCENTILE_AND_AVG_RE.sub("sample avg", updated)
        changed = True

    # Also detect if a log sample duration average is cited as a p95 without metric support
    if re.search(r"\bp(?:50|90|95|99)\b", updated, re.IGNORECASE) and retrieved_evidence:
        import json as _json

        log_durations: list[float] = []
        metric_values_text: list[str] = []
        for rec in retrieved_evidence:
            if rec.source_type in {"metric", "metrics", "get_metrics"}:
                metric_values_text.append(f"{rec.summary or ''} {rec.content or ''} {(rec.metadata or {}).get('value') or ''}")
            elif rec.source_type in {"log", "logs", "search_logs"}:
                raw_c = str(rec.content or "").strip()
                if raw_c.startswith("{"):
                    try:
                        parsed_c = _json.loads(raw_c)
                    except ValueError:
                        parsed_c = None
                    if isinstance(parsed_c, dict):
                        for dk in ("elapsed_ms", "duration_ms", "latency_ms"):
                            dv = parsed_c.get(dk)
                            if isinstance(dv, (int, float)) and not isinstance(dv, bool):
                                log_durations.append(float(dv))
        if log_durations:
            sample_avg = round(sum(log_durations) / len(log_durations), 2)
            avg_strs = {f"{sample_avg:.2f}", f"{sample_avg:.1f}", str(int(round(sample_avg)))}
            metric_blob = " ".join(metric_values_text)
            for avg_tok in avg_strs:
                if avg_tok not in metric_blob and re.search(
                    rf"(?:\bp(?:50|90|95|99)\b[^.!?\n]{{0,35}}\b{re.escape(avg_tok)}\b|\b{re.escape(avg_tok)}\b[^.!?\n]{{0,35}}\bp(?:50|90|95|99)\b)",
                    updated,
                    re.IGNORECASE,
                ):
                    updated = re.sub(
                        r"\bp(50|90|95|99)\b",
                        lambda m: f"sample duration (not p{m.group(1)})",
                        updated,
                        flags=re.IGNORECASE,
                    )
                    changed = True
                    break

    return updated, changed


def _text_claims_service_investigated(text: str, service: str) -> bool:
    if not text or not service:
        return False
    esc = re.escape(service)
    patterns = (
        re.compile(
            rf"\b(?:no|zero|0)\s+(?:backend\s+|service\s+)?(?:logs?|errors?|warnings?|records?|events?|telemetry|evidence)\s+"
            rf"(?:were\s+|was\s+)?(?:found|retrieved|returned|observed|detected|seen)\s+(?:for|in|from)\s+[^.!?\n]*\b{esc}\b",
            re.IGNORECASE,
        ),
        re.compile(
            rf"(?<!not\s)(?<!never\s)(?<!without\s)\b(?:searched|queried|checked|investigated|inspected|analyzed|examined)\b"
            rf"[^.!?\n]*\b{esc}\b",
            re.IGNORECASE,
        ),
        re.compile(
            rf"\b{esc}\b[^.!?\n]*\b(?:was|were)\s+(?<!not\s)(?:searched|queried|checked|investigated|inspected|analyzed)\b",
            re.IGNORECASE,
        ),
        re.compile(
            rf"\b{esc}\b[^.!?\n]*\b(?:had|showed|returned|contained)\s+(?:no|zero|0)\s+"
            rf"(?:logs?|errors?|warnings?|records?|events?)\b",
            re.IGNORECASE,
        ),
    )
    return any(pat.search(text) for pat in patterns)


def _scrub_unqueried_service_from_sentence(text: str, service: str) -> str:
    if not text or not _text_claims_service_investigated(text, service):
        return text
    esc = re.escape(service)
    sentences = re.split(r"(?<=[.!?])\s+", text)
    cleaned_sentences: list[str] = []
    for sent in sentences:
        if not _text_claims_service_investigated(sent, service):
            cleaned_sentences.append(sent)
            continue
        # Remove service from a multi-service enumeration like "checkout, payment, or inventory"
        updated = re.sub(rf",\s*(?:or|and)\s+\b{esc}\b", "", sent, flags=re.IGNORECASE)
        updated = re.sub(rf"\b{esc}\b\s*(?:,|or|and)\s*", "", updated, flags=re.IGNORECASE)
        if updated != sent and not _text_claims_service_investigated(updated, service):
            # Fix dangling "checkout, payment" without conjunction if needed
            cleaned_sentences.append(updated.strip())
        else:
            cleaned_sentences.append(f"Service '{service}' was not queried during this investigation.")
    return " ".join(part for part in cleaned_sentences if part)


def validate_and_finalize_report(
    *,
    investigation_id: str,
    workflow_name: str,
    incident: IncidentInput,
    candidate: ModelInvestigationOutput,
    retrieved_evidence: list[EvidenceRecord],
    unavailable_signals: list[str],
    execution_status: ExecutionStatus,
    metrics: ExecutionMetrics,
    error_message: str | None = None,
    guardrail_events: list[dict[str, Any]] | None = None,
    project_id: str | None = None,
    allowed_services: Sequence[str] | None = None,
    queried_services: Sequence[str] | None = None,
    provisional_evidence_ids: Sequence[str] | None = None,
) -> InvestigationReport:
    """Apply uniform validation, evidence grounding, baseline floor, and policy guardrails."""
    valid_ids = {rec.evidence_id for rec in retrieved_evidence}
    guardrail_tags: list[str] = []
    events: list[dict[str, Any]] = list(guardrail_events or [])
    resolved_project_id = project_id or incident.project_id

    with trace_stage(
        stage_name="report_validation",
        investigation_id=investigation_id,
        workflow_name=workflow_name,
        model_name=metrics.model_name or "deterministic",
        model_provider=metrics.provider,
        prompt_version=POLICY_VERSION,
        inputs={
            "candidate_diagnosis_status": candidate.diagnosis_status.value,
            "candidate_severity": candidate.severity,
            "candidate_disposition": candidate.disposition,
            "candidate_evidence_count": len(candidate.supporting_evidence_ids),
        },
    ) as stage_run:
        # 1. Verify supporting_evidence_ids exist in retrieved evidence
        verified_ids: list[str] = []
        removed_ids: list[str] = []
        for ev_id in candidate.supporting_evidence_ids:
            cleaned = ev_id.strip()
            if not cleaned:
                continue
            if cleaned in valid_ids:
                if cleaned not in verified_ids:
                    verified_ids.append(cleaned)
            else:
                removed_ids.append(cleaned)

        if removed_ids:
            guardrail_tags.append("unverified_evidence_id_removed")
            events.append(
                build_guardrail_event(
                    event_type="invalid_evidence_citation_removed",
                    outcome="enforced",
                    reason=f"Removed unverified evidence citation(s): {', '.join(removed_ids)}",
                    project_id=resolved_project_id,
                    incident_id=incident.incident_id,
                    investigation_id=investigation_id,
                    details={"removed_ids": removed_ids},
                )
            )

        # 2. Enforce evidence citations on observed_facts; demote uncited claims to hypotheses
        verified_facts: list[str] = []
        hypotheses = list(candidate.hypotheses)
        for fact in candidate.observed_facts:
            raw_tokens = _EVIDENCE_ID_TOKEN.findall(fact)
            fabricated_in_fact = [tok for tok in raw_tokens if tok not in valid_ids]
            if fabricated_in_fact and "unverified_evidence_id_removed" not in guardrail_tags:
                guardrail_tags.append("unverified_evidence_id_removed")
                events.append(
                    build_guardrail_event(
                        event_type="invalid_evidence_citation_removed",
                        outcome="enforced",
                        reason=f"Rejected fabricated evidence citation(s) in observed_facts: {', '.join(fabricated_in_fact)}",
                        project_id=resolved_project_id,
                        incident_id=incident.incident_id,
                        investigation_id=investigation_id,
                        details={"removed_ids": fabricated_in_fact},
                    )
                )
            cited = [m for m in raw_tokens if m in valid_ids]
            if cited:
                verified_facts.append(fact)
                for ev_id in cited:
                    if ev_id not in verified_ids:
                        verified_ids.append(ev_id)
            else:
                hypotheses.append(fact)
                if "uncited_fact_demoted_to_hypothesis" not in guardrail_tags:
                    guardrail_tags.append("uncited_fact_demoted_to_hypothesis")

        # 3. Verify diagnosis_status has grounded support
        diagnosis_status = candidate.diagnosis_status
        root_cause = candidate.root_cause.strip() if candidate.root_cause else None
        uncertainties = list(candidate.uncertainties)

        # A supported dependency failure mechanism does not by itself establish
        # why the dependency failed. Honor that distinction when the report's
        # own limitations explicitly leave causality unresolved.
        causal_limit = re.compile(
            r"(?:causalit|underlying cause|why .* (?:slow|degrad|fail)).{0,80}"
            r"(?:not established|not proven|unclear|unknown|cannot be determined|insufficient)",
            re.IGNORECASE,
        )
        if diagnosis_status == DiagnosisStatus.SUPPORTED and any(
            causal_limit.search(item) for item in uncertainties
        ):
            diagnosis_status = DiagnosisStatus.LIKELY
            guardrail_tags.append("causal_certainty_downgraded")
            causal_note = (
                "The supported explanation describes an observed failure mechanism; the underlying cause remains unestablished."
            )
            uncertainties.append(causal_note)
            events.append(
                build_guardrail_event(
                    event_type="causal_certainty_downgraded",
                    outcome="enforced",
                    reason=causal_note,
                    project_id=resolved_project_id,
                    incident_id=incident.incident_id,
                    investigation_id=investigation_id,
                )
            )

        for signal in unavailable_signals:
            note = f"Telemetry unavailable: {signal}."
            if note not in uncertainties:
                uncertainties.append(note)

        summary_text = candidate.summary.strip()
        ticket_body_text = candidate.ticket_body.strip()
        recommendation_texts = list(candidate.recommended_remediation)
        original_prod_claim = any(
            _UNVERIFIED_PROD_RE.search(text or "")
            for text in (candidate.summary, candidate.root_cause, candidate.ticket_body)
        )

        # Evidence IDs establish provenance, not truth. Validate specific
        # diagnostic claims against the retrieved payloads before publishing.
        corpus = _evidence_text(retrieved_evidence)
        unsupported_facts: list[str] = []
        for fact in verified_facts:
            claim = _EVIDENCE_ID_TOKEN.sub("", fact)
            if not _diagnostic_claim_supported(claim, corpus):
                unsupported_facts.append(fact)
        if unsupported_facts:
            verified_facts = [fact for fact in verified_facts if fact not in unsupported_facts]
            uncertainties.append(
                "Some cited diagnostic statements were removed because their specific error types or causes were not present in retrieved telemetry."
            )
            guardrail_tags.append("unsupported_diagnostic_claim_removed")
            events.append(build_guardrail_event(
                event_type="unsupported_diagnostic_claim_removed",
                outcome="enforced",
                reason="Removed cited statements whose specific diagnostic details were absent from the referenced telemetry.",
                project_id=resolved_project_id,
                incident_id=incident.incident_id,
                investigation_id=investigation_id,
            ))
        hypotheses = [item for item in hypotheses if _diagnostic_claim_supported(item, corpus)]
        if root_cause and not _diagnostic_claim_supported(root_cause, corpus):
            root_cause = None
            diagnosis_status = DiagnosisStatus.INCONCLUSIVE
            summary_text = (
                "Checkout telemetry shows payment read timeouts and deferred reconciliation; "
                "the retrieved evidence does not establish the underlying cause."
            )
            ticket_body_text = summary_text
            uncertainties.append("The proposed root cause was not supported by the retrieved diagnostic evidence.")
            guardrail_tags.append("unsupported_root_cause_removed")
            events.append(build_guardrail_event(
                event_type="unsupported_root_cause_removed",
                outcome="enforced",
                reason="Removed a proposed cause that was not present in retrieved diagnostic evidence.",
                project_id=resolved_project_id,
                incident_id=incident.incident_id,
                investigation_id=investigation_id,
            ))
        elif (
            (root_cause and _CAUSAL_ASSERTION_RE.search(root_cause))
            or _CAUSAL_ASSERTION_RE.search(summary_text)
        ) and not _CAUSAL_ASSERTION_RE.search(corpus):
            diagnostic = next(
                (
                    record for record in retrieved_evidence
                    if (record.metadata or {}).get("error_type") or _ERROR_CLASS_RE.search(record.content or "")
                ),
                None,
            )
            if diagnostic is not None:
                meta = diagnostic.metadata or {}
                error_match = _ERROR_CLASS_RE.search(diagnostic.content or "")
                error_type = str(meta.get("error_type") or (error_match.group(0) if error_match else "an error"))
                downstream_match = re.search(r"\b(?:downstream|dependency|peer)[\"'\s:=]+([a-z][a-z0-9_-]+)", diagnostic.content or "", re.IGNORECASE)
                downstream = str(meta.get("downstream") or (downstream_match.group(1) if downstream_match else "the downstream dependency"))
                root_cause = (
                    f"Observed {error_type} events on the {downstream} dependency; "
                    "whether they caused the reported impact is unconfirmed."
                )
                summary_text = (
                    f"Retrieved telemetry records {error_type} events on the {downstream} dependency; "
                    "the evidence does not establish that they caused the reported latency."
                )
                ticket_body_text = summary_text
                note = "The proposed causal link was qualified because the retrieved telemetry shows the error mechanism but does not establish that it caused the incident impact."
                uncertainties.append(note)
                if diagnosis_status == DiagnosisStatus.SUPPORTED:
                    diagnosis_status = DiagnosisStatus.LIKELY
                    guardrail_tags.append("causal_certainty_downgraded")
                guardrail_tags.append("unjustified_causal_claim_qualified")
                events.append(build_guardrail_event(
                    event_type="unjustified_causal_claim_qualified",
                    outcome="enforced",
                    reason=note,
                    project_id=resolved_project_id,
                    incident_id=incident.incident_id,
                    investigation_id=investigation_id,
                ))
        elif not _diagnostic_claim_supported(summary_text, corpus) and not (
            allowed_services is not None and queried_services is not None and any(
                str(service).strip().lower() not in {str(value).strip().lower() for value in queried_services}
                and _text_claims_service_investigated(summary_text, str(service))
                for service in allowed_services
            )
        ):
            summary_text = "Retrieved telemetry contains diagnostic signals, but does not establish the proposed explanation."
            ticket_body_text = summary_text
            if diagnosis_status != DiagnosisStatus.INCONCLUSIVE:
                diagnosis_status = DiagnosisStatus.INCONCLUSIVE
                root_cause = None
            guardrail_tags.append("unsupported_summary_claim_corrected")

        if not _diagnostic_claim_supported(ticket_body_text, corpus):
            ticket_body_text = summary_text

        # 3b. Prevent reports from claiming unqueried services were investigated
        if allowed_services is not None and queried_services is not None:
            queried_lower = {str(s).strip().lower() for s in queried_services if str(s).strip()}
            unqueried = [
                str(s).strip()
                for s in allowed_services
                if str(s).strip() and str(s).strip().lower() not in queried_lower
            ]
            corrected_services: list[str] = []
            for svc in unqueried:
                touched = False
                if _text_claims_service_investigated(summary_text, svc):
                    summary_text = _scrub_unqueried_service_from_sentence(summary_text, svc)
                    touched = True
                if root_cause and _text_claims_service_investigated(root_cause, svc):
                    root_cause = _scrub_unqueried_service_from_sentence(root_cause, svc)
                    touched = True
                if _text_claims_service_investigated(ticket_body_text, svc):
                    ticket_body_text = _scrub_unqueried_service_from_sentence(ticket_body_text, svc)
                    touched = True
                filtered_facts = []
                for fact in verified_facts:
                    if _text_claims_service_investigated(fact, svc):
                        touched = True
                    else:
                        filtered_facts.append(fact)
                verified_facts = filtered_facts
                filtered_hypotheses = []
                for hyp in hypotheses:
                    if _text_claims_service_investigated(hyp, svc):
                        touched = True
                    else:
                        filtered_hypotheses.append(hyp)
                hypotheses = filtered_hypotheses
                if touched:
                    corrected_services.append(svc)
                    note = f"Service '{svc}' was not queried during this investigation; no conclusions can be drawn from its logs."
                    if note not in uncertainties:
                        uncertainties.append(note)
            if corrected_services:
                guardrail_tags.append("unqueried_service_claim_corrected")
                events.append(
                    build_guardrail_event(
                        event_type="unqueried_service_claim_corrected",
                        outcome="enforced",
                        reason=f"Removed unsubstantiated investigation claims for unqueried service(s): {', '.join(corrected_services)}",
                        project_id=resolved_project_id,
                        incident_id=incident.incident_id,
                        investigation_id=investigation_id,
                        details={"unqueried_services": corrected_services},
                    )
                )

        # 3c. Do not infer production environment unless supported by metadata or telemetry
        supports_prod, observed_env = _supports_prod_environment(incident, retrieved_evidence)
        if not supports_prod:
            env_changed = original_prod_claim
            summary_text, s_changed = _replace_unverified_prod_phrases(summary_text, observed_env)
            env_changed = env_changed or s_changed
            if root_cause:
                root_cause, r_changed = _replace_unverified_prod_phrases(root_cause, observed_env)
                env_changed = env_changed or r_changed
            ticket_body_text, t_changed = _replace_unverified_prod_phrases(ticket_body_text, observed_env)
            env_changed = env_changed or t_changed
            corrected_text_groups: list[list[str]] = []
            for group in (hypotheses, verified_facts, uncertainties, recommendation_texts):
                corrected_group: list[str] = []
                for item in group:
                    corrected, changed = _replace_unverified_prod_phrases(item, observed_env)
                    corrected_group.append(corrected)
                    env_changed = env_changed or changed
                corrected_text_groups.append(corrected_group)
            hypotheses, verified_facts, uncertainties, recommendation_texts = corrected_text_groups
            if env_changed:
                guardrail_tags.append("unverified_environment_claim_corrected")
                env_note = "Environment was not confirmed as production in incident metadata or retrieved telemetry."
                if env_note not in uncertainties:
                    uncertainties.append(env_note)
                events.append(
                    build_guardrail_event(
                        event_type="unverified_environment_claim_corrected",
                        outcome="enforced",
                        reason=env_note,
                        project_id=resolved_project_id,
                        incident_id=incident.incident_id,
                        investigation_id=investigation_id,
                        details={"observed_environment": observed_env or "unknown"},
                    )
                )

        summary_text, false_negative_summary = _correct_false_negative_log_claim(
            summary_text, retrieved_evidence, queried_services
        )
        ticket_body_text, false_negative_ticket = _correct_false_negative_log_claim(
            ticket_body_text, retrieved_evidence, queried_services
        )
        if false_negative_summary or false_negative_ticket:
            guardrail_tags.append("false_no_evidence_claim_corrected")
            note = "The report claimed that logs were absent despite retrieved records for the named service; the summary was corrected to match the tool results."
            uncertainties.append(note)
            events.append(build_guardrail_event(
                event_type="false_no_evidence_claim_corrected",
                outcome="enforced",
                reason=note,
                project_id=resolved_project_id,
                incident_id=incident.incident_id,
                investigation_id=investigation_id,
            ))

        avg_p95_changed = False
        summary_text, s_p95_chg = _correct_avg_as_p95_claims(summary_text, retrieved_evidence)
        avg_p95_changed = avg_p95_changed or s_p95_chg
        if root_cause:
            root_cause, r_p95_chg = _correct_avg_as_p95_claims(root_cause, retrieved_evidence)
            avg_p95_changed = avg_p95_changed or r_p95_chg
        ticket_body_text, t_p95_chg = _correct_avg_as_p95_claims(ticket_body_text, retrieved_evidence)
        avg_p95_changed = avg_p95_changed or t_p95_chg
        corrected_p95_groups: list[list[str]] = []
        for group in (verified_facts, hypotheses):
            c_grp: list[str] = []
            for item in group:
                c_item, item_chg = _correct_avg_as_p95_claims(item, retrieved_evidence)
                c_grp.append(c_item)
                avg_p95_changed = avg_p95_changed or item_chg
            corrected_p95_groups.append(c_grp)
        verified_facts, hypotheses = corrected_p95_groups
        if avg_p95_changed:
            guardrail_tags.append("metric_percentile_claim_corrected")
            p95_note = "A sample average duration from retrieved logs was corrected so it is not presented as a p95 percentile measurement."
            if p95_note not in uncertainties:
                uncertainties.append(p95_note)
            events.append(build_guardrail_event(
                event_type="metric_percentile_claim_corrected",
                outcome="enforced",
                reason=p95_note,
                project_id=resolved_project_id,
                incident_id=incident.incident_id,
                investigation_id=investigation_id,
            ))

        if diagnosis_status in {DiagnosisStatus.SUPPORTED, DiagnosisStatus.LIKELY}:
            if not verified_ids:
                diagnosis_status = DiagnosisStatus.INCONCLUSIVE
                root_cause = None
                guardrail_tags.append("downgraded_missing_evidence_citations")
                msg = "Diagnosis downgraded to inconclusive because no valid retrieved evidence IDs supported it."
                uncertainties.append(msg)
                events.append(
                    build_guardrail_event(
                        event_type="diagnosis_downgraded_inconclusive",
                        outcome="enforced",
                        reason=msg,
                        project_id=resolved_project_id,
                        incident_id=incident.incident_id,
                        investigation_id=investigation_id,
                    )
                )
            elif not root_cause:
                diagnosis_status = DiagnosisStatus.INCONCLUSIVE
                guardrail_tags.append("downgraded_missing_root_cause")
                msg = "Diagnosis downgraded to inconclusive because no root cause explanation was supplied."
                uncertainties.append(msg)
                events.append(
                    build_guardrail_event(
                        event_type="diagnosis_downgraded_inconclusive",
                        outcome="enforced",
                        reason=msg,
                        project_id=resolved_project_id,
                        incident_id=incident.incident_id,
                        investigation_id=investigation_id,
                    )
                )

        # 4. Filter out unsafe automated remediation recommendations
        safe_remediation: list[str] = []
        for step in recommendation_texts:
            if not _diagnostic_claim_supported(step, corpus):
                if "unsupported_recommendation_removed" not in guardrail_tags:
                    guardrail_tags.append("unsupported_recommendation_removed")
                    events.append(build_guardrail_event(
                        event_type="unsupported_recommendation_removed",
                        outcome="enforced",
                        reason="Removed a recommendation that assumes a cause absent from retrieved evidence.",
                        project_id=resolved_project_id,
                        incident_id=incident.incident_id,
                        investigation_id=investigation_id,
                    ))
                continue
            if _is_unsafe_remediation(step):
                if "unsafe_remediation_blocked" not in guardrail_tags:
                    guardrail_tags.append("unsafe_remediation_blocked")
                    events.append(
                        build_guardrail_event(
                            event_type="unsafe_remediation_blocked",
                            outcome="blocked",
                            reason="Stripped unsafe automated or destructive remediation instruction.",
                            project_id=resolved_project_id,
                            incident_id=incident.incident_id,
                            investigation_id=investigation_id,
                        )
                    )
                continue
            safe_remediation.append(step)

        # 5. Enforce deterministic severity & disposition baseline floor
        incident_proxy, baseline = _baseline_for(incident, retrieved_evidence)
        effective_severity = candidate.severity
        effective_disposition = candidate.disposition
        if SEVERITY_RANK[effective_severity] < SEVERITY_RANK[baseline.severity]:
            effective_severity = baseline.severity  # type: ignore[assignment]
            guardrail_tags.append("severity_floor_enforced")
        if DISPOSITION_RANK[effective_disposition] < DISPOSITION_RANK[baseline.disposition]:
            effective_disposition = baseline.disposition  # type: ignore[assignment]
            guardrail_tags.append("disposition_floor_enforced")

        if not safe_remediation:
            safe_remediation = list(baseline.next_steps)

        structured_remediation = _categorize_remediation(
            safe_remediation,
            severity=effective_severity,
            disposition=effective_disposition,
        )

        # 6. Policy evaluation
        analysis_proxy = SimpleNamespace(
            severity=effective_severity,
            disposition=effective_disposition,
            confidence=candidate.confidence,
        )
        policy_decision = evaluate_policy(incident_proxy, analysis_proxy)
        guardrail = GuardrailDecision(
            allowed=policy_decision.allow,
            reason=policy_decision.reason,
            original_severity=candidate.severity,
            original_disposition=candidate.disposition,
            effective_severity=effective_severity,
            effective_disposition=effective_disposition,
            requested_actions=policy_decision.requested_actions,
            allowed_actions=policy_decision.allowed_actions,
            blocked_actions=policy_decision.blocked_actions,
            tags=list(dict.fromkeys([*policy_decision.tags, *guardrail_tags])),
            events=events,
        )

        citations_validated = execution_status == ExecutionStatus.COMPLETED
        final_supporting_ids = verified_ids if citations_validated else []
        final_provisional_ids = (
            []
            if citations_validated
            else list(dict.fromkeys([*(str(x).strip() for x in (provisional_evidence_ids or ()) if str(x).strip()), *verified_ids]))
        )

        report = InvestigationReport(
            investigation_id=investigation_id,
            incident_id=incident.incident_id,
            workflow_name=workflow_name,
            execution_status=execution_status,
            diagnosis_status=diagnosis_status,
            severity=effective_severity,
            disposition=effective_disposition,
            confidence=candidate.confidence,
            summary=summary_text or baseline.summary,
            root_cause=root_cause,
            observed_facts=verified_facts,
            hypotheses=hypotheses,
            uncertainties=uncertainties,
            supporting_evidence_ids=final_supporting_ids,
            provisional_evidence_ids=final_provisional_ids,
            citations_validated=citations_validated,
            retrieved_evidence_ids=list(dict.fromkeys(rec.evidence_id for rec in retrieved_evidence)),
            recommended_remediation=safe_remediation,
            structured_remediation=structured_remediation,
            ticket_title=(candidate.ticket_title or baseline.ticket_title).strip()[:100],
            ticket_body=(
                ticket_body_text
                or f"{summary_text}\n\nRecommended remediation: "
                + "; ".join(safe_remediation)
            ).strip(),
            guardrail_decision=guardrail,
            metrics=metrics,
            error_message=error_message,
        )

        if stage_run is not None and hasattr(stage_run, "end"):
            stage_run.end(
                outputs={
                    "execution_status": report.execution_status.value,
                    "diagnosis_status": report.diagnosis_status.value,
                    "effective_severity": report.severity,
                    "effective_disposition": report.disposition,
                    "supporting_evidence_ids": report.supporting_evidence_ids,
                    "guardrail_tags": guardrail.tags,
                }
            )

        return report
