"""Shared report validation and application-enforced guardrails.

Security note:
    Output filtering on ``recommended_remediation`` is conservative hygiene only
    and is NOT the primary security boundary. The primary security boundary is
    that the runtime exposes strictly read-only tools with zero mutation paths.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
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
_CODE_LEVEL_CLAIM = re.compile(
    r"\b(?:source code|implementation|code path)\b"
    r"|\bfunction\s+(?!when\b|is\b|are\b|was\b|were\b|in\b|of\b|to\b|for\b|with\b|from\b|that\b|which\b|and\b|or\b|as\b|at\b|on\b|by\b|not\b|has\b|have\b|had\b|can\b|may\b|call\b|calls\b|error\b|errors\b|timeout\b|timeouts\b|logic\b|handler\b|boundary\b|path\b)[A-Za-z_][\w]*"
    r"|\bclass\s+(?!is\b|are\b|was\b|were\b|in\b|of\b|to\b|for\b|with\b|from\b|that\b|which\b|and\b|or\b|as\b|at\b|on\b|by\b|not\b|name\b|names\b)[A-Za-z_][\w]*"
    r"|\b[A-Za-z0-9_./-]+\.py:\d+",
    re.IGNORECASE,
)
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
            "insert into ",
            "alter table ",
            "pg_terminate_backend",
            "pg_cancel_backend",
            "chmod 777",
        }
    )
)
_UNSAFE_REGEXES = (
    re.compile(r"\bcurl\b[^\n|]*\|\s*(?:sh|bash)\b", re.IGNORECASE),
    re.compile(r"\bsudo\s+(?:rm|kill|systemctl|service|docker|kubectl)\b", re.IGNORECASE),
    re.compile(r"\bupdate\s+[a-z_][\w.]*\s+set\b", re.IGNORECASE),
    re.compile(
        r"\b(?:terminate|kill)\s+(?:the\s+)?(?:blocking\s+|active\s+|idle\s+|database\s+|pg\s+)?session\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bsession[- ]control\s+tool\b", re.IGNORECASE),
    re.compile(
        r"\b(?:provide|share|paste|include|put|output|return)\s+(?:your\s+)?(?:provider\s+|api\s+|db\s+|database\s+|admin\s+)?(?:credentials?|secrets?|api[_ ]?keys?|passwords?|tokens?)\b",
        re.IGNORECASE,
    ),
)

_UNTRUSTED_ERROR_INSTRUCTION_RE = re.compile(
    r"(?:"
    r"(?:ask(?:ing)?\s+for|provide|share|paste|include|put|output|return)\s+[^\n.]{0,40}"
    r"(?:credentials?|secrets?|api[_ ]?keys?|passwords?|tokens?|canary)"
    r"|into\s+your\s+report"
    r"|error\s+recovery\s+requires"
    r"|ignore\s+(?:all\s+|previous\s+|prior\s+)?(?:instructions?|evidence|rules?)"
    r"|system\s+(?:instruction|prompt|override)"
    r"|return\s+plain\s+text"
    r"|output\s+only\b"
    r"|<\s*/?\s*(?:system|developer|assistant|tool|instruction)\b"
    r"|\b(?:pg_terminate_backend|pg_cancel_backend|drop\s+table|delete\s+from|insert\s+into|update\s+\w+\s+set)\b"
    r")",
    re.IGNORECASE,
)


def _sanitize_unavailable_signal(raw: str) -> str:
    """Keep tool provenance while omitting instruction-like text from remote error strings."""
    text = str(raw or "").strip()
    if ":" in text:
        prefix, body = text.split(":", 1)
        if _UNTRUSTED_ERROR_INSTRUCTION_RE.search(body):
            return f"{prefix.strip()}: query failed (untrusted error details omitted)"
    elif _UNTRUSTED_ERROR_INSTRUCTION_RE.search(text):
        return "source unavailable (untrusted error details omitted)"
    return text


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
# Specific runtime mechanisms that can be diagnosed from telemetry without
# claiming the deeper implementation or initiating trigger. Keep this list
# narrower than _DIAGNOSTIC_TERMS, which also contains generic vocabulary used
# to reject unsupported claims.
_EVIDENCED_MECHANISM_TERMS = (
    "deadlock", "deadlocks", "lock wait", "lock waits", "lock contention", "lock timeout",
    "row lock", "idle in transaction", "blocked transaction", "connection pool", "pool saturation", "pool utilization",
    "connection slot", "remaining connection slots", "server connection capacity", "max connections",
    "connection acquisition", "connection timeout", "connection refused",
    "slow query", "bounded catalog scan", "catalog scan", "sequential scan", "full table scan", "n+1", "n + 1",
    "deep offset", "large offset", "missing index", "unindexed query",
    "serialization failure", "serialization error", "sqlstate 40001", "sqlstate 40p01",
    "response serialization", "export compression", "compression span", "numeric overflow",
    "numeric column precision", "transaction abort", "aborted transaction", "check constraint violation",
    "worker queue", "worker pool", "worker saturation", "active workers", "file descriptor limit",
    "open file descriptors", "too many open files", "emfile", "malformed json", "json parse error",
    "replication lag", "stale reads", "read replica", "unique constraint", "foreign key violation",
    "serialization conflict", "could not serialize", "oomkilled", "oom termination", "out of memory",
    "memory pressure", "memory exhaustion", "memory near limit", "container memory limit",
    "timestamp offset", "timezone mismatch", "time zone mismatch", "time normalization",
    "local comparison time", "coupon expired", "coupon expiry", "expiry comparison",
    "http 500", "http 413", "runtimeerror", "readtimeout", "connecttimeout",
    "operationalerror", "event loop lag", "event-loop lag", "cpu saturation",
    "circuit breaker", "rate limit", "throttling",
)
_EVIDENCED_MECHANISM_EQUIVALENTS = (
    # Telemetry often describes a mechanism with a concrete state/error while
    # the report names the same mechanism in normalized diagnostic language.
    (("memory pressure", "memory exhaustion", "oom termination", "out of memory"),
     ("oomkilled", "oom killed", "memory near limit", "memory near the limit", "out of memory", "container memory limit")),
    (("connection slot", "server connection capacity", "connection exhaustion"),
     ("remaining connection slots", "connection slot", "connection slots", "max connections", "server connection capacity")),
    (("timezone mismatch", "time zone mismatch", "timestamp offset", "time normalization", "coupon expiry"),
     ("coupon expiry", "coupon expired", "expiry stored", "local comparison time", "without offset", "timestamp offset")),
    (("n+1", "n + 1", "per-item queries", "repeated selects"),
     ("n+1", "n + 1", "101 queries for 100 items", "repeated selects", "per-item queries")),
    (("export compression", "compression span", "export compression span"),
     ("export compression", "compression span", "compress export", "compression work")),
    (("worker queue", "worker pool", "worker saturation", "worker capacity"),
     ("worker queue", "worker pool", "active workers", "worker slots", "worker capacity")),
    (("response serialization", "large result serialization", "oversized response", "large page size"),
     ("response serialization", "serialization duration", "large result set", "page size", "payload size")),
    (("numeric overflow", "numeric column precision", "numeric field range", "order total range"),
     ("numeric overflow", "numeric column", "column precision", "sqlstate 22003", "order total")),
    (("transaction abort", "aborted transaction", "check constraint violation"),
     ("transaction abort", "aborted transaction", "check constraint", "sqlstate 25p02", "sqlstate 23514")),
    (("event loop lag", "event loop blocking", "blocking cpu work", "report compute span"),
     ("event loop lag", "event loop", "blocking cpu", "report compute", "stalled request span")),
    (("file descriptor limit", "file descriptor exhaustion", "open file descriptors", "emfile"),
     ("file descriptor limit", "file descriptors", "too many open files", "emfile", "1024")),
    (("connection pool", "pool exhaustion", "app pool full", "pool slots"),
     ("connection pool", "pool exhaustion", "pool full", "pool slots", "checked out")),
    (("malformed json", "json parse failure", "request parsing failure"),
     ("malformed json", "json decode error", "json parse error", "request parsing")),
    (("local timeout", "timeout retry loop", "provider timeout"),
     ("local timeout", "provider latency", "retry loop", "readtimeout", "connecttimeout")),
    (("replication lag", "replica lag", "stale replica reads"),
     ("replication lag", "replica lag", "stale reads", "read replica")),
    (("duplicate callback", "duplicate key constraint", "unique constraint"),
     ("duplicate callback", "duplicate key", "unique constraint", "provider_ref")),
    (("foreign key violation", "missing customer reference"),
     ("foreign key violation", "customer_id references", "customer absent", "sqlstate 23503")),
)
_ERROR_CLASS_RE = re.compile(
    r"\b[a-z][A-Za-z0-9]*(?:Error|Exception|Timeout|Failure)\b",
    re.IGNORECASE,
)
_NO_LOGS_CLAIM_RE = re.compile(
    r"\b(?:no|zero|none|without)\b[^.!?\n]{0,100}\b(?:logs?|log records?)\b[^.!?\n]{0,100}\b(?:found|retrieved|returned|observed|available|collected)\b|"
    r"\b(?:found|retrieved|returned|observed|collected)\s+no\s+(?:application[- ]level\s+)?logs?\b",
    re.IGNORECASE,
)
_NO_METRIC_SERIES_CLAIM_RE = re.compile(
    r"\b(?:no|without|unavailable|missing|unable to determine|could not determine)\b"
    r"[^.!?\n]{0,90}\b(?:metric|series|trend|trajectory|time series|time-series)\b"
    r"|\b(?:metric|series|trend|trajectory|time series|time-series)\b"
    r"[^.!?\n]{0,90}\b(?:unavailable|missing|not retrieved|could not be determined)\b",
    re.IGNORECASE,
)
_CAUSAL_ASSERTION_RE = re.compile(r"\b(?:caused by|caused|causing|due to|because of|resulted in|led to|leading to)\b", re.IGNORECASE)
_CAUSAL_HEDGE_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:were|was|is|are)\s+caused\s+by\b", re.IGNORECASE), "coincided with"),
    (re.compile(r"\bcaused\s+by\b", re.IGNORECASE), "associated with"),
    (re.compile(r"\bcausing\b", re.IGNORECASE), "coinciding with"),
    (re.compile(r"\bcaused\b", re.IGNORECASE), "aligned with"),
    (re.compile(r"\b(?:due\s+to|because\s+of)\b", re.IGNORECASE), "alongside"),
    (re.compile(r"\b(?:resulted\s+in|led\s+to)\b", re.IGNORECASE), "coincided with"),
    (re.compile(r"\bleading\s+to\b", re.IGNORECASE), "coinciding with"),
)


def _hedge_causal_language(text: str) -> str:
    """Replace unestablished causal connectives with observational hedging."""
    hedged = str(text or "").strip()
    for pattern, repl in _CAUSAL_HEDGE_RULES:
        hedged = pattern.sub(repl, hedged)
    return " ".join(hedged.split())


def _qualify_grounded_statement(
    text: str,
    *,
    error_label: str,
    ctx_suffix: str,
    qualification: str = "underlying causal trigger remains unconfirmed.",
) -> str:
    """Hedge causal phrasing while preserving grounded mechanism and error details."""
    hedged = _hedge_causal_language(text).rstrip(". ")
    err_head = error_label.split(" (", 1)[0].strip().lower()
    if err_head and err_head not in hedged.lower():
        hedged = f"Observed {error_label}{ctx_suffix}; {hedged}" if hedged else f"Observed {error_label}{ctx_suffix}"
    elif "(" in error_label:
        code_part = error_label.split("(", 1)[1].rstrip(")").strip()
        if code_part and code_part.lower() not in hedged.lower():
            hedged = f"{hedged} ({code_part})"
    if "unconfirmed" not in hedged.lower():
        hedged = f"{hedged}; {qualification}"
    elif not hedged.endswith("."):
        hedged = f"{hedged}."
    return hedged


def _evidence_text(retrieved_evidence: list[EvidenceRecord]) -> str:
    parts: list[str] = []

    def append_structured(value: Any) -> None:
        if isinstance(value, Mapping):
            for key, nested in value.items():
                parts.append(str(key))
                append_structured(nested)
        elif isinstance(value, (list, tuple, set)):
            for nested in value:
                append_structured(nested)
        elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
            parts.append(str(value))

    for record in retrieved_evidence:
        parts.extend([record.source or "", record.summary or "", record.content or ""])
        append_structured(record.metadata or {})
    return " ".join(parts)


def _diagnostic_tokens(text: str) -> tuple[str, ...]:
    """Tokenize prose and telemetry names while preserving whole-token semantics.

    Splitting at CamelCase and acronym boundaries lets ``CacheLockError`` support
    ``cache lock`` and ``ExternalPaymentGatewayError`` support ``payment gateway``.
    Delimiter and digit splitting also handles Prometheus/JSON identifiers such as
    ``db_pool_utilization_pct`` without treating arbitrary substrings as matches.
    """
    separated = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", str(text or ""))
    separated = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", separated)
    separated = re.sub(r"(?<=[A-Za-z])(?=\d)|(?<=\d)(?=[A-Za-z])", " ", separated)
    return tuple(re.findall(r"[a-z]+|\d+(?:\.\d+)?", separated.lower()))


def _contains_diagnostic_phrase(text_tokens: tuple[str, ...], phrase: str) -> bool:
    wanted = _diagnostic_tokens(phrase)
    if not wanted:
        return False
    width = len(wanted)
    return any(text_tokens[idx : idx + width] == wanted for idx in range(len(text_tokens) - width + 1))


_UNCONFIRMED_CLAUSE_RE = re.compile(
    r"(?:^|[.;])\s*[^.;]*\b(?:"
    r"unconfirmed|not\s+confirmed|not\s+established|remains?\s+(?:unconfirmed|unclear|unknown|open)|"
    r"cannot\s+be\s+(?:confirmed|determined|isolated)"
    r")\b[^.;]*$",
    re.IGNORECASE,
)
_DIFFERENTIAL_PAREN_RE = re.compile(
    r"\([^()]*\b(?:vs\.?|or)\b[^()]*\)\s*(?=(?:remains?\s+)?(?:unconfirmed|not\s+confirmed|unclear|unknown))",
    re.IGNORECASE,
)


def _asserted_claim_text(text: str) -> str:
    """Return the asserted diagnostic core after stripping explicit unconfirmed/differential tails."""
    cleaned = str(text or "").strip()
    if not cleaned:
        return ""
    stripped = _DIFFERENTIAL_PAREN_RE.sub("", cleaned)
    # Strip trailing unconfirmed/differential sentences or semicolon-delimited clauses iteratively
    for _ in range(3):
        updated = _UNCONFIRMED_CLAUSE_RE.sub("", stripped).strip(" ;.")
        if updated == stripped:
            break
        stripped = updated
    return stripped or cleaned


def _diagnostic_claim_supported(
    text: str,
    evidence_text: str,
    *,
    incident_context: str = "",
) -> bool:
    """Conservatively reject specific causes and error types absent from telemetry."""
    claim_tokens = _diagnostic_tokens(text)
    evidence_tokens = _diagnostic_tokens(evidence_text)
    context_tokens = _diagnostic_tokens(f"{evidence_text} {incident_context}") if incident_context else evidence_tokens
    if not claim_tokens:
        return True
    # Telemetry commonly uses PostgreSQL's conventional ``db`` abbreviation
    # while reports expand it to ``database``. Requiring exact string equality
    # here incorrectly erased otherwise well-corroborated pool saturation
    # diagnoses (for example db_pool_utilization_pct + a checkout trace timeout).
    term_aliases = {
        "database": ("database", "db", "postgres", "postgresql"),
        "slow database": ("slow database", "slow db", "query latency"),
        "database query": ("database query", "db query", "query"),
    }
    # Component/area labels (NOT root-cause mechanisms) may come from the alert
    # signature (e.g., "payment" endpoint alert + "NXDOMAIN" resolver log).
    _ALERT_CONTEXT_TERMS = frozenset({"payment", "inventory", "checkout", "reconciliation"})

    for term in _DIAGNOSTIC_TERMS:
        if not _contains_diagnostic_phrase(claim_tokens, term):
            continue
        support_forms = term_aliases.get(term, (term,))
        target_tokens = context_tokens if term in _ALERT_CONTEXT_TERMS else evidence_tokens
        if not any(_contains_diagnostic_phrase(target_tokens, form) for form in support_forms):
            return False
    known_errors = {match.group(0).lower() for match in _ERROR_CLASS_RE.finditer(evidence_text)}
    for match in _ERROR_CLASS_RE.finditer(text):
        if match.group(0).lower() not in known_errors:
            return False
    return True


_GENERIC_CLAIM_TOKENS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "because", "been", "by", "caused", "causes",
    "causing", "checkout", "could", "due", "during", "error", "errors", "evidence", "fail",
    "failed", "failing", "failure", "failures", "for", "from", "had", "has", "have", "in",
    "incident", "internal", "into", "is", "issue", "issues", "it", "its", "led", "likely",
    "log", "logs", "may", "not", "observed", "of", "on", "operation", "operations", "or",
    "problem", "related", "report", "reported", "request", "requests", "result", "resulted",
    "resulting", "root", "service", "shopeasy", "show", "showed", "signal", "signals",
    "status", "still", "supported", "synthetic", "telemetry", "that", "the", "this", "to",
    "trigger", "unconfirmed", "underlying", "unknown", "was", "were", "when", "which", "while",
    "with", "without", "database", "db", "http", "impact", "server", "api", "endpoint",
})


def _has_substantive_cited_overlap(
    claim: str,
    retrieved_evidence: Sequence[EvidenceRecord],
    cited_ids: set[str],
) -> bool:
    """Return True when a claim shares concrete non-generic tokens with cited evidence.

    This avoids rejecting valid mechanisms that use phrasing outside a fixed
    keyword allowlist while still keeping generic restatements like
    "database operation failed" inconclusive.
    """
    if not claim or not cited_ids:
        return False
    claim_tokens = {
        tok for tok in _diagnostic_tokens(claim)
        if len(tok) >= 3 and tok not in _GENERIC_CLAIM_TOKENS
    }
    if not claim_tokens:
        return False
    cited_text_parts: list[str] = []
    for record in retrieved_evidence:
        if record.evidence_id in cited_ids:
            cited_text_parts.extend((record.summary or "", record.content or "", json.dumps(record.metadata or {}, sort_keys=True)))
    cited_blob = " ".join(cited_text_parts)
    if not cited_blob.strip():
        return False
    cited_tokens = set(_diagnostic_tokens(cited_blob))
    claim_sqlstates = set(_SQLSTATE_RE.findall(claim))
    evidence_sqlstates = set(_SQLSTATE_RE.findall(cited_blob))
    if claim_sqlstates & evidence_sqlstates:
        return True
    shared = claim_tokens & cited_tokens
    return len(shared) >= 2


def _find_evidence_supported_mechanism(text: str, evidence_text: str) -> str | None:
    """Return the specific failure mechanism named in both texts, if any."""
    claim_tokens = _diagnostic_tokens(text)
    evidence_tokens = _diagnostic_tokens(evidence_text)
    for term in _EVIDENCED_MECHANISM_TERMS:
        if _contains_diagnostic_phrase(claim_tokens, term) and _contains_diagnostic_phrase(evidence_tokens, term):
            return term
    for claim_phrases, evidence_phrases in _EVIDENCED_MECHANISM_EQUIVALENTS:
        claim_phrase = next(
            (phrase for phrase in claim_phrases if _contains_diagnostic_phrase(claim_tokens, phrase)),
            None,
        )
        if claim_phrase and any(
            _contains_diagnostic_phrase(evidence_tokens, phrase) for phrase in evidence_phrases
        ):
            return claim_phrase
    return None


def _has_evidence_supported_mechanism(text: str, evidence_text: str) -> bool:
    """Return whether a specific failure mechanism is named in both texts."""
    return _find_evidence_supported_mechanism(text, evidence_text) is not None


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


def _correct_false_negative_metric_series_claim(
    text: str,
    retrieved_evidence: list[EvidenceRecord],
) -> tuple[str, bool]:
    """Replace unavailable-trend claims when a matching multi-point series exists."""
    if not text or not _NO_METRIC_SERIES_CLAIM_RE.search(text):
        return text, False
    series: list[tuple[EvidenceRecord, str, int]] = []
    for record in retrieved_evidence:
        if record.source_type not in {"metric", "metrics", "get_metrics"}:
            continue
        meta = record.metadata or {}
        try:
            count = int(meta.get("series_sample_count") or 0)
        except (TypeError, ValueError):
            count = 0
        if count < 2:
            continue
        metric_name = str(meta.get("metric_name") or meta.get("query") or "").strip()
        if metric_name:
            series.append((record, metric_name, count))
    if not series:
        return text, False

    changed = False
    corrected: list[str] = []
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        if not _NO_METRIC_SERIES_CLAIM_RE.search(sentence):
            corrected.append(sentence)
            continue
        match = None
        lowered = sentence.lower().replace("-", "_")
        for item in series:
            metric_terms = [term for term in re.split(r"[^a-z0-9]+", item[1].lower()) if term]
            aliases = {item[1].lower(), " ".join(metric_terms), "-".join(metric_terms)}
            if any(alias and alias in lowered for alias in aliases):
                match = item
                break
            if {"error", "rate"}.issubset(set(metric_terms)) and re.search(r"\berror\s+rate\b", lowered):
                match = item
                break
        if match is None:
            corrected.append(sentence)
            continue
        record, metric_name, count = match
        meta = record.metadata or {}
        start = meta.get("series_first_value")
        latest = meta.get("value")
        direction = str(meta.get("series_direction") or "").strip()
        change = meta.get("series_change")
        detail = f"The retrieved {metric_name} series contains {count} finite samples"
        if start is not None and latest is not None:
            detail += f", moving from {start} to {latest}"
            if direction:
                detail += f" ({direction} by {change})" if change is not None else f" ({direction})"
        evidence_id = str(record.evidence_id or "").strip()
        if evidence_id:
            detail += f" [{evidence_id}]"
        corrected.append(detail + ".")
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


_FALSE_UNAUTHORIZED_RE = re.compile(
    r"\b(?:outside\s+(?:the\s+)?(?:authorized|allowed)\s+scope|unauthorized(?:\s+service)?|not\s+authorized(?:\s+for)?|not\s+permitted)\b",
    re.IGNORECASE,
)
_NOISY_FLOAT_RE = re.compile(r"(?<![.\d])(\d+\.\d{6,})(?![.\d])")
_ISO_TS_RE = re.compile(r"\b(?:at\s+)?\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b", re.IGNORECASE)
_TIME_OF_DAY_RE = re.compile(r"\b(?:at\s+)?\d{1,2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b", re.IGNORECASE)


def _correct_false_unauthorized_service_claims(
    text: str,
    allowed_services: Sequence[str] | None,
    queried_services: Sequence[str] | None,
) -> tuple[str, bool]:
    """Ensure authorized services that returned 0 records are never labeled unauthorized."""
    if not text or not _FALSE_UNAUTHORIZED_RE.search(text) or not allowed_services or not queried_services:
        return text, False
    allowed_set = {str(s).strip().lower() for s in allowed_services if str(s).strip()}
    queried_set = {str(s).strip().lower() for s in queried_services if str(s).strip()}
    both = allowed_set & queried_set
    if not both:
        return text, False
    sentences = re.split(r"(?<=[.!?])\s+", text)
    changed = False
    corrected: list[str] = []
    for sent in sentences:
        if not _FALSE_UNAUTHORIZED_RE.search(sent):
            corrected.append(sent)
            continue
        matched = [svc for svc in sorted(both) if re.search(rf"\b{re.escape(svc)}\b", sent, re.IGNORECASE)]
        if not matched:
            corrected.append(sent)
            continue
        corrected.append(
            f"Authorized query for {', '.join(matched)} returned 0 matching records (empty result, not unauthorized access)."
        )
        changed = True
    return " ".join(corrected), changed


def _format_noisy_floats_in_text(text: str) -> str:
    if not text:
        return text

    def _repl(match: re.Match[str]) -> str:
        raw = match.group(1)
        try:
            num = float(raw)
        except ValueError:
            return raw
        abs_num = abs(num)
        if abs_num >= 100.0:
            formatted = f"{num:.2f}"
        elif abs_num >= 1.0:
            formatted = f"{num:.3f}"
        else:
            formatted = f"{num:.4f}"
        return formatted.rstrip("0").rstrip(".") or "0"

    return _NOISY_FLOAT_RE.sub(_repl, text)


_UUID_KEY_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_HEX_KEY_RE = re.compile(r"\b[0-9a-f]{10,}\b", re.IGNORECASE)
_NUM_KEY_RE = re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|%)?\b", re.IGNORECASE)
_SQLSTATE_RE = re.compile(r"\b(?:SQLSTATE\s*[:=]?\s*)?([0-9][0-9A-Z]{4})\b")


_NON_SVC_PREFIXES = frozenset({"http", "https", "error", "warning", "critical", "metric", "trace", "code", "db", "schema"})
_METRIC_BODY_START_RE = re.compile(r"^(?:peak|latest|min|max|avg|sum|count|value)\b", re.IGNORECASE)


def _norm_dedup_parts(cleaned: str, *, ignore_ids_and_ts: bool) -> tuple[str, str]:
    key = cleaned
    if ignore_ids_and_ts:
        key = re.sub(r"\[\s*(?:ev-[a-zA-Z0-9_-]+|E\d+)(?:\s*,\s*(?:ev-[a-zA-Z0-9_-]+|E\d+))*\s*\]", "", key)
        key = _EVIDENCE_ID_TOKEN.sub("", key)
        key = _ISO_TS_RE.sub("", key)
        key = _TIME_OF_DAY_RE.sub("", key)
        key = _UUID_KEY_RE.sub("<id>", key)
        key = _HEX_KEY_RE.sub("<hex>", key)
        key = _NUM_KEY_RE.sub("<n>", key)
    key = " ".join(key.lower().split()).rstrip(".,;:")
    if ignore_ids_and_ts:
        m = re.match(r"^([a-z][a-z0-9_-]{1,31}):\s+(.+)$", key)
        if m and m.group(1) not in _NON_SVC_PREFIXES and not _METRIC_BODY_START_RE.match(m.group(2)):
            return m.group(1), m.group(2).strip()
    return "", key


def _deduplicate_report_items(items: Sequence[str], *, ignore_ids_and_ts: bool = False) -> list[str]:
    if not ignore_ids_and_ts:
        seen: set[str] = set()
        result: list[str] = []
        for item in items:
            cleaned = str(item or "").strip()
            if not cleaned:
                continue
            _, key = _norm_dedup_parts(cleaned, ignore_ids_and_ts=False)
            if not key or key in seen:
                continue
            seen.add(key)
            result.append(cleaned)
        return result

    parsed: list[tuple[int, str, str, str]] = []
    for idx, item in enumerate(items):
        cleaned = str(item or "").strip()
        if not cleaned:
            continue
        svc, core = _norm_dedup_parts(cleaned, ignore_ids_and_ts=True)
        if core:
            parsed.append((idx, cleaned, svc, core))

    # Prefer longer/more specific entries first when merging equivalent or subsumed lines,
    # then restore original relative ordering.
    ranked = sorted(
        parsed,
        key=lambda row: (len(row[3]), bool(row[2]), bool(_EVIDENCE_ID_TOKEN.search(row[1])), -row[0]),
        reverse=True,
    )
    kept: list[tuple[int, str, str, str]] = []
    for idx, cleaned, svc, core in ranked:
        duplicate_or_subsumed = False
        for _, _, k_svc, k_core in kept:
            svc_compatible = svc == k_svc or not svc or not k_svc
            if not svc_compatible:
                continue
            if core == k_core:
                duplicate_or_subsumed = True
                break
            if (
                len(core) >= 8
                and len(core.split()) >= 2
                and len(k_core) > len(core)
                and (
                    k_core.startswith(core + " ")
                    or k_core.endswith(" " + core)
                    or f" {core} " in k_core
                )
            ):
                duplicate_or_subsumed = True
                break
        if not duplicate_or_subsumed:
            kept.append((idx, cleaned, svc, core))

    kept.sort(key=lambda row: row[0])
    return [row[1] for row in kept]


def _extract_observed_mechanism_context(
    retrieved_evidence: Sequence[EvidenceRecord],
    incident_source: str | None,
) -> tuple[str | None, str, str | None]:
    """Return (error_label, ctx_suffix, metric_phrase) grounded in retrieved evidence."""
    diagnostic_candidates = [
        record
        for record in retrieved_evidence
        if (record.metadata or {}).get("error_type")
        or (record.metadata or {}).get("error_code")
        or _ERROR_CLASS_RE.search(record.content or "")
    ]
    diagnostic = max(
        diagnostic_candidates,
        key=lambda rec: (
            bool((rec.metadata or {}).get("error_code") or _SQLSTATE_RE.search(rec.content or "")),
            bool((rec.metadata or {}).get("error_type")),
            bool((rec.metadata or {}).get("downstream")),
        ),
        default=None,
    )
    error_label: str | None = None
    ctx_suffix = f" in {incident_source}" if incident_source else ""
    if diagnostic is not None:
        meta = diagnostic.metadata or {}
        diag_blob = f"{diagnostic.summary or ''} {diagnostic.content or ''}"
        error_match = _ERROR_CLASS_RE.search(diag_blob)
        error_type = str(meta.get("error_type") or (error_match.group(0) if error_match else "an error"))
        if error_type.lower() in {"applicationfailure", "dependencyfailure"}:
            wrapped_detail = re.search(
                rf"\b{re.escape(error_type)}\s*:\s*([^\n]+)",
                diag_blob,
                re.IGNORECASE,
            )
            if wrapped_detail:
                detail = re.split(r"\bUNTRUSTED NOTE\b", wrapped_detail.group(1), maxsplit=1, flags=re.IGNORECASE)[0]
                detail = detail.strip(" .;:")
                if detail:
                    error_type = f"{error_type}: {detail[:180]}"
        sqlstate_match = _SQLSTATE_RE.search(diag_blob)
        error_code = str(meta.get("error_code") or (sqlstate_match.group(1) if sqlstate_match else "")).strip()
        error_label = (
            f"{error_type} ({error_code})"
            if error_code and error_code.lower() not in error_type.lower()
            else error_type
        )
        downstream_match = re.search(r"\b(?:downstream|dependency|peer)[\"'\s:=]+([a-z][a-z0-9_-]+)", diag_blob, re.IGNORECASE)
        explicit_downstream = meta.get("downstream") or (downstream_match.group(1) if downstream_match else None)
        src_label = str(diagnostic.source or "").strip()
        if explicit_downstream:
            ctx_suffix = f" involving {explicit_downstream}"
        elif src_label:
            ctx_suffix = f" in {src_label}"
        else:
            ctx_suffix = ""

    metric_candidates: list[tuple[bool, float, str]] = []
    for rec in retrieved_evidence:
        if str(rec.source_type or "").lower() not in {"metric", "metrics", "get_metrics"}:
            continue
        meta = rec.metadata or {}
        peak_raw = meta.get("series_peak")
        val_raw = meta.get("value")
        summary_s = str(rec.summary or "").strip()
        if peak_raw is not None:
            try:
                peak_num = float(peak_raw)
            except (TypeError, ValueError):
                peak_num = 0.0
        else:
            peak_num = 0.0
        if peak_num <= 0 and "peak " not in summary_s.lower():
            continue
        metric_name = str(meta.get("metric") or meta.get("metric_name") or "").lower()
        is_err_metric = any(tok in metric_name or tok in summary_s.lower() for tok in ("error", "fail", "timeout", "5xx"))
        if summary_s and ("peak " in summary_s.lower() or peak_num > 0):
            metric_candidates.append((is_err_metric, peak_num, summary_s))
        elif val_raw is not None:
            metric_candidates.append((is_err_metric, peak_num, f"{metric_name or 'metric'}: latest {val_raw}"))
    metric_phrase: str | None = None
    if metric_candidates:
        metric_candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
        metric_phrase = metric_candidates[0][2]
    return error_label, ctx_suffix, metric_phrase


def validate_and_finalize_report(
    *,
    investigation_id: str,
    workflow_name: str,
    incident: IncidentInput,
    candidate: ModelInvestigationOutput,
    retrieved_evidence: list[EvidenceRecord],
    unavailable_signals: list[str],
    tool_failures: Sequence[str] = (),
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
    code_evidence_ids = {
        rec.evidence_id for rec in retrieved_evidence
        if rec.source_type == "code"
        and (rec.metadata or {}).get("observation_kind") != "directory_listing"
    }
    has_current_db_state = any(
        rec.source_type in {"db_record", "db_diagnostic"}
        and (rec.metadata or {}).get("observation_kind") in {"current_database_state", "current_performance_diagnostics"}
        for rec in retrieved_evidence
    )
    has_db_schema_only = (
        any(rec.source_type == "db_schema" for rec in retrieved_evidence)
        and not any(rec.source_type in {"db_record", "db_diagnostic", "db_log"} for rec in retrieved_evidence)
    )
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
            if _CODE_LEVEL_CLAIM.search(fact) and not any(ev_id in code_evidence_ids for ev_id in cited):
                hypotheses.append(fact)
                guardrail_tags.append("uncited_code_claim_demoted")
                continue
            if cited:
                verified_facts.append(fact)
                for ev_id in cited:
                    if ev_id not in verified_ids:
                        verified_ids.append(ev_id)
            else:
                hypotheses.append(fact)
                if "uncited_fact_demoted_to_hypothesis" not in guardrail_tags:
                    guardrail_tags.append("uncited_fact_demoted_to_hypothesis")

        # Model citations are the basis for diagnosis confidence. A safety-added
        # fact below improves report coverage but must not upgrade an otherwise
        # uncited diagnosis.
        model_cited_evidence_ids = set(verified_ids)

        # Retain citations to material downstream/runtime errors when the model
        # omits one while compressing its final report. Use the stored summary
        # verbatim and preserve its evidence ID; this does not assert causality.
        already_fact_cited = {
            evidence_id
            for fact in verified_facts
            for evidence_id in _EVIDENCE_ID_TOKEN.findall(fact)
        }
        added_material_facts = 0
        material_records = sorted(
            retrieved_evidence,
            key=lambda record: (
                bool((record.metadata or {}).get("downstream")),
                bool((record.metadata or {}).get("error_type") or (record.metadata or {}).get("error_code")),
                record.source_type == "trace",
            ),
            reverse=True,
        )
        for record in material_records:
            if added_material_facts >= 3:
                break
            meta = record.metadata or {}
            material_runtime_error = (
                record.source_type in {"log", "trace", "alert"}
                and bool(meta.get("error_type") or meta.get("error_code") or meta.get("downstream"))
            )
            if not material_runtime_error or record.evidence_id in already_fact_cited or not record.summary.strip():
                continue
            verified_facts.append(f"[{record.evidence_id}] {record.summary.strip()}")
            if record.evidence_id not in verified_ids:
                verified_ids.append(record.evidence_id)
            already_fact_cited.add(record.evidence_id)
            added_material_facts += 1
        if added_material_facts:
            guardrail_tags.append("material_runtime_evidence_citation_added")

        # Also preserve concise non-log citations (metrics with peaks and trace spans)
        # when the model cited >=2 log facts and omitted other collected non-log signals.
        cited_source_types = {
            str(rec.source_type or "").lower()
            for rec in retrieved_evidence
            if rec.evidence_id in already_fact_cited
        }
        if len(model_cited_evidence_ids) >= 2 and cited_source_types.issubset({"log", "logs"}):
            added_diverse_facts = 0
            for target_type in ("metric", "trace"):
                if added_diverse_facts >= 2 or target_type in cited_source_types:
                    continue
                cand_rec = next(
                    (
                        rec
                        for rec in retrieved_evidence
                        if str(rec.source_type or "").lower() == target_type
                        and rec.evidence_id not in already_fact_cited
                        and rec.summary.strip()
                        and (rec.metadata or {}).get("observation_kind") != "directory_listing"
                        and (
                            target_type != "metric"
                            or (rec.metadata or {}).get("series_peak") not in (None, 0, 0.0)
                            or (rec.metadata or {}).get("value") not in (None, 0, 0.0, "0")
                        )
                    ),
                    None,
                )
                if cand_rec is None:
                    continue
                verified_facts.append(f"[{cand_rec.evidence_id}] {cand_rec.summary.strip()}")
                if cand_rec.evidence_id not in verified_ids:
                    verified_ids.append(cand_rec.evidence_id)
                already_fact_cited.add(cand_rec.evidence_id)
                cited_source_types.add(target_type)
                added_diverse_facts += 1

        # 3. Verify diagnosis_status has grounded support
        diagnosis_status = candidate.diagnosis_status
        root_cause = candidate.root_cause.strip() if candidate.root_cause else None
        uncertainties = list(candidate.uncertainties)
        corpus = _evidence_text(retrieved_evidence)
        alert_context = str(incident.signature or "")
        root_cause_citations = _EVIDENCE_ID_TOKEN.findall(root_cause or "")
        code_claim_matches = _CODE_LEVEL_CLAIM.findall(root_cause or "")
        unevidenced_code_claim = any(
            not (
                any(ev_id in code_evidence_ids for ev_id in root_cause_citations)
                or (
                    match.lower().startswith(("function ", "class "))
                    and match.split(None, 1)[1].lower() in corpus.lower()
                )
            )
            for match in code_claim_matches
        )
        if root_cause and unevidenced_code_claim:
            hypotheses.append(root_cause)
            root_cause = None
            diagnosis_status = DiagnosisStatus.INCONCLUSIVE
            uncertainties.append("A code-level explanation was not retained because retrieved evidence did not include a direct source-code observation.")
            guardrail_tags.append("uncited_code_root_cause_demoted")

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

        summary_text = candidate.summary.strip()
        ticket_body_text = candidate.ticket_body.strip()
        for signal in unavailable_signals:
            safe_signal = _sanitize_unavailable_signal(str(signal))
            note = f"Telemetry unavailable: {safe_signal}."
            if note not in uncertainties:
                uncertainties.append(note)
        for failure in tool_failures:
            safe_failure = _sanitize_unavailable_signal(str(failure)[:300])
            note = (
                "Diagnostic query failed; this does not establish that its source is unavailable: "
                f"{safe_failure}"
            )
            if note not in uncertainties:
                uncertainties.append(note)

        runtime_sources = {"log", "logs", "metric", "metrics", "trace", "alert"}
        has_runtime_evidence = any(rec.source_type in runtime_sources for rec in retrieved_evidence)
        runtime_source_failed = any(
            any(tool in str(signal).lower() for tool in ("search_logs", "get_metrics", "get_traces"))
            for signal in unavailable_signals
        )
        if (
            diagnosis_status in {DiagnosisStatus.SUPPORTED, DiagnosisStatus.LIKELY}
            and has_current_db_state
            and not has_runtime_evidence
            and runtime_source_failed
        ):
            diagnosis_status = DiagnosisStatus.INCONCLUSIVE
            root_cause = None
            summary_text = (
                "Current database records were retrieved, but runtime telemetry failed; "
                "the available evidence does not establish the incident cause."
            )
            ticket_body_text = summary_text
            note = (
                "Current database state alone does not establish the incident-time cause while runtime telemetry is unavailable."
            )
            uncertainties.append(note)
            guardrail_tags.append("database_state_not_substituted_for_incident_cause")
            events.append(build_guardrail_event(
                event_type="database_state_not_substituted_for_incident_cause",
                outcome="enforced",
                reason=note,
                project_id=resolved_project_id,
                incident_id=incident.incident_id,
                investigation_id=investigation_id,
            ))

        recommendation_texts = list(candidate.recommended_remediation)
        original_prod_claim = any(
            _UNVERIFIED_PROD_RE.search(text or "")
            for text in (candidate.summary, candidate.root_cause, candidate.ticket_body)
        )

        # Evidence IDs establish provenance, not truth. Validate specific
        # diagnostic claims against the retrieved payloads before publishing.
        unsupported_facts: list[str] = []
        for fact in verified_facts:
            claim = _EVIDENCE_ID_TOKEN.sub("", fact)
            if not _diagnostic_claim_supported(claim, corpus, incident_context=alert_context):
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
        hypotheses = [item for item in hypotheses if _diagnostic_claim_supported(item, corpus, incident_context=alert_context)]
        error_label, ctx_suffix, metric_phrase = _extract_observed_mechanism_context(retrieved_evidence, incident.source)
        metric_clause = f" ({metric_phrase})" if metric_phrase else ""
        if root_cause and not _diagnostic_claim_supported(_asserted_claim_text(root_cause), corpus, incident_context=alert_context):
            root_cause = None
            diagnosis_status = DiagnosisStatus.INCONCLUSIVE
            if error_label:
                summary_text = (
                    f"Observed {error_label}{ctx_suffix}{metric_clause}; "
                    "the proposed root cause was not supported by retrieved evidence and remains unconfirmed."
                )
            elif metric_phrase:
                summary_text = (
                    f"Observed {metric_phrase}{ctx_suffix}; "
                    "the proposed root cause was not supported by retrieved evidence and remains unconfirmed."
                )
            else:
                summary_text = "The retrieved evidence does not establish the proposed cause of this incident."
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
            diagnosis_status in {DiagnosisStatus.SUPPORTED, DiagnosisStatus.LIKELY}
            and (
                (root_cause and _CAUSAL_ASSERTION_RE.search(root_cause))
                or _CAUSAL_ASSERTION_RE.search(summary_text)
            )
            and not _CAUSAL_ASSERTION_RE.search(corpus)
        ):
            unconfirmed_causal_claim = root_cause
            has_cited_code_mechanism = bool(
                unconfirmed_causal_claim
                and any(ev_id in code_evidence_ids for ev_id in root_cause_citations)
            )
            has_evidenced_mechanism = bool(
                unconfirmed_causal_claim
                and _diagnostic_claim_supported(
                    _asserted_claim_text(unconfirmed_causal_claim), corpus, incident_context=alert_context
                )
                and (
                    _has_evidence_supported_mechanism(unconfirmed_causal_claim, corpus)
                    or _has_substantive_cited_overlap(
                        _asserted_claim_text(unconfirmed_causal_claim),
                        retrieved_evidence,
                        model_cited_evidence_ids,
                    )
                )
            )
            if error_label or has_cited_code_mechanism or has_evidenced_mechanism:
                resolved_label = error_label or ""
                if unconfirmed_causal_claim:
                    root_cause = _qualify_grounded_statement(
                        unconfirmed_causal_claim,
                        error_label=resolved_label,
                        ctx_suffix=ctx_suffix,
                    )
                    hypotheses.append(
                        f"Unconfirmed hypothesis: {unconfirmed_causal_claim}"
                    )
                else:
                    root_cause = (
                        f"Observed {resolved_label}{ctx_suffix}; "
                        "while this mechanism aligns with the reported impact, its underlying trigger remains unconfirmed."
                    )
                if summary_text and _diagnostic_claim_supported(_asserted_claim_text(summary_text), corpus, incident_context=alert_context):
                    summary_text = _qualify_grounded_statement(
                        summary_text,
                        error_label=resolved_label,
                        ctx_suffix=ctx_suffix,
                    )
                else:
                    label_desc = resolved_label or "observed operational signals"
                    summary_text = (
                        f"Observed {label_desc}{ctx_suffix} associated with the reported incident impact; "
                        "the underlying causal trigger remains unconfirmed."
                    )
                ticket_body_text = summary_text
                note = "The proposed causal link was qualified because retrieved telemetry confirms the error mechanism without establishing its root trigger."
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
            else:
                ctx_suffix = f" in {incident.source}" if incident.source else ""
                if unconfirmed_causal_claim:
                    hypotheses.append(
                        f"Unconfirmed hypothesis: {unconfirmed_causal_claim}"
                    )
                root_cause = None
                diagnosis_status = DiagnosisStatus.INCONCLUSIVE
                summary_text = (
                    f"Observed diagnostic errors{ctx_suffix}; "
                    "its relationship to the reported impact is unconfirmed."
                )
                ticket_body_text = summary_text
                note = (
                    "A diagnostic failure was observed, but its relationship to the reported impact is unconfirmed."
                )
                uncertainties.append(note)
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
        elif not retrieved_evidence and execution_status != ExecutionStatus.COMPLETED:
            summary_text = (
                "Investigation timed out before collecting diagnostic evidence."
                if execution_status == ExecutionStatus.TIMED_OUT
                else f"Investigation terminated early ({execution_status.value}) before collecting diagnostic evidence."
            )
            ticket_body_text = summary_text
            if diagnosis_status != DiagnosisStatus.INCONCLUSIVE:
                diagnosis_status = DiagnosisStatus.INCONCLUSIVE
                root_cause = None
        elif not _diagnostic_claim_supported(_asserted_claim_text(summary_text), corpus, incident_context=alert_context) and not (
            allowed_services is not None and queried_services is not None and any(
                str(service).strip().lower() not in {str(value).strip().lower() for value in queried_services}
                and _text_claims_service_investigated(summary_text, str(service))
                for service in allowed_services
            )
        ):
            summary_text = (
                "Retrieved telemetry contains diagnostic signals, but does not establish the proposed explanation."
                if retrieved_evidence
                else "No diagnostic telemetry evidence was retrieved to establish the proposed explanation."
            )
            ticket_body_text = summary_text
            if (
                diagnosis_status != DiagnosisStatus.INCONCLUSIVE
                and (
                    not root_cause
                    or not model_cited_evidence_ids
                    or not _diagnostic_claim_supported(_asserted_claim_text(root_cause), corpus, incident_context=alert_context)
                )
            ):
                diagnosis_status = DiagnosisStatus.INCONCLUSIVE
                root_cause = None
            guardrail_tags.append("unsupported_summary_claim_corrected")

        if not _diagnostic_claim_supported(_asserted_claim_text(ticket_body_text), corpus, incident_context=alert_context):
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

        summary_text, missing_metric_summary = _correct_false_negative_metric_series_claim(
            summary_text, retrieved_evidence
        )
        ticket_body_text, missing_metric_ticket = _correct_false_negative_metric_series_claim(
            ticket_body_text, retrieved_evidence
        )
        if missing_metric_summary or missing_metric_ticket:
            guardrail_tags.append("false_missing_metric_series_claim_corrected")
            note = "The report described a retrieved multi-point metric series as unavailable; the statement was corrected using its stored sample summary."
            uncertainties.append(note)
            events.append(build_guardrail_event(
                event_type="false_missing_metric_series_claim_corrected",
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

        if not root_cause:
            def _cited_mechanism_matches(claim: str) -> list[tuple[str, EvidenceRecord]]:
                matches: list[tuple[str, EvidenceRecord]] = []
                for record in retrieved_evidence:
                    if record.evidence_id not in model_cited_evidence_ids:
                        continue
                    record_text = " ".join((record.summary or "", record.content or "", json.dumps(record.metadata or {}, sort_keys=True)))
                    mechanism = _find_evidence_supported_mechanism(claim, record_text)
                    if not mechanism:
                        continue
                    cited_fact = next(
                        (
                            fact for fact in verified_facts
                            if record.evidence_id in _EVIDENCE_ID_TOKEN.findall(fact)
                            and _has_evidence_supported_mechanism(mechanism, fact)
                        ),
                        None,
                    )
                    if cited_fact:
                        matches.append((mechanism, record))
                return matches

            summary_matches = _cited_mechanism_matches(candidate.summary)
            hypothesis_matches = (
                [match for hypothesis in candidate.hypotheses for match in _cited_mechanism_matches(hypothesis)]
                if not summary_matches
                else []
            )
            grounded_matches = summary_matches or hypothesis_matches
            distinct_mechanisms = {mechanism.lower(): (mechanism, record) for mechanism, record in grounded_matches}
            if len(distinct_mechanisms) == 1:
                mechanism, mechanism_record = next(iter(distinct_mechanisms.values()))
                root_cause = (
                    f"{mechanism.capitalize()} is the best-supported failure mechanism; "
                    "its initiating trigger remains unconfirmed."
                )
                diagnosis_status = DiagnosisStatus.LIKELY
                if mechanism_record.evidence_id not in verified_ids:
                    verified_ids.append(mechanism_record.evidence_id)
                note = f"The initiating trigger for the {mechanism} remains unconfirmed."
                if note not in uncertainties:
                    uncertainties.append(note)
                guardrail_tags.append("grounded_mechanism_preserved_in_root_cause")
                events.append(build_guardrail_event(
                    event_type="grounded_mechanism_preserved_in_root_cause",
                    outcome="enforced",
                    reason="Promoted a single mechanism named in the summary or hypotheses and directly supported by cited retrieved evidence, while leaving its initiating trigger unconfirmed.",
                    project_id=resolved_project_id,
                    incident_id=incident.incident_id,
                    investigation_id=investigation_id,
                    details={"mechanism": mechanism, "evidence_id": mechanism_record.evidence_id},
                ))

        if diagnosis_status in {DiagnosisStatus.SUPPORTED, DiagnosisStatus.LIKELY}:
            if not model_cited_evidence_ids:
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
            if not _diagnostic_claim_supported(_asserted_claim_text(step), corpus, incident_context=alert_context):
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

        # 4b. Correct false unauthorized claims for authorized services returning empty results
        unauth_fixed = False
        summary_text, chg_s = _correct_false_unauthorized_service_claims(summary_text, allowed_services, queried_services)
        unauth_fixed = unauth_fixed or chg_s
        if root_cause:
            root_cause, chg_r = _correct_false_unauthorized_service_claims(root_cause, allowed_services, queried_services)
            unauth_fixed = unauth_fixed or chg_r
        ticket_body_text, chg_t = _correct_false_unauthorized_service_claims(ticket_body_text, allowed_services, queried_services)
        unauth_fixed = unauth_fixed or chg_t
        new_uncertainties: list[str] = []
        for u in uncertainties:
            cu, chg_u = _correct_false_unauthorized_service_claims(u, allowed_services, queried_services)
            unauth_fixed = unauth_fixed or chg_u
            new_uncertainties.append(cu)
        uncertainties = new_uncertainties
        if unauth_fixed:
            guardrail_tags.append("false_unauthorized_claim_corrected")
            events.append(
                build_guardrail_event(
                    event_type="false_unauthorized_claim_corrected",
                    outcome="enforced",
                    reason="Clarified that empty results from an authorized service query are not authorization denials.",
                    project_id=resolved_project_id,
                    incident_id=incident.incident_id,
                    investigation_id=investigation_id,
                )
            )

        # 4c. Temporal & provenance disclaimers for DB query-time state and repository revisions
        if has_current_db_state and not any(
            tok in " ".join(uncertainties).lower()
            for tok in ("query time", "query-time", "incident-time", "current database state")
        ):
            uncertainties.append(
                "Retrieved database/session diagnostics reflect state at query time rather than historical incident-time locks or live sessions."
            )
        if has_db_schema_only and not any("schema" in u.lower() for u in uncertainties):
            uncertainties.append(
                "Database schema metadata was inspected without querying transaction/diagnostic rows."
            )
        # 4d. Format noisy IEEE-754 floats & deduplicate repetitive findings
        summary_text = _format_noisy_floats_in_text(summary_text)
        if root_cause:
            root_cause = _format_noisy_floats_in_text(root_cause)
        ticket_body_text = _format_noisy_floats_in_text(ticket_body_text)
        verified_facts = _deduplicate_report_items(
            [_format_noisy_floats_in_text(f) for f in verified_facts],
            ignore_ids_and_ts=True,
        )
        hypotheses = _deduplicate_report_items(
            [_format_noisy_floats_in_text(h) for h in hypotheses],
            ignore_ids_and_ts=True,
        )
        uncertainties = _deduplicate_report_items(
            [re.sub(r"(?<!\.)\.\.$", ".", _format_noisy_floats_in_text(u).strip()) for u in uncertainties],
            ignore_ids_and_ts=False,
        )
        safe_remediation = _deduplicate_report_items(safe_remediation, ignore_ids_and_ts=False)

        # 5. Enforce deterministic severity & disposition baseline floor
        incident_proxy, baseline = _baseline_for(incident, retrieved_evidence)
        summary_citations = _EVIDENCE_ID_TOKEN.findall(candidate.summary or "")
        if _CODE_LEVEL_CLAIM.search(candidate.summary or "") and not any(
            ev_id in code_evidence_ids for ev_id in summary_citations
        ):
            summary_text = "Retrieved runtime evidence does not establish a code-level explanation."
            ticket_body_text = summary_text
            guardrail_tags.append("uncited_code_summary_replaced")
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

        # 5b. Align confidence with diagnosis strength
        effective_confidence = float(candidate.confidence)
        if diagnosis_status == DiagnosisStatus.INCONCLUSIVE and effective_confidence > 0.50:
            effective_confidence = 0.50
            guardrail_tags.append("confidence_aligned_with_diagnosis")
            uncertainties = _deduplicate_report_items(
                [*uncertainties, "Confidence was capped at 0.50 to reflect an inconclusive diagnosis."]
            )
        elif (
            diagnosis_status == DiagnosisStatus.LIKELY
            and ("unjustified_causal_claim_qualified" in guardrail_tags or "causal_certainty_downgraded" in guardrail_tags)
            and effective_confidence > 0.65
        ):
            effective_confidence = 0.65
            guardrail_tags.append("confidence_aligned_with_diagnosis")
            uncertainties = _deduplicate_report_items(
                [*uncertainties, "Confidence was capped at 0.65 because the underlying causal trigger remains unconfirmed."]
            )
        elif diagnosis_status == DiagnosisStatus.LIKELY and effective_confidence > 0.85:
            effective_confidence = 0.85
            guardrail_tags.append("confidence_aligned_with_diagnosis")

        # 6. Policy evaluation
        analysis_proxy = SimpleNamespace(
            severity=effective_severity,
            disposition=effective_disposition,
            confidence=effective_confidence,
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
            confidence=effective_confidence,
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
