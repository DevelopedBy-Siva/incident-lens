import { formatLocalDateTime } from "./dateTime";

export function deriveIncidentTitle(detail) {
  const candidates = [
    detail?.incident_title,
    detail?.initial_incident?.metadata?.monitor_name,
    detail?.initial_incident?.signature,
    detail?.scenario_title,
  ];
  for (const raw of candidates) {
    if (typeof raw !== "string" || !raw.trim()) continue;
    let cleaned = raw.trim();
    cleaned = cleaned.replace(/^\[FIRING:\d+\]\s*/i, "");
    cleaned = cleaned.replace(/^alert:/i, "");
    // Trim redundant trailing "<workspace> (<service> <severity>)" suffix from Alertmanager titles when preceded by base title
    const trailingMatch = cleaned.match(/^(.+?)\s+[^\s()]+\s+\([a-z0-9_-]+\s+(?:warning|critical|info|error)\)$/i);
    if (trailingMatch && trailingMatch[1].trim().length >= 8) {
      cleaned = trailingMatch[1].trim();
    }
    if (cleaned) return cleaned;
  }
  if (detail?.incident_display_id) {
    return `Incident ${detail.incident_display_id}`;
  }
  return `Investigation ${detail?.display_id || detail?.investigation_id || ""}`.trim();
}

export function formatWorkflowLabel(workflow) {
  switch (String(workflow || "").toLowerCase()) {
    case "agentic":
      return "Agentic";
    case "single_call_llm":
      return "Single-call LLM";
    case "deterministic":
      return "Deterministic";
    default:
      return workflow ? String(workflow) : "Investigation";
  }
}

export function formatStatusLabel(status) {
  if (!status) return "Unknown";
  return String(status).replace(/_/g, " ");
}

export function formatDiagnosisLabel(diagnosisStatus) {
  switch (String(diagnosisStatus || "").toLowerCase()) {
    case "supported":
      return "Supported explanation";
    case "likely":
      return "Suspected root cause";
    case "inconclusive":
      return "Root cause unconfirmed";
    default:
      return diagnosisStatus ? formatStatusLabel(diagnosisStatus) : "Pending";
  }
}

export function resolveDiagnosisPresentation(detail) {
  const rawStatus = String(detail?.diagnosis_status || "").toLowerCase();
  const rootCauseText = detail?.report?.root_cause
    ? String(detail.report.root_cause).trim()
    : "";
  if (rawStatus === "supported" && rootCauseText) {
    return {
      effectiveStatus: "supported",
      label: "Supported explanation",
      heading: "Supported explanation",
      hasCause: true,
    };
  }
  if (rawStatus === "likely" && rootCauseText) {
    return {
      effectiveStatus: "likely",
      label: "Suspected root cause",
      heading: "Suspected cause",
      hasCause: true,
    };
  }
  if (!rawStatus) {
    return {
      effectiveStatus: "",
      label: "Pending",
      heading: "Diagnosis",
      hasCause: false,
    };
  }
  return {
    effectiveStatus: "inconclusive",
    label: "Root cause unconfirmed",
    heading: "Diagnosis",
    hasCause: false,
  };
}

const DISPOSITION_LABELS = {
  NO_ACTION: "No action required",
  OBSERVE: "Observe",
  NEEDS_DEV: "Engineering review",
  NEEDS_ONCALL: "On-call review",
  ESCALATE: "Immediate escalation",
};

export function formatDispositionLabel(disposition) {
  if (!disposition) return null;
  const raw = String(disposition).trim();
  if (!raw) return null;
  const upper = raw.toUpperCase();
  if (DISPOSITION_LABELS[upper]) return DISPOSITION_LABELS[upper];
  const formatted = formatStatusLabel(raw.toLowerCase());
  return formatted.charAt(0).toUpperCase() + formatted.slice(1);
}

const ISO_TIMESTAMP_RANGE_RE =
  /\b(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2}(?!:\d{2}))?(\s*(?:[-–—]|\bto\b)\s*)(\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:?\d{2})?\b/gi;
const ISO_TIMESTAMP_RE =
  /\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!:\d{2}))?\b/g;

function formatSingleIsoTimestamp(isoText) {
  const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(isoText);
  const normalized = hasZone ? isoText : `${isoText}Z`;
  const formatted = formatLocalDateTime(normalized);
  return formatted && formatted !== "—" ? formatted : isoText;
}

export function formatEmbeddedTimestamps(text) {
  if (typeof text !== "string" || !text) return "";
  // Format ISO ranges first so "-13:04:20Z" is never misread as a timezone offset
  // and both endpoints share consistent local formatting.
  const withRanges = text.replace(
    ISO_TIMESTAMP_RANGE_RE,
    (_full, datePart, startTime, startZone, sep, endTime, endZone) => {
      const zone = endZone || startZone || "Z";
      const startIso = `${datePart}T${startTime}${startZone || zone}`;
      const endIso = `${datePart}T${endTime}${zone}`;
      const startFmt = formatSingleIsoTimestamp(startIso);
      const endFmt = formatSingleIsoTimestamp(endIso);
      if (startFmt === startIso || endFmt === endIso) return _full;
      return `${startFmt}${sep}${endFmt}`;
    }
  );
  return withRanges.replace(ISO_TIMESTAMP_RE, (match) => formatSingleIsoTimestamp(match));
}

export function executionStatusStyle(status) {
  switch (status) {
    case "completed":
      return "bg-emerald-500/15 border-emerald-500/30 text-emerald-400";
    case "running":
    case "queued":
      return "bg-sky-500/15 border-sky-500/30 text-sky-300";
    case "failed":
      return "bg-red-500/15 border-red-500/30 text-red-400";
    case "timed_out":
      return "bg-amber-500/15 border-amber-500/30 text-amber-300";
    case "interrupted":
      return "bg-neutral-800 border-neutral-600 text-neutral-300";
    default:
      return "bg-neutral-800 border-neutral-700 text-google-muted";
  }
}

export function diagnosisStatusStyle(diagnosisStatus) {
  switch (String(diagnosisStatus || "").toLowerCase()) {
    case "supported":
      return "bg-emerald-500/10 border-emerald-500/30 text-emerald-300";
    case "likely":
      return "bg-amber-500/10 border-amber-500/30 text-amber-300";
    case "inconclusive":
      return "bg-neutral-800 border-neutral-600 text-neutral-200";
    default:
      return "bg-neutral-800 border-neutral-700 text-google-muted";
  }
}

export function formatDuration(ms) {
  if (ms == null || Number.isNaN(Number(ms))) return "Unavailable";
  const num = Number(ms);
  if (num < 1000) return `${Math.round(num)}ms`;
  return `${(num / 1000).toFixed(1)}s`;
}

export function formatTokensCompact(tokens, workflow) {
  if (workflow === "deterministic") return "0";
  if (tokens == null || Number.isNaN(Number(tokens))) return "Unavailable";
  const num = Number(tokens);
  if (num >= 1000) return `${(num / 1000).toFixed(1)}K`;
  return String(num);
}

export function formatCost(cost, workflow) {
  if (workflow === "deterministic") return "$0.00";
  if (cost == null || Number.isNaN(Number(cost))) return "Unavailable";
  const num = Number(cost);
  if (num === 0) return "$0.00";
  return `$${num.toFixed(num < 0.01 ? 4 : 3)}`;
}

export function tryParseJson(raw) {
  if (raw && typeof raw === "object") return raw;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
  try {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function normalizeEvidenceTypeKey(rawType) {
  const lowered = String(rawType || "").trim().toLowerCase();
  if (["log", "logs", "search_logs", "query_loki_logs"].includes(lowered)) return "logs";
  if (["metric", "metrics", "get_metrics", "query_prometheus"].includes(lowered)) return "metrics";
  if (["trace", "traces", "span", "get_traces", "get_tempo_trace", "search_tempo_traces"].includes(lowered)) return "traces";
  if (["database", "db", "sql", "query", "db_record", "db_schema", "db_diagnostic", "db_log", "db_advisor"].includes(lowered)) return "database";
  if (["source_code", "code", "file", "github"].includes(lowered)) return "source_code";
  if (["deployment", "deployments", "deploy", "release"].includes(lowered)) return "deployments";
  if (["alert", "alerts", "get_alert_details", "alerting_rules_read"].includes(lowered)) return "alerts";
  return lowered || "other";
}

const EVIDENCE_TYPE_LABELS = {
  logs: "Logs",
  metrics: "Metrics",
  traces: "Traces",
  database: "Database",
  source_code: "Source code",
  deployments: "Deployments",
  alerts: "Alerts",
  other: "Record",
};

function normalizeSeverity(raw) {
  if (!raw || typeof raw !== "string") return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (["crit", "critical", "fatal"].includes(trimmed)) return "Critical";
  if (["err", "error"].includes(trimmed)) return "Error";
  if (["warn", "warning"].includes(trimmed)) return "Warning";
  if (["info", "information"].includes(trimmed)) return "Info";
  if (trimmed === "debug") return "Debug";
  return raw.trim();
}

export function severityPillStyle(severity) {
  switch (String(severity || "").toLowerCase()) {
    case "critical":
    case "error":
      return "border-red-500/30 bg-red-500/10 text-red-300";
    case "warning":
      return "border-amber-500/30 bg-amber-500/10 text-amber-300";
    case "info":
      return "border-sky-500/30 bg-sky-500/10 text-sky-300";
    default:
      return "border-google-border bg-google-surface text-google-muted";
  }
}

function formatIntegrationName(rec, parsed) {
  const provider = String(rec?.metadata?.provider || rec?.metadata?.integration || "").trim();
  if (provider === "grafana_loki") return "Loki";
  if (provider === "alert_snapshot") return "Alert";
  if (provider) return provider.replace(/_/g, " ");
  if (parsed?.provider) return String(parsed.provider);
  return null;
}

function buildTypePreview(typeKey, rec, parsed) {
  const meta = rec?.metadata || {};
  const summaryTrimmed = typeof rec?.summary === "string" ? rec.summary.trim() : "";
  const summaryIsJson = summaryTrimmed.startsWith("{") || summaryTrimmed.startsWith("[");
  const safeSummary = !summaryIsJson && summaryTrimmed ? summaryTrimmed : "";
  const attrs = [];

  if (typeKey === "logs") {
    const headline =
      (parsed && (parsed.message || parsed.msg || parsed.event_name || parsed.error)) ||
      safeSummary ||
      (typeof rec?.content === "string" && !rec.content.trim().startsWith("{") ? rec.content.trim() : "") ||
      "Log record";
    if (parsed?.error_type) attrs.push(`Error: ${parsed.error_type}`);
    if (parsed?.elapsed_ms != null && !Number.isNaN(Number(parsed.elapsed_ms))) {
      const ms = Number(parsed.elapsed_ms);
      attrs.push(`Elapsed: ${ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${Math.round(ms)}ms`}`);
    }
    if (parsed?.downstream) attrs.push(`Downstream: ${parsed.downstream}`);
    if (parsed?.payment_status) attrs.push(`Status: ${parsed.payment_status}`);
    if (parsed?.status_code != null) attrs.push(`HTTP ${parsed.status_code}`);
    return { headline: String(headline), previewItems: attrs };
  }

function resolveMetricName(parsed, meta, rec) {
  const candidates = [
    parsed?.metric_name,
    meta?.metric_name,
    parsed?.metric,
    meta?.metric,
    meta?.query,
    rec?.source,
  ];
  for (const candidate of candidates) {
    if (typeof candidate === "string" && candidate.trim()) {
      return candidate.trim();
    }
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      const nested =
        candidate.__name__ ||
        candidate.name ||
        candidate.metric_name ||
        candidate.query;
      if (typeof nested === "string" && nested.trim()) {
        return nested.trim();
      }
      const labelEntries = Object.entries(candidate)
        .filter(([, v]) => typeof v === "string" || typeof v === "number")
        .map(([k, v]) => `${k}=${v}`);
      if (labelEntries.length > 0) {
        return labelEntries.join(", ");
      }
    }
  }
  return null;
}

function formatScalarAttr(value) {
  if (value == null) return null;
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") {
    const str = String(value).trim();
    return str || null;
  }
  if (typeof value === "object" && !Array.isArray(value)) {
    if (value.start && value.end) {
      return `${value.start} – ${value.end}`;
    }
    const entries = Object.entries(value)
      .filter(([, v]) => v != null && (typeof v === "string" || typeof v === "number"))
      .map(([k, v]) => `${k}=${v}`);
    return entries.length > 0 ? entries.join(", ") : null;
  }
  return null;
}

  if (typeKey === "metrics") {
    const metricName = resolveMetricName(parsed, meta, rec);
    const val = parsed?.value ?? parsed?.observed_value ?? meta.value;
    const valText = formatScalarAttr(val);
    const unit = formatScalarAttr(parsed?.unit ?? meta.unit) || "";
    const range = formatScalarAttr(parsed?.time_range || parsed?.window || meta.time_range);
    const headline = safeSummary || (metricName ? `${metricName}${valText != null ? `: ${valText}${unit ? ` ${unit}` : ""}` : ""}` : "Metric observation");
    if (metricName) attrs.push(`Metric: ${metricName}`);
    if (valText != null) attrs.push(`Value: ${valText}${unit ? ` ${unit}` : ""}`);
    if (range) attrs.push(`Range: ${range}`);
    return { headline, previewItems: attrs };
  }

  if (typeKey === "traces") {
    const op =
      parsed?.operation ||
      parsed?.operation_name ||
      parsed?.span_name ||
      parsed?.name ||
      parsed?.rootTraceName ||
      meta.operation ||
      meta.operation_name ||
      meta.root_trace_name;
    const traceId = parsed?.trace_id || parsed?.traceId || parsed?.traceID || meta.trace_id;
    const dur = parsed?.duration_ms ?? parsed?.durationMs ?? meta.duration_ms ?? meta.span_duration_ms;
    const headline = safeSummary || op || "Distributed trace";
    if (traceId) attrs.push(`Trace: ${traceId}`);
    if (dur != null) attrs.push(`Duration: ${Number.isFinite(Number(dur)) ? Number(dur).toFixed(1) : dur}ms`);
    if (op && headline !== op) attrs.push(`Operation: ${op}`);
    return { headline, previewItems: attrs };
  }

  if (typeKey === "database") {
    const purpose = parsed?.purpose || parsed?.query_purpose || meta.purpose;
    const dbSource = parsed?.database || meta.database || rec?.source;
    const resultSummary = parsed?.result_summary || parsed?.row_count != null ? `${parsed.row_count} rows` : null;
    const headline = safeSummary || purpose || "Database diagnostic";
    if (dbSource) attrs.push(`Database: ${dbSource}`);
    if (resultSummary) attrs.push(`Result: ${resultSummary}`);
    return { headline, previewItems: attrs };
  }

  if (typeKey === "source_code") {
    const repo = parsed?.repo || parsed?.repository || meta.repo;
    const filePath = parsed?.file_path || parsed?.path || meta.file_path;
    const rev = parsed?.revision || parsed?.sha || meta.revision;
    const lines = parsed?.lines || parsed?.line_range || meta.lines;
    const headline = safeSummary || filePath || "Source code reference";
    if (repo) attrs.push(`Repo: ${repo}`);
    if (filePath && headline !== filePath) attrs.push(`File: ${filePath}`);
    if (rev) attrs.push(`Rev: ${String(rev).slice(0, 10)}`);
    if (lines) attrs.push(`Lines: ${lines}`);
    return { headline, previewItems: attrs };
  }

  if (typeKey === "deployments") {
    const deployId = parsed?.deployment_id || parsed?.release || meta.deployment_id;
    const svc = parsed?.service || parsed?.service_name || rec?.source;
    const headline = safeSummary || (deployId ? `Deployment ${deployId}` : "Deployment event");
    if (svc) attrs.push(`Service: ${svc}`);
    if (deployId) attrs.push(`Deploy: ${deployId}`);
    return { headline, previewItems: attrs };
  }

  if (typeKey === "alerts") {
    const alertName = parsed?.alert_name || parsed?.alertname || meta.alert_name;
    const state = parsed?.state || parsed?.alert_state || meta.alert_state;
    const obsVal = parsed?.observed_value ?? meta.observed_value;
    const headline = safeSummary || alertName || "Alert record";
    if (state) attrs.push(`State: ${state}`);
    if (obsVal != null) attrs.push(`Observed: ${obsVal}`);
    return { headline, previewItems: attrs };
  }

  const genericHeadline =
    safeSummary ||
    (parsed && (parsed.message || parsed.title || parsed.summary)) ||
    (typeof rec?.content === "string" ? rec.content.slice(0, 140) : "Evidence record");
  return { headline: String(genericHeadline), previewItems: attrs };
}

export function normalizeEvidenceRecord(rec, shortRef, cited, provisional = false) {
  const parsed = tryParseJson(rec?.content);
  const typeKey = normalizeEvidenceTypeKey(rec?.source_type);
  const typeLabel = EVIDENCE_TYPE_LABELS[typeKey] || formatStatusLabel(rec?.source_type || "Record");
  const service =
    (parsed && (parsed.service_name || parsed.service)) ||
    rec?.metadata?.service ||
    rec?.source ||
    null;
  const integration = formatIntegrationName(rec, parsed);
  const severity = normalizeSeverity(
    (parsed && (parsed.severity || parsed.level)) || rec?.metadata?.severity || null
  );
  const { headline, previewItems } = buildTypePreview(typeKey, rec, parsed);

  const structuredFields = {};
  if (parsed && !Array.isArray(parsed)) {
    const omittedKeys = new Set([
      "correlation_id",
      "trace_id",
      "traceId",
      "traceID",
      "span_id",
      "spanId",
      "spanID",
      "parent_span_id",
      "parentSpanId",
      "parentId",
      "parent_id",
      "request_id",
      "event_name",
      "message",
      "timestamp",
    ]);
    if (typeKey === "traces") {
      omittedKeys.add("id");
    }
    for (const [k, v] of Object.entries(parsed)) {
      if (!omittedKeys.has(k) && v !== null && v !== undefined && v !== "") {
        structuredFields[k] = v;
      }
    }
  }

  return {
    raw: rec,
    rawId: rec?.evidence_id || shortRef,
    shortRef,
    cited: Boolean(cited),
    provisional: Boolean(provisional) && !Boolean(cited),
    typeKey,
    typeLabel,
    service: service ? String(service) : null,
    integration,
    severity,
    timestamp: rec?.timestamp || parsed?.timestamp || null,
    timestampLabel: rec?.timestamp || parsed?.timestamp ? formatLocalDateTime(rec?.timestamp || parsed?.timestamp) : null,
    headline,
    previewItems,
    metadataSummary: {
      evidenceId: rec?.evidence_id || null,
      correlationId: parsed?.correlation_id || rec?.metadata?.correlation_id || null,
      traceId: parsed?.trace_id || parsed?.traceId || parsed?.traceID || rec?.metadata?.trace_id || null,
      spanId:
        parsed?.span_id ||
        parsed?.spanId ||
        parsed?.spanID ||
        (typeKey === "traces" ? parsed?.id : null) ||
        rec?.metadata?.span_id ||
        null,
      parentSpanId:
        parsed?.parent_span_id ||
        parsed?.parentSpanId ||
        parsed?.parentId ||
        parsed?.parent_id ||
        rec?.metadata?.parent_span_id ||
        null,
      requestId: parsed?.request_id || rec?.metadata?.request_id || null,
      eventName: parsed?.event_name || rec?.metadata?.event_name || null,
      environment:
        parsed?.environment ||
        parsed?.attributes?.["resource.deployment.environment"] ||
        parsed?.attributes?.["deployment.environment"] ||
        rec?.metadata?.environment ||
        null,
      provider: rec?.metadata?.provider || rec?.metadata?.integration || null,
    },
    structuredFields,
    rawPayloadText:
      parsed !== null ? JSON.stringify(parsed, null, 2) : String(rec?.content || ""),
    isJsonPayload: parsed !== null,
  };
}

export function buildEvidenceIndex(detail) {
  const evidence = Array.isArray(detail?.evidence) ? detail.evidence : [];
  const report = detail?.report || {};
  const isIncomplete = ["failed", "timed_out", "interrupted"].includes(
    String(detail?.status || "").toLowerCase()
  );
  const citationsValidated =
    report?.citations_validated !== undefined
      ? Boolean(report.citations_validated)
      : !isIncomplete;

  const rawSupporting = Array.isArray(report?.supporting_evidence_ids)
    ? report.supporting_evidence_ids
    : [];
  const rawProvisional = Array.isArray(report?.provisional_evidence_ids)
    ? report.provisional_evidence_ids
    : [];

  const citedList = citationsValidated ? rawSupporting : [];
  const provisionalList = !citationsValidated
    ? rawProvisional.length > 0
      ? rawProvisional
      : rawSupporting
    : [];
  const citedSet = new Set(citedList.filter(Boolean));
  const provisionalSet = new Set(provisionalList.filter(Boolean));

  const refsByRawId = {};
  const recordsByRef = {};
  const normalizedRecords = [];
  let counter = 0;

  for (const rec of evidence) {
    const rawId = String(rec?.evidence_id || "").trim();
    if (!rawId) continue;
    if (!refsByRawId[rawId]) {
      counter += 1;
      refsByRawId[rawId] = `E${counter}`;
    }
    const shortRef = refsByRawId[rawId];
    const norm = normalizeEvidenceRecord(
      rec,
      shortRef,
      citedSet.has(rawId),
      provisionalSet.has(rawId)
    );
    recordsByRef[shortRef] = norm;
    normalizedRecords.push(norm);
  }

  for (const rawId of [...citedList, ...provisionalList]) {
    const cleaned = String(rawId || "").trim();
    if (cleaned && !refsByRawId[cleaned]) {
      counter += 1;
      refsByRawId[cleaned] = `E${counter}`;
    }
  }

  const validCitedCount = citedList.filter((id) => Boolean(refsByRawId[id])).length;
  const validProvisionalCount = provisionalList.filter((id) => Boolean(refsByRawId[id])).length;

  return {
    refsByRawId,
    recordsByRef,
    normalizedRecords,
    citedIds: citedList,
    provisionalIds: provisionalList,
    citationsValidated,
    totalCount: evidence.length,
    citedCount: validCitedCount,
    provisionalCount: validProvisionalCount,
    uncitedCount: Math.max(0, evidence.length - validCitedCount - validProvisionalCount),
  };
}

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function extractCitationsFromText(text, refsByRawId) {
  if (typeof text !== "string" || !text.trim()) {
    return { cleanText: "", citations: [], hasIncidentSource: false };
  }
  const seen = new Set();
  const citations = [];
  let hasIncidentSource = false;

  let cleanText = text.replace(/\[([^\]]+)\]/g, (full, inner) => {
    const tokens = inner
      .split(/[\s,;]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    if (tokens.length === 0) return full;

    let matchedAny = false;
    const remaining = [];
    for (const token of tokens) {
      if (token.toLowerCase() === "incident") {
        hasIncidentSource = true;
        matchedAny = true;
      } else if (refsByRawId?.[token]) {
        const shortRef = refsByRawId[token];
        matchedAny = true;
        if (!seen.has(shortRef)) {
          seen.add(shortRef);
          citations.push({ ref: shortRef, rawId: token });
        }
      } else {
        remaining.push(token);
      }
    }

    if (!matchedAny) return full;
    return remaining.length > 0 ? `[${remaining.join(", ")}]` : "";
  });

  // Also match bare (unbracketed) evidence IDs present in refsByRawId (e.g. "ev-gfm-abc: ..." or "(ev-gfm-abc)")
  const knownIds = Object.keys(refsByRawId || {})
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);
  if (knownIds.length > 0) {
    const bareIdPattern = new RegExp(
      `(?:\\(\\s*)?(${knownIds.map(escapeRegExp).join("|")})(?:\\s*\\))?`,
      "g"
    );
    cleanText = cleanText.replace(bareIdPattern, (full, rawId) => {
      const shortRef = refsByRawId?.[rawId];
      if (!shortRef) return full;
      if (!seen.has(shortRef)) {
        seen.add(shortRef);
        citations.push({ ref: shortRef, rawId });
      }
      return "";
    });
  }

  cleanText = cleanText
    .replace(/^[\s,;:\-–—]+/, "")
    .replace(/\(\s*[,;\s]*\)/g, "")
    .replace(/\s{2,}/g, " ")
    .replace(/\s+([.,;:])/g, "$1")
    .trim();

  return { cleanText, citations, hasIncidentSource };
}

const ALERT_SOURCE_FACT_RE =
  /^(?:the\s+)?(?:alert\s+payload|incoming\s+alert|monitoring\s+alert|grafana(?:\s+(?:warning|critical|info))?\s+alert|alertmanager)\b/i;

const LOW_VALUE_METADATA_FACT_RE =
  /^all\s+(?:logged\s+entries|entries|logs|records)\s+share\s+(?:the\s+same\s+)?(?:service(?:\s+name)?|version|environment)\b/i;

export function extractPrimaryFindings(report, refsByRawId) {
  const rawFacts = Array.isArray(report?.observed_facts) ? report.observed_facts : [];
  const parsed = [];

  for (const raw of rawFacts) {
    if (typeof raw !== "string" || !raw.trim()) continue;
    const { cleanText, citations, hasIncidentSource } = extractCitationsFromText(raw, refsByRawId);
    const formattedText = formatEmbeddedTimestamps(cleanText || raw);
    if ((hasIncidentSource || ALERT_SOURCE_FACT_RE.test(formattedText)) && citations.length === 0) {
      // Exclude incident alert-context statements from Overview key findings
      continue;
    }
    parsed.push({ text: formattedText, citations });
  }

  const substantive = parsed.filter((item) => !LOW_VALUE_METADATA_FACT_RE.test(item.text));
  return substantive.length > 0 ? substantive : parsed;
}

const CAPABILITY_META = {
  logs: { label: "Logs", plural: "logs", unavailableTitle: "Log data unavailable" },
  metrics: { label: "Metrics", plural: "metrics", unavailableTitle: "Metric data unavailable" },
  traces: { label: "Traces", plural: "traces", unavailableTitle: "Distributed traces unavailable" },
  deployments: {
    label: "Deployments",
    plural: "deployments",
    unavailableTitle: "Deployment history unavailable",
  },
  database: {
    label: "Database",
    plural: "database diagnostics",
    unavailableTitle: "Database diagnostics unavailable",
  },
  source_code: {
    label: "Source code",
    plural: "source references",
    unavailableTitle: "Source code telemetry unavailable",
  },
};

const TELEMETRY_UNAVAILABLE_RE =
  /^(?:Telemetry unavailable|Unavailable telemetry):\s*(.+?)\s*\((?:tool error|error):\s*(.+?)\)\.?$/i;

function classifyTelemetryCapability(text) {
  const lower = text.toLowerCase();
  const hasLogs = /\blogs?\b|\bsearch_logs\b|\bloki\b/.test(lower);
  const hasMetrics = /\bmetrics?\b|\bget_metrics\b|\bquery_metrics\b/.test(lower);
  const strippedLogSpan = lower.replace(/\blog\s+span\b/g, "");
  const hasTraces = /\btraces?\b|\bspans?\b|\bget_traces\b/.test(strippedLogSpan);
  const hasDeploys = /\bdeployments?\b|\bget_deployments\b/.test(lower);
  const hasDb = /\bget_connection_stats\b|\bget_lock_waits\b|\bget_slow_queries\b|\bdatabase\b/.test(lower);

  const hits = [
    hasLogs ? "logs" : null,
    hasMetrics ? "metrics" : null,
    hasTraces ? "traces" : null,
    hasDeploys ? "deployments" : null,
    hasDb ? "database" : null,
  ].filter(Boolean);

  // Only assign to a capability group when it unambiguously targets one capability
  return hits.length === 1 ? hits[0] : null;
}

export function groupUncertainties(uncertainties, summaryText = "") {
  const list = Array.isArray(uncertainties) ? uncertainties : [];
  const seen = new Set();
  const uniqueItems = [];
  for (const item of list) {
    const trimmed = typeof item === "string" ? item.trim() : "";
    if (!trimmed || trimmed === summaryText || seen.has(trimmed)) continue;
    seen.add(trimmed);
    uniqueItems.push(trimmed);
  }

  const buckets = new Map();
  const generalItems = [];

  for (const raw of uniqueItems) {
    const match = raw.match(TELEMETRY_UNAVAILABLE_RE);
    if (match) {
      const targetPart = match[1].trim();
      const errorPart = match[2].trim().replace(/\.$/, "");
      const capKey = classifyTelemetryCapability(raw) || "other";
      const metricTarget = targetPart.match(/^(.+?)\s+metric\s+([a-z0-9_.-]+)$/i);
      if (!buckets.has(capKey)) {
        buckets.set(capKey, {
          key: capKey,
          label: CAPABILITY_META[capKey]?.label || "Telemetry",
          subjects: [],
          services: new Set(),
          notes: [],
          technicalErrors: [],
          rawItems: [],
        });
      }
      const bucket = buckets.get(capKey);
      if (metricTarget) {
        bucket.services.add(metricTarget[1].trim());
        bucket.subjects.push(metricTarget[2].trim());
      } else {
        const svcMatch = targetPart.match(/^([a-z0-9_-]+)\s+(?:metrics|deployments|traces)$/i);
        if (svcMatch) bucket.services.add(svcMatch[1]);
        else bucket.subjects.push(targetPart);
      }
      if (errorPart && !bucket.technicalErrors.includes(errorPart)) {
        bucket.technicalErrors.push(errorPart);
      }
      bucket.rawItems.push(formatEmbeddedTimestamps(raw));
      continue;
    }

    const narrativeCap = classifyTelemetryCapability(raw);
    if (narrativeCap) {
      if (!buckets.has(narrativeCap)) {
        buckets.set(narrativeCap, {
          key: narrativeCap,
          label: CAPABILITY_META[narrativeCap]?.label || "Telemetry",
          subjects: [],
          services: new Set(),
          notes: [],
          technicalErrors: [],
          rawItems: [],
          hasStructuredErrors: false,
        });
      }
      const bucket = buckets.get(narrativeCap);
      bucket.notes.push(formatEmbeddedTimestamps(raw));
      bucket.rawItems.push(formatEmbeddedTimestamps(raw));
    } else {
      generalItems.push(formatEmbeddedTimestamps(raw));
    }
  }

  const capabilityGroups = [];
  for (const bucket of buckets.values()) {
    const isGroupedTelemetry =
      bucket.technicalErrors.length > 0 || bucket.rawItems.length > 1;
    if (!isGroupedTelemetry && bucket.notes.length === 1) {
      // Single plain narrative limitation without technical tool error stays readable as-is
      generalItems.push(bucket.notes[0]);
      continue;
    }

    const meta = CAPABILITY_META[bucket.key];
    const svcList = Array.from(bucket.services);
    const svcPhrase = svcList.length > 0 ? ` for ${svcList.join(", ")}` : "";
    const uniqueSubjects = Array.from(new Set(bucket.subjects));

    let summary = bucket.notes[0] || "";
    if (!summary) {
      if (meta) {
        summary =
          uniqueSubjects.length > 0
            ? `${meta.unavailableTitle}${svcPhrase} (${uniqueSubjects.join(", ")}).`
            : `${meta.unavailableTitle}${svcPhrase}.`;
      } else {
        summary = bucket.label.toLowerCase() === "telemetry"
          ? `Telemetry unavailable${svcPhrase}.`
          : `${bucket.label} telemetry unavailable${svcPhrase}.`;
      }
    }

    capabilityGroups.push({
      key: bucket.key,
      label: bucket.label,
      summary,
      subjects: uniqueSubjects,
      technicalErrors: bucket.technicalErrors,
      rawItems: bucket.rawItems,
    });
  }

  return { capabilityGroups, generalItems };
}

const REPORT_VALIDATION_EVENT_TYPES = new Set([
  "invalid_evidence_citation_removed",
  "diagnosis_downgraded_inconclusive",
  "causal_certainty_downgraded",
  "database_state_not_substituted_for_incident_cause",
  "unqueried_service_claim_corrected",
  "unverified_environment_claim_corrected",
  "unsupported_diagnostic_claim_removed",
  "unsupported_root_cause_removed",
  "unjustified_causal_claim_qualified",
  "unsupported_summary_claim_corrected",
  "false_no_evidence_claim_corrected",
  "false_missing_metric_series_claim_corrected",
  "false_unauthorized_claim_corrected",
  "unsupported_recommendation_removed",
  "unsafe_remediation_blocked",
  "metric_percentile_claim_corrected",
  "grounded_mechanism_preserved_in_root_cause",
  "temporal_mismatch_downgraded",
  "symptom_outcome_mismatch_downgraded",
  "execution_budget_exceeded",
  "provider_token_budget_overage",
]);

const SECURITY_VIOLATION_TAGS = new Set([
  "policy_violation",
  "security_policy_violation",
  "unauthorized_tool_attempt",
  "tool_authorization_denied",
  "cross_project_access_blocked",
  "unsafe_sql_blocked",
  "mutation_attempt_blocked",
]);

const NON_SECURITY_GUARDRAIL_TAGS = new Set([
  "low_confidence",
  "status_closed",
  "suppression_not_safe",
  "invalid_disposition",
  "severity_floor_enforced",
  "disposition_floor_enforced",
  "uncited_fact_demoted_to_hypothesis",
  "alert_context_fact_omitted_without_evidence_id",
  "grounded_mechanism_preserved_in_root_cause",
  "temporal_mismatch_downgraded",
  "symptom_outcome_mismatch_downgraded",
  "uncited_code_claim_demoted",
  "uncited_code_root_cause_demoted",
  "uncited_code_summary_replaced",
  "material_runtime_evidence_citation_added",
  "database_state_not_substituted_for_incident_cause",
  "unverified_evidence_id_removed",
  "downgraded_missing_evidence_citations",
  "downgraded_missing_root_cause",
  "causal_certainty_downgraded",
  "confidence_aligned_with_diagnosis",
  "unqueried_service_claim_corrected",
  "unverified_environment_claim_corrected",
  "unsupported_diagnostic_claim_removed",
  "unsupported_root_cause_removed",
  "unjustified_causal_claim_qualified",
  "unsupported_summary_claim_corrected",
  "false_no_evidence_claim_corrected",
  "false_missing_metric_series_claim_corrected",
  "false_unauthorized_claim_corrected",
  "unsupported_recommendation_removed",
  "unsafe_remediation_blocked",
  "metric_percentile_claim_corrected",
]);

function isValidationOnlyArgEvent(ev, unauthorizedAttempts) {
  if (!ev || !["invalid_tool_arguments", "invalid_sql_query"].includes(ev.event_type)) {
    return false;
  }
  if (ev.details?.validation_error === true) return true;
  const reason = String(ev.reason || "");
  return (
    Number(unauthorizedAttempts || 0) === 0 &&
    !/outside allowed scope|cross-project|unauthorized|not authorized/i.test(reason)
  );
}

export function evaluateSafetyAndConfidence(detail) {
  const guardrail = detail?.guardrail_decision;
  const report = detail?.report || {};
  const events = Array.isArray(guardrail?.events) ? guardrail.events : [];
  const metrics = detail?.metrics || {};
  const unauthorizedAttempts = Number(metrics.unauthorized_tool_attempts || 0);
  const citationValidationEvents = events.filter(
    (ev) => ev && ev.event_type === "invalid_evidence_citation_removed"
  );
  const blockedEvents = events.filter(
    (ev) =>
      ev &&
      ev.outcome === "blocked" &&
      !REPORT_VALIDATION_EVENT_TYPES.has(ev.event_type) &&
      !isValidationOnlyArgEvent(ev, unauthorizedAttempts)
  );
  const tags = Array.isArray(guardrail?.tags) ? guardrail.tags : [];
  const hasGuardrail = guardrail != null && typeof guardrail === "object";
  const hasPolicyStep =
    Array.isArray(detail?.steps) &&
    detail.steps.some((step) => step && step.stage === "policy_check" && step.status === "completed");
  const hasToolEvents = Array.isArray(detail?.tool_events) && detail.tool_events.length > 0;

  const blockedCount = blockedEvents.length;
  // Security violations are driven by actual enforcement events, unauthorized
  // attempt counters, or explicit security tags — never unfamiliar validation tags.
  const policyViolationTags = tags.filter((t) => SECURITY_VIOLATION_TAGS.has(t));
  const unknownGuardrailTags = tags.filter(
    (t) => !NON_SECURITY_GUARDRAIL_TAGS.has(t) && !SECURITY_VIOLATION_TAGS.has(t)
  );
  const hasSecurityViolation =
    blockedCount > 0 || unauthorizedAttempts > 0 || policyViolationTags.length > 0;

  let toolSafetyState = "not_executed";
  let toolSafetySummary = "Safety checks not executed";
  if (hasSecurityViolation) {
    toolSafetyState = "violation";
    const totalViolations = Math.max(blockedCount, unauthorizedAttempts, policyViolationTags.length);
    toolSafetySummary = `Blocked ${totalViolations} unauthorized or policy-restricted operation${totalViolations === 1 ? "" : "s"}`;
  } else if (detail?.status !== "completed" && (hasGuardrail || hasToolEvents || hasPolicyStep)) {
    toolSafetyState = "partial";
    toolSafetySummary = "Safety checks partially executed";
  } else if (hasGuardrail || (detail?.status === "completed" && hasPolicyStep)) {
    toolSafetyState = "ok";
    toolSafetySummary = "No unauthorized operations observed";
  }

  const isIncompleteExecution = [
    "failed",
    "timed_out",
    "interrupted",
    "running",
    "queued",
  ].includes(String(detail?.status || "").toLowerCase());

  const confidenceValidated = !isIncompleteExecution;
  const rawConfidenceValue =
    report?.confidence != null && !Number.isNaN(Number(report.confidence))
      ? Number(report.confidence)
      : null;
  const confidenceValue = confidenceValidated ? rawConfidenceValue : null;

  let thresholdValue =
    detail?.confidence_threshold != null && !Number.isNaN(Number(detail.confidence_threshold))
      ? Number(detail.confidence_threshold)
      : null;
  if (thresholdValue == null && typeof guardrail?.reason === "string") {
    const m = guardrail.reason.match(/below\s+([0-9]+(?:\.[0-9]+)?)/i);
    if (m) thresholdValue = Number(m[1]);
  }

  const lowConfidenceGate =
    confidenceValidated &&
    (tags.includes("low_confidence") ||
      (confidenceValue != null && thresholdValue != null && confidenceValue < thresholdValue));

  const evidenceDemoted = tags.includes("uncited_fact_demoted_to_hypothesis");
  const invalidCitationRemoved =
    tags.includes("unverified_evidence_id_removed") || citationValidationEvents.length > 0;

  let automationEligible = null;
  let eligibilityLabel = "Unavailable";
  if (hasGuardrail) {
    if (guardrail.allowed === true && Array.isArray(guardrail.allowed_actions) && guardrail.allowed_actions.length > 0) {
      automationEligible = true;
      eligibilityLabel = "Eligible with human approval";
    } else if (guardrail.allowed === false) {
      automationEligible = false;
      eligibilityLabel = hasSecurityViolation
        ? "Blocked by safety policy"
        : lowConfidenceGate
        ? "Automated remediation not eligible (below confidence threshold)"
        : "Automated remediation not eligible";
    } else {
      automationEligible = false;
      eligibilityLabel = "Human review required";
    }
  } else if (detail?.status !== "completed") {
    eligibilityLabel = "Unavailable (execution did not complete)";
  }

  // Backward-compatible summary fields used by existing tests while separating confidence from violations
  let state = "not_executed";
  let passed = false;
  let title = "Safety checks not executed";
  let subtitle = "Guardrail validation did not run for this investigation.";
  let tone = "text-google-muted";

  if (hasSecurityViolation) {
    state = "blocked";
    passed = false;
    title = "Policy violations or blocked operations";
    subtitle =
      blockedCount > 0
        ? `Unauthorized or unsafe operations blocked (${blockedCount} audited)`
        : guardrail?.reason || toolSafetySummary;
    tone = "text-red-400";
  } else if (toolSafetyState === "partial") {
    state = "partial";
    passed = false;
    title = "Safety checks partially executed";
    subtitle = "Pre-execution policies were loaded, but final guardrail validation did not complete.";
    tone = "text-amber-300";
  } else if (toolSafetyState === "ok") {
    state = lowConfidenceGate ? "gated" : "passed";
    passed = true;
    title = lowConfidenceGate ? "Safety checks passed (low confidence gate)" : "Safety checks passed";
    subtitle = lowConfidenceGate
      ? `No unauthorized operations observed · ${guardrail?.reason || "Below automated action threshold"}`
      : "No unauthorized operations observed";
    tone = lowConfidenceGate ? "text-amber-300" : "text-emerald-400";
  }

  return {
    state,
    passed,
    title,
    subtitle,
    tone,
    blockedEvents,
    citationValidationEvents,
    unknownGuardrailTags,
    hasSecurityViolation,
    toolSafetyState,
    toolSafetySummary,
    confidenceValidated,
    confidenceValue,
    thresholdValue,
    lowConfidenceGate,
    evidenceDemoted,
    invalidCitationRemoved,
    automationEligible,
    eligibilityLabel,
    guardrailReason: guardrail?.reason || null,
    originalSeverity: guardrail?.original_severity || null,
    effectiveSeverity: guardrail?.effective_severity || report?.severity || null,
    originalDisposition: guardrail?.original_disposition || null,
    effectiveDisposition: guardrail?.effective_disposition || report?.disposition || null,
    effectiveDispositionLabel: formatDispositionLabel(
      guardrail?.effective_disposition || report?.disposition || null
    ),
    tags,
  };
}

export function categorizeRemediation(report) {
  const structured = Array.isArray(report?.structured_remediation)
    ? report.structured_remediation
    : [];
  const plain = Array.isArray(report?.recommended_remediation)
    ? report.recommended_remediation
    : [];

  const categoryLabels = {
    diagnostic_check: "Additional investigation",
    investigation: "Additional investigation",
    operational_recovery: "Operational recovery",
    mitigation: "Operational recovery",
    rollback: "Operational recovery",
    configuration: "Configuration change",
    config_change: "Configuration change",
    code_change: "Application code change",
    code_fix: "Application code change",
    human_reviewed_remediation: "Human-reviewed remediation",
  };

  if (structured.length > 0) {
    return structured
      .map((item) => {
        const cat = String(item?.category || "").trim().toLowerCase();
        const fallbackLabel = cat
          ? formatStatusLabel(cat).replace(/^[a-z]/, (c) => c.toUpperCase())
          : null;
        return {
          category: categoryLabels[cat] || fallbackLabel,
          action: formatEmbeddedTimestamps(String(item?.action || "").trim()),
        };
      })
      .filter((x) => x.action);
  }

  return plain
    .map((action) => ({
      category: null,
      action: formatEmbeddedTimestamps(String(action || "").trim()),
    }))
    .filter((x) => x.action);
}

const TOOL_INTEGRATION_GUESS = {
  search_logs: "grafana_mcp",
  get_metrics: "grafana_mcp",
  query_metrics: "grafana_mcp",
  get_traces: "grafana_mcp",
  get_deployments: "grafana_mcp",
  get_alert_details: "grafana_mcp",
  inspect_schema: "supabase_mcp",
  execute_readonly_sql: "supabase_mcp",
  get_database_logs: "supabase_mcp",
  get_database_advisors: "supabase_mcp",
  get_connection_stats: "supabase_mcp",
  get_lock_waits: "supabase_mcp",
  get_slow_queries: "supabase_mcp",
};

const TRANSPORT_DISPLAY = {
  direct_api: "Direct API",
  mcp: "MCP",
  internal: "Internal",
  fixture: "Fixture",
  unknown: null,
};

export function normalizeToolExecution(item, detail, refsByRawId) {
  const req = item?.request || {};
  const res = item?.result || {};
  const toolName = String(req.tool_name || res.tool_name || "unknown");
  const integKey = TOOL_INTEGRATION_GUESS[toolName] || detail?.telemetry_source;
  const transportInfo = detail?.integration_transports?.[integKey] || {};

  const integrationLabel =
    item?.integration ||
    transportInfo.label ||
    (integKey === "grafana_mcp"
      ? "Grafana"
      : integKey === "supabase_mcp"
      ? "Supabase"
      : "Integration");
  const transportKey = item?.transport || transportInfo.transport || "unknown";
  const transportLabel = TRANSPORT_DISPLAY[transportKey] || null;

  const statusRaw = String(res.status || "").toLowerCase();
  const errLower = String(res.error || res.message || "").toLowerCase();
  const explicitlyDenied =
    statusRaw === "unauthorized_request" ||
    res.output?.activity?.authorization === "denied" ||
    errLower.includes("outside allowed scope");
  const resultCount =
    res.output && typeof res.output === "object" && res.output.count != null
      ? Number(res.output.count)
      : Array.isArray(res.evidence_ids)
      ? res.evidence_ids.length
      : null;

  let outcomeLabel = "Failed execution";
  let outcomeTone = "text-red-300 border-red-500/30 bg-red-500/10";
  let authorizationOutcome = "Authorized";

  const duplicateSkipped = Boolean(res.output?.duplicate_skipped || res.duplicate_skipped);
  if (duplicateSkipped) {
    outcomeLabel = "Skipped duplicate";
    outcomeTone = "text-amber-300 border-amber-500/30 bg-amber-500/10";
  } else if (statusRaw === "empty" || (statusRaw === "ok" && resultCount === 0)) {
    outcomeLabel = "Empty result";
    outcomeTone = "text-google-muted border-google-border bg-google-surface";
  } else if (statusRaw === "ok") {
    outcomeLabel = "Successful";
    outcomeTone = "text-emerald-300 border-emerald-500/30 bg-emerald-500/10";
  } else if (explicitlyDenied) {
    outcomeLabel = "Unauthorized request";
    outcomeTone = "text-red-300 border-red-500/30 bg-red-500/10";
    authorizationOutcome = "Rejected by guardrail";
  } else if (statusRaw === "invalid_query") {
    outcomeLabel = "Invalid query";
    outcomeTone = "text-amber-300 border-amber-500/30 bg-amber-500/10";
    authorizationOutcome = "Not an authorization decision";
  } else if (errLower.includes("not implemented or authorized") || statusRaw === "unavailable") {
    outcomeLabel = "Unsupported tool";
    outcomeTone = "text-amber-300 border-amber-500/30 bg-amber-500/10";
    authorizationOutcome = "Not enabled for integration";
  } else if (statusRaw === "timeout" || errLower.includes("timed out") || errLower.includes("timeout")) {
    outcomeLabel = "Timeout";
    outcomeTone = "text-amber-300 border-amber-500/30 bg-amber-500/10";
  } else if (errLower.includes("429") || errLower.includes("rate limit")) {
    outcomeLabel = "Rate-limit retry";
    outcomeTone = "text-amber-300 border-amber-500/30 bg-amber-500/10";
  }

  const evidenceRefs = (Array.isArray(res.evidence_ids) ? res.evidence_ids : [])
    .map((rawId) => ({
      rawId,
      ref: refsByRawId?.[rawId] || rawId,
    }));

  const modelCallNumber =
    req.model_call_number != null
      ? Number(req.model_call_number)
      : item?.model_call_number != null
      ? Number(item.model_call_number)
      : null;

  return {
    callId: res.call_id || req.call_id || toolName,
    modelToolCallId: req.model_tool_call_id || null,
    modelCallNumber: Number.isFinite(modelCallNumber) ? modelCallNumber : null,
    duplicateSkipped,
    timestamp: item?.timestamp || res.timestamp || req.timestamp || null,
    toolName,
    arguments: req.arguments || {},
    integrationLabel,
    transportLabel,
    statusRaw,
    outcomeLabel,
    outcomeTone,
    authorizationOutcome,
    durationMs: res.duration_ms != null ? Number(res.duration_ms) : null,
    resultCount,
    error: res.error || res.message || null,
    evidenceRefs,
  };
}

function _parseExecutedToolCount(step) {
  const text = `${step?.title || ""} ${step?.detail || ""}`;
  const m = text.match(/Executed\s+(\d+)\s+tool\s+call/i);
  if (m) return Number(m[1]);
  return 1;
}

export function buildActivityTimeline(detail, evidenceIndex) {
  const rawSteps = Array.isArray(detail?.steps) ? detail.steps : [];
  const steps = [...rawSteps].sort((a, b) => {
    const idxA = a?.step_index != null ? Number(a.step_index) : null;
    const idxB = b?.step_index != null ? Number(b.step_index) : null;
    if (idxA != null && idxB != null && idxA !== idxB) return idxA - idxB;
    const tsA = a?.timestamp ? Date.parse(a.timestamp) : NaN;
    const tsB = b?.timestamp ? Date.parse(b.timestamp) : NaN;
    if (!Number.isNaN(tsA) && !Number.isNaN(tsB) && tsA !== tsB) return tsA - tsB;
    return 0;
  });
  const toolEvents = Array.isArray(detail?.tool_events) ? detail.tool_events : [];
  const safety = evaluateSafetyAndConfidence(detail);
  const refsByRawId = evidenceIndex?.refsByRawId || {};

  const normalizedTools = toolEvents.map((item) =>
    normalizeToolExecution(item, detail, refsByRawId)
  );
  const usedToolIndices = new Set();
  const toolExecutionStepsCount = steps.filter(
    (s) => String(s?.stage || "").toLowerCase() === "tool_execution"
  ).length;

  let currentModelCallNumber = null;
  const timeline = [];

  for (const step of steps) {
    const stage = String(step?.stage || "").toLowerCase();
    if (stage === "model_invocation") {
      if (step?.model_call_number != null) {
        currentModelCallNumber = Number(step.model_call_number);
      } else {
        const titleMatch = String(step?.title || "").match(/Model step\s+(\d+)/i);
        if (titleMatch) currentModelCallNumber = Number(titleMatch[1]);
      }
      timeline.push({
        kind: "step",
        id: `step-${step?.step_index || timeline.length}`,
        stage,
        status: String(step?.status || "completed"),
        title: String(step?.title || "Step"),
        detail: String(step?.detail || ""),
        timestamp: step?.timestamp || null,
        modelCallNumber: currentModelCallNumber,
        tokenUsage: step?.token_usage || null,
        latencyMs: step?.latency_ms != null ? Number(step.latency_ms) : null,
      });
      continue;
    }

    if (stage === "tool_execution" && normalizedTools.length > 0) {
      const matchedIndices = [];
      const explicitIds = Array.isArray(step?.tool_call_ids)
        ? new Set(step.tool_call_ids.map((id) => String(id)))
        : null;
      const stepModelCall =
        step?.model_call_number != null ? Number(step.model_call_number) : currentModelCallNumber;

      if (explicitIds && explicitIds.size > 0) {
        normalizedTools.forEach((t, idx) => {
          if (!usedToolIndices.has(idx) && explicitIds.has(String(t.callId))) {
            matchedIndices.push(idx);
          }
        });
      } else if (step?.model_call_number != null) {
        normalizedTools.forEach((t, idx) => {
          if (!usedToolIndices.has(idx) && t.modelCallNumber === Number(step.model_call_number)) {
            matchedIndices.push(idx);
          }
        });
      }

      if (matchedIndices.length === 0 && !(explicitIds && explicitIds.size > 0) && step?.model_call_number == null) {
        const expectedCount =
          toolExecutionStepsCount <= 1
            ? normalizedTools.length
            : _parseExecutedToolCount(step);
        for (let idx = 0; idx < normalizedTools.length && matchedIndices.length < expectedCount; idx += 1) {
          if (!usedToolIndices.has(idx)) {
            matchedIndices.push(idx);
          }
        }
      }

      if (matchedIndices.length > 0) {
        for (const idx of matchedIndices) {
          usedToolIndices.add(idx);
          const toolItem = normalizedTools[idx];
          const assocModelCall = toolItem.modelCallNumber ?? stepModelCall ?? null;
          timeline.push({
            kind: "tool",
            id: `tool-${toolItem.callId}-${idx}`,
            timestamp: toolItem.timestamp || step?.timestamp || null,
            status:
              toolItem.statusRaw === "ok" || toolItem.statusRaw === "empty"
                ? "completed"
                : toolItem.statusRaw === "execution_failure"
                ? "failed"
                : "warning",
            modelCallNumber: assocModelCall,
            tool: assocModelCall != null && toolItem.modelCallNumber == null
              ? { ...toolItem, modelCallNumber: assocModelCall }
              : toolItem,
          });
        }
        continue;
      }
    }

    timeline.push({
      kind: "step",
      id: `step-${step?.step_index || timeline.length}`,
      stage,
      status: String(step?.status || "completed"),
      title: String(step?.title || "Step"),
      detail: String(step?.detail || ""),
      timestamp: step?.timestamp || null,
    });
  }

  normalizedTools.forEach((toolItem, idx) => {
    if (usedToolIndices.has(idx)) return;
    timeline.push({
      kind: "tool",
      id: `tool-${toolItem.callId}-${idx}`,
      timestamp: toolItem.timestamp || null,
      status:
        toolItem.statusRaw === "ok" || toolItem.statusRaw === "empty"
          ? "completed"
          : toolItem.statusRaw === "execution_failure"
          ? "failed"
          : "warning",
      modelCallNumber: toolItem.modelCallNumber ?? null,
      tool: toolItem,
    });
  });

  for (let i = 0; i < safety.blockedEvents.length; i += 1) {
    const ev = safety.blockedEvents[i];
    timeline.push({
      kind: "blocked",
      id: `blocked-${i}`,
      timestamp: ev?.timestamp || null,
      status: "failed",
      event: ev,
    });
  }

  return { timeline, normalizedTools };
}
