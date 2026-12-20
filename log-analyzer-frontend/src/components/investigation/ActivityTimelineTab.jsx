import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  ExternalLink,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { formatLocalDateTime } from "../../utils/dateTime";
import {
  buildActivityTimeline,
  evaluateSafetyAndConfidence,
  formatDispositionLabel,
  formatDuration,
  formatStatusLabel,
  resolveDiagnosisPresentation,
} from "../../utils/investigationPresentation";

function StepStatusIcon({ status }) {
  if (status === "completed" || status === "ok") {
    return <CheckCircle2 size={14} className="text-emerald-400 shrink-0" />;
  }
  if (status === "failed") {
    return <XCircle size={14} className="text-red-400 shrink-0" />;
  }
  if (status === "warning" || status === "timed_out" || status === "interrupted") {
    return <AlertTriangle size={14} className="text-amber-300 shrink-0" />;
  }
  return <Clock size={14} className="text-sky-300 shrink-0" />;
}

function ActivityTimelineTab({ detail, evidenceIndex, safety: passedSafety, onSelectEvidenceRef }) {
  const [expandedTools, setExpandedTools] = useState({});
  const [showTechnicalDetails, setShowTechnicalDetails] = useState(false);
  const metrics = detail?.metrics || {};
  const budgets = detail?.execution_budgets || {};
  const safety = passedSafety || evaluateSafetyAndConfidence(detail);
  const { timeline } = buildActivityTimeline(detail, evidenceIndex);

  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail?.status);
  const diagnosisDisplay = resolveDiagnosisPresentation(detail);
  const isSupported = diagnosisDisplay.effectiveStatus === "supported";
  const modelCallsUsed = metrics.model_calls ?? 0;
  const toolCallsUsed =
    metrics.tool_calls != null
      ? metrics.tool_calls
      : (detail?.tool_events || []).length;
  const dispositionLabel =
    safety.effectiveDispositionLabel || formatDispositionLabel(safety.effectiveDisposition);

  let validationMessage = "No retrieved records to validate";
  let validationTone = "text-neutral-400";
  if (isFailedRun) {
    validationMessage = "Validation incomplete (execution did not finish)";
    validationTone = "text-amber-300";
  } else if (safety.invalidCitationRemoved) {
    validationMessage = "Invalid or unverified evidence citations removed during validation";
    validationTone = "text-amber-300";
  } else if (safety.evidenceDemoted) {
    validationMessage = "Uncited claims demoted; citations do not confirm cause";
    validationTone = "text-amber-300";
  } else if (isSupported) {
    validationMessage = "Supported explanation backed by cited evidence";
    validationTone = "text-emerald-300";
  } else if (evidenceIndex.totalCount > 0) {
    validationMessage =
      evidenceIndex.citedCount > 0
        ? "Citations checked; coverage alone does not prove correctness"
        : "No retrieved records cited; root cause unconfirmed";
    validationTone = "text-neutral-400";
  }

  const toggleTool = (id) => {
    setExpandedTools((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="space-y-4 min-w-0">
      {/* Execution summary */}
      <dl className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-google-border rounded-xl border border-google-border bg-black/50 text-xs">
        <div className="px-3.5 py-2.5">
          <dt className="text-[11px] text-neutral-400">Total duration</dt>
          <dd className="mt-0.5 font-mono font-semibold text-white">
            {formatDuration(metrics.latency_ms)}
          </dd>
        </div>
        <div className="px-3.5 py-2.5">
          <dt className="text-[11px] text-neutral-400">Model calls</dt>
          <dd className="mt-0.5 font-mono font-semibold text-white">
            {String(modelCallsUsed)}
          </dd>
        </div>
        <div className="px-3.5 py-2.5">
          <dt className="text-[11px] text-neutral-400">Tool calls</dt>
          <dd className="mt-0.5 font-mono font-semibold text-white">
            {String(toolCallsUsed)}
          </dd>
        </div>
        <div className="px-3.5 py-2.5">
          <dt className="text-[11px] text-neutral-400">Evidence collected</dt>
          <dd className="mt-0.5 font-mono font-semibold text-white">
            {evidenceIndex.totalCount} records
          </dd>
        </div>
      </dl>

      {/* Unified chronological timeline */}
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-google-muted">
            Execution timeline
          </h2>
          <span className="text-[11px] text-google-muted capitalize">
            Status: {formatStatusLabel(detail?.status)}
          </span>
        </div>

        {timeline.length === 0 ? (
          <p className="rounded-xl border border-google-border bg-black/40 p-4 text-xs text-google-muted">
            No execution timeline events recorded.
          </p>
        ) : (
          <div className="rounded-xl border border-google-border bg-black/50 divide-y divide-google-border/80">
            {timeline.map((entry) => {
              if (entry.kind === "tool") {
                const tool = entry.tool;
                const expanded = Boolean(expandedTools[entry.id]);
                const shownRefs = tool.evidenceRefs.slice(0, 8);
                const extraRefsCount = Math.max(0, tool.evidenceRefs.length - shownRefs.length);

                return (
                  <div key={entry.id} className="text-xs">
                    <button
                      type="button"
                      onClick={() => toggleTool(entry.id)}
                      aria-expanded={expanded}
                      className="w-full px-4 py-3 text-left hover:bg-google-hover/60 transition-colors"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-start gap-2.5 min-w-0">
                          <span className="mt-0.5">
                            <StepStatusIcon status={entry.status} />
                          </span>
                          <div className="space-y-1 min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono font-semibold text-white">
                                {tool.toolName}
                              </span>
                              {tool.modelCallNumber != null && (
                                <span className="rounded border border-google-border bg-black/50 px-1.5 py-0.2 text-[10px] font-mono text-neutral-300">
                                  Model step {tool.modelCallNumber}
                                </span>
                              )}
                              <span
                                className={`rounded-full border px-2 py-0.2 text-[10px] font-medium ${tool.outcomeTone}`}
                              >
                                {tool.outcomeLabel}
                              </span>
                            </div>
                            <div className="text-[11px] text-google-muted flex flex-wrap items-center gap-x-2 gap-y-0.5">
                              <span>
                                {tool.integrationLabel}
                                {tool.transportLabel ? ` · ${tool.transportLabel}` : ""}
                              </span>
                              {tool.arguments?.service && (
                                <>
                                  <span>·</span>
                                  <span>Service: {tool.arguments.service}</span>
                                </>
                              )}
                              {tool.resultCount != null && (
                                <>
                                  <span>·</span>
                                  <span>Retrieved {tool.resultCount} records</span>
                                </>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="flex items-center gap-2 shrink-0 text-[11px] text-google-muted">
                          {tool.durationMs != null && (
                            <span className="font-mono">{formatDuration(tool.durationMs)}</span>
                          )}
                          {expanded ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        </div>
                      </div>
                    </button>

                    {expanded && (
                      <div className="border-t border-google-border/70 bg-google-surface/50 px-4 py-3 space-y-2.5 text-[11px]">
                        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                          <div>
                            <dt className="text-[10px] uppercase tracking-wide text-google-muted">
                              Integration / Transport
                            </dt>
                            <dd className="mt-0.5 text-neutral-200">
                              {tool.integrationLabel}
                              {tool.transportLabel ? ` · ${tool.transportLabel}` : ""}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-[10px] uppercase tracking-wide text-google-muted">
                              Authorization
                            </dt>
                            <dd className="mt-0.5 text-neutral-200">
                              {tool.authorizationOutcome}
                            </dd>
                          </div>
                          <div>
                            <dt className="text-[10px] uppercase tracking-wide text-google-muted">
                              Duration / Results
                            </dt>
                            <dd className="mt-0.5 font-mono text-neutral-200">
                              {tool.durationMs != null ? formatDuration(tool.durationMs) : "—"} ·{" "}
                              {tool.resultCount != null ? `${tool.resultCount} records` : "—"}
                            </dd>
                          </div>
                          {entry.timestamp && (
                            <div>
                              <dt className="text-[10px] uppercase tracking-wide text-google-muted">
                                Timestamp
                              </dt>
                              <dd className="mt-0.5 font-mono text-neutral-200">
                                {formatLocalDateTime(entry.timestamp)}
                              </dd>
                            </div>
                          )}
                        </dl>

                        {Object.keys(tool.arguments || {}).length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[10px] uppercase tracking-wide text-google-muted">
                              Sanitized input arguments
                            </div>
                            <pre className="overflow-x-auto rounded border border-google-border bg-black px-2.5 py-2 font-mono text-[11px] text-neutral-200">
                              {JSON.stringify(tool.arguments, null, 2)}
                            </pre>
                          </div>
                        )}

                        {tool.error && (
                          <div className="rounded border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-amber-200 break-words">
                            {tool.error}
                          </div>
                        )}

                        {tool.evidenceRefs.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                            <span className="text-google-muted">Evidence:</span>
                            {shownRefs.map((refObj) => (
                              <button
                                key={refObj.rawId}
                                type="button"
                                onClick={() => onSelectEvidenceRef(refObj.ref)}
                                className="rounded border border-google-border bg-black/60 px-1.5 py-0.5 font-mono text-[10px] text-neutral-200 hover:border-neutral-500 hover:text-white"
                              >
                                {refObj.ref}
                              </button>
                            ))}
                            {extraRefsCount > 0 && (
                              <span className="text-google-muted">+{extraRefsCount} more</span>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              }

              if (entry.kind === "blocked") {
                const ev = entry.event || {};
                return (
                  <div key={entry.id} className="px-4 py-3 flex items-start gap-2.5 text-xs">
                    <ShieldAlert size={14} className="text-red-400 mt-0.5 shrink-0" />
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-white">
                          Unauthorized tool request
                        </span>
                        <span className="rounded-full border border-red-500/30 bg-red-500/10 px-2 py-0.2 text-[10px] font-medium text-red-300">
                          Blocked
                        </span>
                      </div>
                      {ev.requested_operation && (
                        <div className="text-[11px] text-google-muted">
                          Requested: <span className="font-mono text-white">{ev.requested_operation}</span>
                          {ev.provider ? ` · ${ev.provider}` : ""}
                        </div>
                      )}
                      {ev.reason && (
                        <p className="text-[11px] text-neutral-300 break-words">{ev.reason}</p>
                      )}
                    </div>
                  </div>
                );
              }

              return (
                <div key={entry.id} className="px-4 py-2.5 flex items-start justify-between gap-3 text-xs">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <span className="mt-0.5">
                      <StepStatusIcon status={entry.status} />
                    </span>
                    <div className="space-y-0.5 min-w-0">
                      <div className="font-medium text-white">{entry.title}</div>
                      {entry.detail && (
                        <p className="text-[11px] text-google-muted break-words [overflow-wrap:anywhere]">
                          {entry.detail}
                        </p>
                      )}
                    </div>
                  </div>
                  {entry.timestamp && (
                    <span className="hidden sm:inline shrink-0 font-mono text-[11px] text-google-muted">
                      {formatLocalDateTime(entry.timestamp)}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Expandable Technical Details & Validation */}
      <section className="rounded-lg border border-google-border bg-black/35">
        <button
          type="button"
          onClick={() => setShowTechnicalDetails((prev) => !prev)}
          aria-expanded={showTechnicalDetails}
          className="w-full flex items-center justify-between gap-3 px-3.5 py-2.5 text-left hover:bg-google-hover/40 transition-colors rounded-lg"
        >
          <div className="flex items-center gap-2 text-xs font-medium text-neutral-300">
            {showTechnicalDetails ? (
              <ChevronDown size={14} className="text-neutral-400 shrink-0" />
            ) : (
              <ChevronRight size={14} className="text-neutral-400 shrink-0" />
            )}
            <span>Technical details &amp; validation</span>
          </div>
          <span className="text-[11px] text-neutral-400">
            {showTechnicalDetails ? "Hide" : "Model, budgets, confidence, safety, and IDs"}
          </span>
        </button>

        {showTechnicalDetails && (
          <div className="border-t border-google-border/80 px-3.5 py-3 space-y-3">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
              <div className="rounded-lg border border-google-border bg-black/50 px-3 py-2.5 space-y-1">
                <div className="flex items-center gap-1.5 text-[11px] text-neutral-400">
                  {safety.hasSecurityViolation ? (
                    <ShieldAlert size={13} className="text-red-400 shrink-0" />
                  ) : safety.toolSafetyState === "ok" ? (
                    <ShieldCheck size={13} className="text-emerald-400 shrink-0" />
                  ) : (
                    <AlertTriangle size={13} className="text-amber-300 shrink-0" />
                  )}
                  <span>Tool &amp; execution safety</span>
                </div>
                <div
                  className={`font-medium ${
                    safety.hasSecurityViolation
                      ? "text-red-300"
                      : safety.toolSafetyState === "ok"
                      ? "text-emerald-300"
                      : safety.toolSafetyState === "partial"
                      ? "text-amber-200"
                      : "text-neutral-400"
                  }`}
                >
                  {safety.toolSafetySummary}
                </div>
              </div>

              <div className="rounded-lg border border-google-border bg-black/50 px-3 py-2.5 space-y-1">
                <div className="flex items-center gap-1.5 text-[11px] text-neutral-400">
                  <CheckCircle2 size={13} className="text-neutral-400 shrink-0" />
                  <span>Citation coverage</span>
                </div>
                <div className="font-medium text-neutral-100">
                  {evidenceIndex.totalCount > 0
                    ? `${evidenceIndex.citedCount} of ${evidenceIndex.totalCount} records cited`
                    : "No evidence collected"}
                </div>
                <div className={`text-[11px] leading-snug ${validationTone}`}>
                  {validationMessage}
                </div>
              </div>

              <div className="rounded-lg border border-google-border bg-black/50 px-3 py-2.5 space-y-1">
                <div className="text-[11px] text-neutral-400">Diagnostic confidence</div>
                {isFailedRun || !safety.confidenceValidated ? (
                  <>
                    <div className="font-medium text-amber-300">
                      Unvalidated ({formatStatusLabel(detail?.status || "incomplete")})
                    </div>
                    <div className="text-[11px] text-neutral-400">
                      No validated diagnostic confidence after early termination
                    </div>
                  </>
                ) : (
                  <>
                    <div className="font-medium font-mono text-neutral-100">
                      {safety.confidenceValue != null ? safety.confidenceValue.toFixed(2) : "Unavailable"}
                      {safety.thresholdValue != null ? ` / ${safety.thresholdValue.toFixed(2)} min` : ""}
                    </div>
                    {safety.lowConfidenceGate && (
                      <div className="text-[11px] text-amber-300">Below automated action threshold</div>
                    )}
                  </>
                )}
              </div>
            </div>

            <dl className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4">
              {metrics.provider && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5 sm:col-span-2">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Model</dt>
                  <dd className="break-words font-mono text-xs leading-relaxed text-neutral-200 [overflow-wrap:anywhere]">
                    {[metrics.provider, metrics.model_name].filter(Boolean).join(" / ")}
                  </dd>
                </div>
              )}
              {(metrics.input_tokens != null || metrics.output_tokens != null) && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Tokens</dt>
                  <dd className="font-mono text-xs leading-relaxed text-neutral-200">
                    {metrics.input_tokens ?? 0} in / {metrics.output_tokens ?? 0} out
                    {metrics.reasoning_tokens ? ` / ${metrics.reasoning_tokens} reasoning` : ""}
                    {metrics.cached_tokens ? ` / ${metrics.cached_tokens} cached` : ""}
                  </dd>
                </div>
              )}
              {budgets && (budgets.max_model_calls != null || budgets.max_tool_calls != null) && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Budgets</dt>
                  <dd className="font-mono text-xs leading-relaxed text-neutral-200">
                    {budgets.max_model_calls != null
                      ? `${modelCallsUsed} / ${budgets.max_model_calls}`
                      : String(modelCallsUsed)}{" "}
                    LLM ·{" "}
                    {budgets.max_tool_calls != null
                      ? `${toolCallsUsed} / ${budgets.max_tool_calls}`
                      : String(toolCallsUsed)}{" "}
                    tools
                  </dd>
                </div>
              )}
              {dispositionLabel && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Disposition</dt>
                  <dd className="flex flex-wrap items-center gap-x-1.5 gap-y-1 text-xs font-medium text-neutral-100">
                    <span>{dispositionLabel}</span>
                    {safety.effectiveDisposition && (
                      <span className="font-mono text-[10px] text-neutral-500">
                        ({safety.effectiveDisposition})
                      </span>
                    )}
                  </dd>
                </div>
              )}
              {safety.effectiveSeverity && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Severity</dt>
                  <dd>
                    <span className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-semibold capitalize ${
                      ["critical", "high"].includes(String(safety.effectiveSeverity).toLowerCase())
                        ? "border-red-500/30 bg-red-500/10 text-red-300"
                        : String(safety.effectiveSeverity).toLowerCase() === "medium"
                        ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
                        : "border-google-border bg-white/5 text-neutral-200"
                    }`}>
                      {safety.effectiveSeverity}
                    </span>
                  </dd>
                </div>
              )}
              {detail?.diagnosis_status && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Raw diagnosis status</dt>
                  <dd className="font-mono text-xs text-neutral-200">
                    {detail.diagnosis_status}
                  </dd>
                </div>
              )}
              {detail?.investigation_id && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Investigation ID</dt>
                  <dd className="break-all font-mono text-[11px] leading-relaxed text-neutral-300">
                    {detail.investigation_id}
                  </dd>
                </div>
              )}
              {detail?.incident_id && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5">
                  <dt className="mb-1 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Incident ID</dt>
                  <dd className="break-all font-mono text-[11px] leading-relaxed text-neutral-300">
                    {detail.incident_id}
                  </dd>
                </div>
              )}
              {safety.tags?.length > 0 && (
                <div className="min-w-0 rounded-lg border border-google-border/80 bg-black/25 px-3 py-2.5 sm:col-span-2 xl:col-span-4">
                  <dt className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">Policy tags</dt>
                  <dd className="flex flex-wrap gap-1.5">
                    {safety.tags.map((tag) => (
                      <span key={tag} className="max-w-full break-words rounded-md border border-sky-400/15 bg-sky-400/[0.06] px-2 py-1 font-mono text-[10px] leading-snug text-sky-200/80 [overflow-wrap:anywhere]">
                        {tag}
                      </span>
                    ))}
                  </dd>
                </div>
              )}
            </dl>

            {detail?.langsmith_trace_url && (
              <div className="pt-1 border-t border-google-border/60 text-xs">
                <a
                  href={detail.langsmith_trace_url}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1.5 text-neutral-300 hover:text-white"
                >
                  <ExternalLink size={12} />
                  <span>View full trace in LangSmith</span>
                </a>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

export default ActivityTimelineTab;
