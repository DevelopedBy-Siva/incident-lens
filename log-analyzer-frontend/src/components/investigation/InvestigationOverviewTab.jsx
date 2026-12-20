import React, { useState } from "react";
import { ChevronDown, ChevronRight, ShieldAlert } from "lucide-react";
import {
  categorizeRemediation,
  extractCitationsFromText,
  extractPrimaryFindings,
  formatEmbeddedTimestamps,
  groupUncertainties,
  resolveDiagnosisPresentation,
} from "../../utils/investigationPresentation";

const MAX_INLINE_CITATIONS = 4;

function EvidenceRefChip({ shortRef, record, onClick }) {
  return (
    <button
      type="button"
      onClick={() => onClick(shortRef)}
      aria-label={`Inspect evidence ${shortRef}${record?.rawId ? ` (${record.rawId})` : ""}`}
      className="inline-flex items-center rounded-md border border-sky-400/20 bg-sky-400/[0.07] px-1.5 py-0.5 font-mono text-[11px] font-medium leading-none text-sky-200 hover:border-sky-300/40 hover:bg-sky-400/10 hover:text-sky-100 transition-colors"
    >
      {shortRef}
    </button>
  );
}

function InlineCitationGroup({ citations, recordsByRef, onSelectEvidenceRef, className = "" }) {
  const [expanded, setExpanded] = useState(false);
  if (!Array.isArray(citations) || citations.length === 0) return null;

  const hasOverflow = citations.length > MAX_INLINE_CITATIONS;
  const visible = expanded || !hasOverflow ? citations : citations.slice(0, MAX_INLINE_CITATIONS);
  const hiddenCount = citations.length - MAX_INLINE_CITATIONS;

  return (
    <span className={`inline-flex flex-wrap items-center gap-1 align-baseline ${className}`}>
      {visible.map((c) => {
        const refKey = typeof c === "string" ? c : c.ref;
        return (
          <EvidenceRefChip
            key={refKey}
            shortRef={refKey}
            record={recordsByRef[refKey]}
            onClick={onSelectEvidenceRef}
          />
        );
      })}
      {hasOverflow && (
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          aria-expanded={expanded}
          className="inline-flex items-center rounded border border-google-border/80 bg-google-surface px-1.5 py-0.5 text-[11px] font-medium leading-none text-neutral-300 hover:border-neutral-500 hover:text-white transition-colors"
        >
          {expanded ? "Show less" : `+${hiddenCount} more`}
        </button>
      )}
    </span>
  );
}

function InvestigationOverviewTab({
  detail,
  evidenceIndex,
  safety,
  onSelectEvidenceRef,
}) {
  const [expandedLimitations, setExpandedLimitations] = useState({});
  const report = detail?.report || {};
  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail?.status);

  const { refsByRawId, recordsByRef } = evidenceIndex;
  const keyFindings = extractPrimaryFindings(report, refsByRawId);

  const rawSummaryText = report.summary
    ? formatEmbeddedTimestamps(String(report.summary).trim())
    : "";
  const rawRootCauseText = report.root_cause
    ? formatEmbeddedTimestamps(String(report.root_cause).trim())
    : "";
  const summaryParsed = extractCitationsFromText(rawSummaryText, refsByRawId);
  const rootCauseParsed = extractCitationsFromText(rawRootCauseText, refsByRawId);
  const summaryText = summaryParsed.cleanText || rawSummaryText;
  const rootCauseText = rootCauseParsed.cleanText || rawRootCauseText;
  const diagnosisDisplay = resolveDiagnosisPresentation(detail);
  const isSupported = diagnosisDisplay.effectiveStatus === "supported";
  const isSuspected = diagnosisDisplay.effectiveStatus === "likely";

  const { capabilityGroups, generalItems } = groupUncertainties(
    report.uncertainties,
    summaryText
  );
  const limitationCount = generalItems.length + capabilityGroups.length;
  const remediationItems = categorizeRemediation(report);
  const distinctCategories = Array.from(
    new Set(remediationItems.map((item) => item.category).filter(Boolean))
  );
  const showItemCategoryBadges = distinctCategories.length > 1;

  const toggleLimitation = (key) => {
    setExpandedLimitations((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const displaySummary =
    summaryText && summaryText !== rootCauseText
      ? summaryText
      : isSupported
      ? "A supported explanation is backed by collected telemetry; its underlying cause may still be uncertain."
      : isFailedRun
      ? "Execution stopped before an investigation summary was completed."
      : "No investigation summary recorded.";

  return (
    <div className="space-y-4">
      {/* Actual safety policy violations remain prominently visible */}
      {safety.hasSecurityViolation && (
        <div
          role="status"
          className="rounded-lg border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200 flex items-start gap-2.5"
        >
          <ShieldAlert size={15} className="text-red-400 mt-0.5 shrink-0" />
          <div className="space-y-0.5 min-w-0">
            <div className="font-semibold text-red-100">{safety.toolSafetySummary}</div>
            <p className="text-red-200/90 leading-relaxed break-words [overflow-wrap:anywhere]">
              {safety.guardrailReason ||
                "Blocked by safety policy during investigation execution."}
            </p>
          </div>
        </div>
      )}

      {/* 1. Summary */}
      <section className="space-y-1.5 border-b border-google-border pb-4">
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
          Summary
        </h2>
        <p className="text-[14px] text-neutral-100 leading-6 break-words [overflow-wrap:anywhere]">
          <span>{displaySummary}</span>
          {displaySummary === summaryText && summaryParsed.citations.length > 0 && (
            <InlineCitationGroup
              citations={summaryParsed.citations}
              recordsByRef={recordsByRef}
              onSelectEvidenceRef={onSelectEvidenceRef}
              className="ml-1.5"
            />
          )}
        </p>
      </section>

      {/* 2. Root cause or suspected cause */}
      <section className="space-y-1.5 border-b border-google-border pb-4">
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
          {diagnosisDisplay.heading}
        </h2>
        <p className="text-[14px] font-normal text-neutral-100 leading-6 break-words [overflow-wrap:anywhere]">
          <span>
            {isSupported || isSuspected
              ? rootCauseText
              : isFailedRun
              ? "Investigation did not complete before establishing a root cause."
              : "Available evidence is insufficient to establish the root cause."}
          </span>
          {(isSupported || isSuspected) && rootCauseParsed.citations.length > 0 && (
            <InlineCitationGroup
              citations={rootCauseParsed.citations}
              recordsByRef={recordsByRef}
              onSelectEvidenceRef={onSelectEvidenceRef}
              className="ml-1.5"
            />
          )}
        </p>
      </section>

      {/* 3. Key findings */}
      <details className="group border-b border-google-border pb-3">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-lg py-1 text-neutral-300 hover:text-white">
          <span className="flex min-w-0 items-center gap-2">
            <ChevronRight size={14} className="shrink-0 text-neutral-500 transition-transform group-open:rotate-90" />
            <span className="text-[11px] font-semibold uppercase tracking-wider">Key findings</span>
          </span>
          <span className="shrink-0 rounded-full border border-google-border bg-white/[0.03] px-2 py-0.5 text-[10px] text-neutral-400">
            {keyFindings.length}
          </span>
        </summary>
        {keyFindings.length > 0 ? (
          <ul className="mt-3 space-y-2.5 pl-5">
            {keyFindings.map((item, idx) => (
              <li key={idx} className="relative text-sm leading-6 text-neutral-200 break-words [overflow-wrap:anywhere] before:absolute before:-left-3 before:top-[0.65rem] before:h-1 before:w-1 before:rounded-full before:bg-neutral-500">
                <span>{item.text}</span>
                {item.citations.length > 0 && (
                  <InlineCitationGroup
                    citations={item.citations}
                    recordsByRef={recordsByRef}
                    onSelectEvidenceRef={onSelectEvidenceRef}
                    className="ml-1.5"
                  />
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 pl-5 text-sm leading-6 text-neutral-400">No direct evidence findings recorded.</p>
        )}
      </details>

      {/* 4. Recommended next steps */}
      <details className="group border-b border-google-border pb-3">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-lg py-1 text-neutral-300 hover:text-white">
          <span className="flex min-w-0 items-center gap-2">
            <ChevronRight size={14} className="shrink-0 text-neutral-500 transition-transform group-open:rotate-90" />
            <span className="text-[11px] font-semibold uppercase tracking-wider">Recommended next steps</span>
          </span>
          <span className="shrink-0 rounded-full border border-google-border bg-white/[0.03] px-2 py-0.5 text-[10px] text-neutral-400">
            {remediationItems.length}
          </span>
        </summary>
        {remediationItems.length > 0 ? (
          <ul className="mt-3 space-y-2.5 pl-5">
            {remediationItems.map((item, idx) => (
              <li key={idx} className="relative text-sm leading-6 text-neutral-200 break-words [overflow-wrap:anywhere] before:absolute before:-left-3 before:top-[0.65rem] before:h-1 before:w-1 before:rounded-full before:bg-neutral-500">
                {showItemCategoryBadges && item.category && (
                  <span className="mr-2 inline-block rounded-md border border-google-border bg-white/[0.04] px-2 py-1 text-[10px] font-medium leading-none text-neutral-400 align-middle">
                    {item.category}
                  </span>
                )}
                <span>{item.action}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-3 pl-5 text-sm leading-6 text-neutral-400">
            {isFailedRun ? "Unavailable (execution failed)." : "No remediation steps recorded."}
          </p>
        )}
      </details>

      {/* 5. Concise investigation limitations */}
      <details className="group">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-lg py-1 text-neutral-300 hover:text-white">
          <span className="flex min-w-0 items-center gap-2">
            <ChevronRight size={14} className="shrink-0 text-neutral-500 transition-transform group-open:rotate-90" />
            <span className="text-[11px] font-semibold uppercase tracking-wider">Limitations</span>
          </span>
          <span className="shrink-0 rounded-full border border-google-border bg-white/[0.03] px-2 py-0.5 text-[10px] text-neutral-400">
            {limitationCount}
          </span>
        </summary>
        {generalItems.length === 0 && capabilityGroups.length === 0 ? (
          <p className="mt-3 pl-5 text-sm leading-6 text-neutral-400">No investigation limitations recorded.</p>
        ) : (
          <div className="mt-3 space-y-2.5 pl-5">
            {generalItems.length > 0 && (
              <ul className="space-y-2.5">
                {generalItems.map((item, idx) => (
                  <li key={idx} className="relative text-sm leading-6 text-neutral-300 break-words [overflow-wrap:anywhere] before:absolute before:-left-3 before:top-[0.65rem] before:h-1 before:w-1 before:rounded-full before:bg-neutral-500">
                    <span>
                      {item}
                    </span>
                  </li>
                ))}
              </ul>
            )}

            {capabilityGroups.length > 0 && (
              <ul className="space-y-2.5">
                {capabilityGroups.map((group) => {
                  const isOpen = Boolean(expandedLimitations[group.key]);
                  const hasDetails =
                    group.technicalErrors.length > 0 || group.rawItems.length > 0;

                  return (
                    <li
                      key={group.key}
                      className="relative text-sm leading-6 text-neutral-300 break-words [overflow-wrap:anywhere] before:absolute before:-left-3 before:top-[0.65rem] before:h-1 before:w-1 before:rounded-full before:bg-neutral-500"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
                        <div className="flex items-start gap-2 min-w-0 flex-1">
                          <span className="mt-0.5 rounded border border-google-border bg-google-surface px-1.5 py-0.5 text-[10px] font-medium leading-none text-neutral-300 shrink-0">
                            {group.label}
                          </span>
                          <span className="min-w-0">
                            {group.summary}
                          </span>
                        </div>
                        {hasDetails && (
                          <button
                            type="button"
                            onClick={() => toggleLimitation(group.key)}
                            aria-expanded={isOpen}
                            className="inline-flex items-center gap-1 text-xs text-neutral-400 hover:text-white shrink-0"
                          >
                            {isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                            <span>Technical details</span>
                          </button>
                        )}
                      </div>

                      {isOpen && hasDetails && (
                        <div className="mt-2 space-y-1.5 text-xs">
                          {group.technicalErrors.map((err, eIdx) => (
                            <div
                              key={`err-${eIdx}`}
                              className="font-mono text-[11px] text-amber-200/90 break-words [overflow-wrap:anywhere]"
                            >
                              {err}
                            </div>
                          ))}
                          {group.rawItems.length > 1 && (
                            <ul className="space-y-0.5 text-[11px] text-neutral-400">
                              {group.rawItems.map((raw, rIdx) => (
                                <li
                                  key={`raw-${rIdx}`}
                                  className="break-words [overflow-wrap:anywhere]"
                                >
                                  • {raw}
                                </li>
                              ))}
                            </ul>
                          )}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}
      </details>

    </div>
  );
}

export default InvestigationOverviewTab;
