import React, { useState } from "react";
import { ChevronDown, ChevronRight, GitPullRequest, ShieldAlert } from "lucide-react";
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
  const titleText = record
    ? `${shortRef}: ${record.headline}${record.timestampLabel ? ` (${record.timestampLabel})` : ""}`
    : shortRef;

  return (
    <button
      type="button"
      onClick={() => onClick(shortRef)}
      title={titleText}
      aria-label={`Inspect evidence ${shortRef}${record?.rawId ? ` (${record.rawId})` : ""}`}
      className="inline-flex items-center rounded border border-google-border bg-black/60 px-1.5 py-0.5 font-mono text-[11px] font-medium leading-none text-neutral-200 hover:border-neutral-500 hover:text-white transition-colors"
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
  onSwitchTab,
}) {
  const [expandedLimitations, setExpandedLimitations] = useState({});
  const report = detail?.report || {};
  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail?.status);
  const linkedPr = detail?.linked_pr;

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
  const remediationItems = categorizeRemediation(report);
  const distinctCategories = Array.from(
    new Set(remediationItems.map((item) => item.category).filter(Boolean))
  );
  const sharedCategory = distinctCategories.length === 1 ? distinctCategories[0] : null;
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
        <p className="text-[15px] font-semibold text-white leading-snug break-words [overflow-wrap:anywhere]">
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

      {/* 3. Key findings with inline evidence citations */}
      <section className="space-y-2 border-b border-google-border pb-4">
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
          Key findings
        </h2>
        {keyFindings.length > 0 ? (
          <ul className="space-y-1.5">
            {keyFindings.map((item, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span
                  aria-hidden="true"
                  className="mt-2 h-1.5 w-1.5 rounded-full bg-neutral-400 shrink-0"
                />
                <div className="min-w-0 flex-1 text-[13px] leading-6 text-neutral-200 break-words [overflow-wrap:anywhere]">
                  <span>{item.text}</span>
                  {item.citations.length > 0 && (
                    <InlineCitationGroup
                      citations={item.citations}
                      recordsByRef={recordsByRef}
                      onSelectEvidenceRef={onSelectEvidenceRef}
                      className="ml-1.5"
                    />
                  )}
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-[13px] text-neutral-400">
            No direct evidence findings recorded.
          </p>
        )}
      </section>

      {/* 4. Recommended next steps */}
      <section className="space-y-2 border-b border-google-border pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
            Recommended next steps
          </h2>
          {sharedCategory && (
            <span className="text-xs text-neutral-400">· {sharedCategory}</span>
          )}
        </div>
        {remediationItems.length > 0 ? (
          <ul className="space-y-1.5">
            {remediationItems.map((item, idx) => (
              <li key={idx} className="flex items-start gap-2.5">
                <span
                  aria-hidden="true"
                  className="mt-2 h-1.5 w-1.5 rounded-full bg-neutral-400 shrink-0"
                />
                <div className="min-w-0 flex-1 text-[13px] leading-6 text-neutral-200 break-words [overflow-wrap:anywhere]">
                  {showItemCategoryBadges && item.category && (
                    <span className="inline-block mr-2 rounded border border-google-border bg-black/50 px-1.5 py-0.5 text-[11px] font-medium leading-none text-neutral-300 align-baseline">
                      {item.category}
                    </span>
                  )}
                  <span>{item.action}</span>
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="text-[13px] text-neutral-400">
            {isFailedRun ? "Unavailable (execution failed)." : "No remediation steps recorded."}
          </p>
        )}
      </section>

      {/* 5. Concise investigation limitations */}
      <section className="space-y-2.5">
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
          Limitations
        </h2>

        {generalItems.length === 0 && capabilityGroups.length === 0 ? (
          <p className="text-[13px] text-neutral-400">No investigation limitations recorded.</p>
        ) : (
          <div className="space-y-2">
            {generalItems.length > 0 && (
              <ul className="space-y-1.5">
                {generalItems.map((item, idx) => (
                  <li key={idx} className="flex items-start gap-2.5">
                    <span
                      aria-hidden="true"
                      className="mt-2 h-1.5 w-1.5 rounded-full bg-neutral-500 shrink-0"
                    />
                    <span className="min-w-0 flex-1 text-[13px] leading-6 text-neutral-300 break-words [overflow-wrap:anywhere]">
                      {item}
                    </span>
                  </li>
                ))}
              </ul>
            )}

            {capabilityGroups.length > 0 && (
              <div className="space-y-1.5">
                {capabilityGroups.map((group) => {
                  const isOpen = Boolean(expandedLimitations[group.key]);
                  const hasDetails =
                    group.technicalErrors.length > 0 || group.rawItems.length > 0;

                  return (
                    <div
                      key={group.key}
                      className="rounded-lg border border-google-border bg-black/40 px-3 py-2"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex items-start gap-2 min-w-0 flex-1">
                          <span className="mt-0.5 rounded border border-google-border bg-google-surface px-1.5 py-0.5 text-[11px] font-medium leading-none text-neutral-200 shrink-0">
                            {group.label}
                          </span>
                          <span className="text-[13px] leading-5 text-neutral-300 break-words [overflow-wrap:anywhere]">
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
                        <div className="mt-2 pt-2 border-t border-google-border/70 space-y-1.5 text-xs">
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
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}
      </section>

      {linkedPr && (
        <button
          type="button"
          onClick={() => onSwitchTab("remediation")}
          className="w-full flex items-center justify-between gap-3 rounded-lg border border-google-border bg-black/40 px-3.5 py-2.5 text-left hover:bg-google-hover transition-colors"
        >
          <div className="flex items-center gap-2.5 text-xs">
            <GitPullRequest size={14} className="text-emerald-400 shrink-0" />
            <span className="font-medium text-white">Draft pull request created</span>
            <span className="text-neutral-300">
              PR #{linkedPr.pr_number} · {linkedPr.tests_status || "Human review required"}
            </span>
          </div>
          <ChevronRight size={14} className="text-neutral-400 shrink-0" />
        </button>
      )}
    </div>
  );
}

export default InvestigationOverviewTab;
