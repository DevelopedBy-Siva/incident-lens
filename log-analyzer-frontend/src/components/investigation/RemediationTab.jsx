import React from "react";
import { ExternalLink, GitPullRequest, ShieldAlert, Wrench } from "lucide-react";
import { categorizeRemediation, resolveDiagnosisPresentation } from "../../utils/investigationPresentation";

function RemediationTab({ detail, safety }) {
  const report = detail?.report || {};
  const linkedPr = detail?.linked_pr;
  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail?.status);
  const diagnosisDisplay = resolveDiagnosisPresentation(detail);
  const isInconclusive = diagnosisDisplay.effectiveStatus === "inconclusive";
  const recommendations = categorizeRemediation(report);

  return (
    <div className="space-y-5 min-w-0">
      {/* Eligibility & approval state */}
      <div className="rounded-xl border border-google-border bg-black/50 px-4 py-3.5 flex flex-wrap items-start justify-between gap-3 text-xs">
        <div className="space-y-1 min-w-0">
          <div className="font-semibold text-white">
            {safety.hasSecurityViolation
              ? "Remediation blocked by safety policy"
              : isFailedRun
              ? "Remediation unavailable"
              : isInconclusive
              ? "Additional investigation required"
              : safety.automationEligible
              ? "Eligible for draft pull request"
              : "Manual review required"}
          </div>
          <p className="text-neutral-300 leading-relaxed">
            {safety.hasSecurityViolation
              ? safety.guardrailReason || "Safety policies blocked automated remediation for this run."
              : isFailedRun
              ? "The investigation did not complete; automated code remediation has not been proposed."
              : isInconclusive
              ? "Available evidence does not establish a confirmed root cause. Code remediation has not been proposed."
              : safety.lowConfidenceGate
              ? `Diagnostic confidence (${safety.confidenceValue?.toFixed(2)}) is below the required threshold (${safety.thresholdValue?.toFixed(2)}) for automated action.`
              : "Human engineer approval is always required before applying operational, configuration, or code changes."}
          </p>
        </div>
        <span className="shrink-0 rounded-full border border-google-border bg-google-surface px-2.5 py-0.5 text-[11px] font-medium text-neutral-200">
          {safety.eligibilityLabel}
        </span>
      </div>

      {/* Recommendations / diagnostic next steps */}
      <section className="space-y-2.5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-neutral-400">
          {diagnosisDisplay.effectiveStatus === "supported"
            ? "Recommended resolution"
            : "Additional diagnostic actions"}
        </h2>
        {recommendations.length > 0 ? (
          <div className="rounded-xl border border-google-border bg-black/50 divide-y divide-google-border/80">
            {recommendations.map((item, idx) => (
              <div key={idx} className="px-4 py-3 flex items-start gap-2.5 text-xs">
                <Wrench size={13} className="text-google-muted mt-0.5 shrink-0" />
                <div className="space-y-1 min-w-0">
                  {item.category && (
                    <span className="inline-block rounded border border-google-border bg-google-surface px-2 py-0.2 text-[10px] font-medium text-neutral-300">
                      {item.category}
                    </span>
                  )}
                  <p className="text-neutral-200 leading-relaxed break-words [overflow-wrap:anywhere]">
                    {item.action}
                  </p>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="rounded-xl border border-google-border bg-black/40 p-4 text-xs text-google-muted">
            {isFailedRun
              ? "No remediation actions available because the investigation failed."
              : "No remediation actions recorded."}
          </div>
        )}
      </section>

      {/* Draft PR / Code change status */}
      <section className="space-y-2.5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-google-muted">
          Application code changes
        </h2>

        {linkedPr ? (
          <div className="rounded-xl border border-google-border bg-black/50 p-4 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-white">
                <GitPullRequest size={15} className="text-emerald-400 shrink-0" />
                <span>
                  Draft PR #{linkedPr.pr_number} — {linkedPr.title}
                </span>
              </div>
              <span className="rounded-full border border-google-border px-2.5 py-0.5 text-[11px] text-google-muted">
                {linkedPr.status || "Draft"}
              </span>
            </div>
            {linkedPr.repo && <div className="font-mono text-google-muted">{linkedPr.repo}</div>}
            {linkedPr.tests_status && <p className="text-emerald-400">{linkedPr.tests_status}</p>}
            <p className="text-google-muted">Human review required on GitHub before merging.</p>
            {linkedPr.url && (
              <a
                href={linkedPr.url}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 text-white hover:underline pt-1"
              >
                <span>Review on GitHub</span>
                <ExternalLink size={12} />
              </a>
            )}
          </div>
        ) : (
          <div className="rounded-xl border border-google-border bg-black/40 p-4 flex items-start gap-2.5 text-xs text-google-muted">
            {safety.hasSecurityViolation ? (
              <ShieldAlert size={14} className="text-red-400 mt-0.5 shrink-0" />
            ) : (
              <GitPullRequest size={14} className="text-google-muted mt-0.5 shrink-0" />
            )}
            <span>
              {isInconclusive
                ? "No draft pull request has been proposed because the investigation did not confirm an application-level root cause."
                : "No draft pull request has been created for this investigation. Draft PR creation requires confirmed code-level root cause and explicit project enablement in Settings."}
            </span>
          </div>
        )}
      </section>
    </div>
  );
}

export default RemediationTab;
