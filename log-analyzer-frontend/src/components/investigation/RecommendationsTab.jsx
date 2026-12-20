import React from "react";
import { ShieldAlert, Wrench } from "lucide-react";
import { categorizeRemediation, resolveDiagnosisPresentation } from "../../utils/investigationPresentation";

function RecommendationsTab({ detail, safety }) {
  const report = detail?.report || {};
  const recommendations = categorizeRemediation(report);
  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail?.status);
  const diagnosis = resolveDiagnosisPresentation(detail);

  return (
    <div className="space-y-5 min-w-0">
      {safety.hasSecurityViolation && (
        <div className="rounded-xl border border-red-500/30 bg-red-950/20 px-4 py-3.5 flex items-start gap-2.5 text-xs">
          <ShieldAlert size={14} className="text-red-400 mt-0.5 shrink-0" />
          <div>
            <div className="font-semibold text-white">Safety policy blocked an action</div>
            <p className="mt-1 text-neutral-300">{safety.guardrailReason || "The run included a policy violation."}</p>
          </div>
        </div>
      )}

      <section className="space-y-2.5">
        <h2 className="text-xs font-semibold uppercase tracking-wider text-neutral-400">
          {diagnosis.effectiveStatus === "supported" ? "Recommended next steps" : "Additional diagnostic actions"}
        </h2>
        {recommendations.length > 0 ? (
          <div className="rounded-xl border border-google-border bg-black/50 divide-y divide-google-border/80">
            {recommendations.map((item, idx) => (
              <div key={idx} className="px-4 py-3 flex items-start gap-2.5 text-xs">
                <Wrench size={13} className="text-google-muted mt-0.5 shrink-0" />
                <div className="space-y-1 min-w-0">
                  {item.category && <span className="inline-block rounded border border-google-border bg-google-surface px-2 py-0.2 text-[10px] font-medium text-neutral-300">{item.category}</span>}
                  <p className="text-neutral-200 leading-relaxed break-words [overflow-wrap:anywhere]">{item.action}</p>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="rounded-xl border border-google-border bg-black/40 p-4 text-xs text-google-muted">
            {isFailedRun ? "No recommendations are available because the investigation did not complete." : "No recommendations were recorded."}
          </div>
        )}
      </section>
    </div>
  );
}

export default RecommendationsTab;
