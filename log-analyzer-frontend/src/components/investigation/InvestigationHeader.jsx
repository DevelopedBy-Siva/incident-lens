import React from "react";
import { Link } from "react-router-dom";
import { AlertTriangle, ArrowLeft, XCircle } from "lucide-react";
import { formatLocalDateTime } from "../../utils/dateTime";
import {
  deriveIncidentTitle,
  diagnosisStatusStyle,
  executionStatusStyle,
  formatCost,
  formatDuration,
  formatStatusLabel,
  formatTokensCompact,
  formatWorkflowLabel,
  resolveDiagnosisPresentation,
} from "../../utils/investigationPresentation";

function InvestigationHeader({
  detail,
  tabs,
  activeTab,
  onSelectTab,
  evidenceCount,
  retrying,
  onRetry,
}) {
  const metrics = detail?.metrics || {};
  const totalTokens =
    metrics.total_tokens ??
    (metrics.input_tokens != null || metrics.output_tokens != null
      ? Number(metrics.input_tokens || 0) + Number(metrics.output_tokens || 0)
      : null);
  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail?.status);
  const toolCallsCount =
    metrics.tool_calls != null
      ? metrics.tool_calls
      : Array.isArray(detail?.tool_events)
      ? detail.tool_events.length
      : null;

  const title = deriveIncidentTitle(detail);
  const timestamp = detail?.started_at || detail?.created_at;
  const diagnosisDisplay = resolveDiagnosisPresentation(detail);

  return (
    <header className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          to={detail?.incident_id ? `/incidents/${detail.incident_id}` : "/incidents"}
          className="inline-flex items-center gap-1.5 text-xs text-neutral-400 hover:text-white font-mono"
        >
          <ArrowLeft size={13} />
          <span>
            {detail?.incident_display_id
              ? `${detail.incident_display_id} / ${detail.display_id}`
              : detail?.display_id || detail?.investigation_id}
          </span>
        </Link>

        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${executionStatusStyle(
              detail?.status
            )}`}
            title="Execution lifecycle status"
          >
            <span className="text-[10px] uppercase tracking-wide opacity-75">Execution:</span>
            <span>{formatStatusLabel(detail?.status)}</span>
          </span>
          {detail?.diagnosis_status && (
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${diagnosisStatusStyle(
                diagnosisDisplay.effectiveStatus
              )}`}
              title="Diagnostic conclusion status"
            >
              <span className="text-[10px] uppercase tracking-wide opacity-75">Diagnosis:</span>
              <span>{diagnosisDisplay.label}</span>
            </span>
          )}
        </div>
      </div>

      <div className="space-y-1.5">
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-[-0.025em] text-google-text break-words">
          {title}
        </h1>
        <p className="text-xs text-neutral-400 flex flex-wrap items-center gap-x-2 gap-y-1">
          {detail?.incident_service && (
            <>
              <span>Service: {detail.incident_service}</span>
              <span aria-hidden="true">·</span>
            </>
          )}
          <span>{formatWorkflowLabel(detail?.workflow)}</span>
          {timestamp && (
            <>
              <span aria-hidden="true">·</span>
              <span>{formatLocalDateTime(timestamp)}</span>
            </>
          )}
        </p>
      </div>

      {(detail?.error_message || isFailedRun) && (
        <div
          role="alert"
          className={`rounded-lg border px-3.5 py-2.5 text-xs flex flex-wrap items-start justify-between gap-3 ${
            detail?.status === "timed_out" || detail?.status === "interrupted"
              ? "border-amber-500/30 bg-amber-500/10 text-amber-200"
              : "border-red-500/30 bg-red-500/10 text-red-200"
          }`}
        >
          <div className="flex items-start gap-2 min-w-0">
            {detail?.status === "failed" ? (
              <XCircle size={15} className="mt-0.5 shrink-0" />
            ) : (
              <AlertTriangle size={15} className="mt-0.5 shrink-0" />
            )}
            <div className="space-y-0.5 min-w-0">
              <div className="font-semibold">
                {detail?.status === "timed_out"
                  ? "Investigation timed out"
                  : detail?.status === "interrupted"
                  ? "Investigation interrupted"
                  : "Investigation execution failed"}
              </div>
              <p className="leading-relaxed break-words [overflow-wrap:anywhere] opacity-90">
                {detail?.error_message ||
                  "The investigation terminated before producing a completed report."}
              </p>
            </div>
          </div>
          {typeof onRetry === "function" && detail?.scenario_id && (
            <button
              type="button"
              onClick={onRetry}
              disabled={retrying}
              className="shrink-0 rounded-md border border-current/30 bg-black/30 px-2.5 py-1 text-[11px] font-medium hover:bg-black/50 disabled:opacity-60"
            >
              {retrying ? "Retrying…" : "Retry"}
            </button>
          )}
        </div>
      )}

      {/* Compact horizontal execution metrics strip */}
      <dl className="grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-google-border rounded-xl border border-google-border bg-black/50">
        <div className="px-3.5 py-2.5 min-w-0">
          <dt className="text-[11px] text-google-muted">Duration</dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold text-white">
            {detail?.status === "running" || detail?.status === "queued"
              ? "In progress"
              : formatDuration(metrics.latency_ms)}
          </dd>
        </div>
        <div className="px-3.5 py-2.5 min-w-0">
          <dt className="text-[11px] text-google-muted">Tokens</dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold text-white">
            {formatTokensCompact(totalTokens, detail?.workflow)}
          </dd>
        </div>
        <div className="px-3.5 py-2.5 min-w-0">
          <dt className="text-[11px] text-google-muted">Tool calls</dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold text-white">
            {toolCallsCount == null ? "Unavailable" : String(toolCallsCount)}
          </dd>
        </div>
        <div className="px-3.5 py-2.5 min-w-0">
          <dt className="text-[11px] text-google-muted">Estimated cost</dt>
          <dd className="mt-0.5 font-mono text-sm font-semibold text-white">
            {formatCost(metrics.estimated_cost_usd, detail?.workflow)}
          </dd>
        </div>
      </dl>

      {/* Navigation Tabs */}
      <nav
        role="tablist"
        aria-label="Investigation sections"
        className="flex flex-wrap items-center gap-1 border-b border-google-border -mx-1 px-1"
      >
        {tabs.map((tab) => {
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onSelectTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border-b-2 transition-colors -mb-px ${
                active
                  ? "border-white text-white"
                  : "border-transparent text-google-muted hover:text-neutral-200"
              }`}
            >
              <span>{tab.label}</span>
              {tab.id === "evidence" && evidenceCount > 0 && (
                <span className="rounded-full bg-google-chip px-1.5 py-0.2 text-[10px] font-mono text-neutral-300">
                  {evidenceCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>
    </header>
  );
}

export default InvestigationHeader;
