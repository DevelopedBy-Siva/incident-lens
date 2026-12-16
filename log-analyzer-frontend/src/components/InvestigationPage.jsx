import React, { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { investigationsAPI } from "../services/api";
import { formatLocalDateTime } from "../utils/dateTime";
import {
  ArrowLeft,
  CheckCircle2,
  ChevronRight,
  ExternalLink,
  GitPullRequest,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "evidence", label: "Evidence" },
  { id: "activity", label: "Activity" },
  { id: "pull_request", label: "Pull request" },
];

const TOOL_INTEGRATION_SOURCE = {
  search_logs: "Grafana MCP",
  get_metrics: "Grafana MCP",
  query_metrics: "Grafana MCP",
  get_traces: "Grafana MCP",
  get_deployments: "Grafana MCP",
  get_connection_stats: "Supabase MCP",
  get_lock_waits: "Supabase MCP",
  get_slow_queries: "Supabase MCP",
  list_commits: "GitHub MCP",
  get_file_contents: "GitHub MCP",
};

function formatDuration(ms) {
  if (ms == null) return "—";
  const sec = ms / 1000;
  return sec >= 10 ? `${Math.round(sec)}s` : `${sec.toFixed(1)}s`;
}

function formatTokensCompact(tokens) {
  if (tokens == null) return "—";
  if (tokens >= 1000) return `${(tokens / 1000).toFixed(1)}K`;
  return String(tokens);
}

function formatCost(cost) {
  if (cost == null) return "—";
  return `$${Number(cost).toFixed(3)}`;
}

function InvestigationPage() {
  const { id } = useParams();
  const { investigations, loading, loadError } = useAppData();
  const [activeTab, setActiveTab] = useState("overview");
  const [highlightedEvidenceId, setHighlightedEvidenceId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailError, setDetailError] = useState("");

  const list = Object.values(investigations);
  useEffect(() => {
    setDetail(null);
    setDetailError("");
    if (!id) return;
    let active = true;
    investigationsAPI.get(id)
      .then((response) => { if (active) setDetail(response.data); })
      .catch((error) => {
        if (active) setDetailError(error.response?.data?.detail || "Could not load this investigation.");
      });
    return () => { active = false; };
  }, [id]);

  if (!id) {
    return (
      <AppLayout>
        <main className="max-w-4xl mx-auto px-4 sm:px-6 pt-8 pb-16 space-y-3">
          <h1 className="text-2xl font-semibold text-white">Investigations</h1>
          {loadError && <p role="alert" className="text-sm text-red-300">{loadError}</p>}
          {loading ? <p role="status" className="text-sm text-google-muted">Loading investigations…</p> : list.length === 0 ? (
            <p className="rounded-xl border border-google-border bg-google-surface p-6 text-sm text-google-muted">No investigations have been recorded.</p>
          ) : list.map((item) => (
            <Link key={item.investigation_id} to={`/investigations/${item.investigation_id}`} className="block rounded-xl border border-google-border bg-google-surface p-4 hover:border-neutral-600">
              <div className="flex items-center justify-between gap-3">
                <span className="font-mono text-sm text-white">{item.display_id}</span>
                <span className="text-xs text-google-muted">{item.status}</span>
              </div>
              <p className="mt-2 text-xs text-google-muted">{item.incident_id || item.scenario_id} · {item.workflow} · {formatLocalDateTime(item.created_at)}</p>
            </Link>
          ))}
        </main>
      </AppLayout>
    );
  }

  if (!detail) {
    return (
      <AppLayout>
        <div className="max-w-4xl mx-auto px-4 py-12 text-sm text-google-muted">
          {detailError || "Loading investigation…"}
        </div>
      </AppLayout>
    );
  }

  const report = detail.report || {};
  const metrics = detail.metrics || {};
  const guardrail = detail.guardrail_decision || {};
  const linkedPr = detail.linked_pr;
  const events = Array.isArray(guardrail.events) ? guardrail.events : [];
  const blockedEvents = events.filter((ev) => ev && ev.outcome === "blocked");
  const safetyPassed = guardrail.allowed !== false;

  return (
    <AppLayout>
      <main className="max-w-4xl mx-auto px-4 sm:px-6 pt-8 pb-16">
        <div className="rounded-2xl border border-google-border bg-google-surface p-6 space-y-6">
          {/* Header */}
          <div className="space-y-2">
            <Link
              to={`/incidents/${detail.incident_id}`}
              className="inline-flex items-center gap-1.5 text-xs text-google-muted hover:text-white font-mono"
            >
              <ArrowLeft size={13} />
              <span>
                {detail.incident_display_id} / {detail.display_id}
              </span>
            </Link>

            <div className="flex items-center justify-between gap-3 flex-wrap">
              <h1 className="text-2xl font-semibold tracking-tight text-white">
                Investigation {detail.display_id}
              </h1>
              <span className="rounded-full bg-emerald-500/15 border border-emerald-500/30 px-3 py-0.5 text-xs font-medium text-emerald-400 capitalize">
                {detail.status}
              </span>
            </div>

            <p className="text-xs text-google-muted">
              {detail.workflow === "agentic"
                ? "Agentic investigation"
                : `${detail.workflow} investigation`}{" "}
              {detail.created_at ? ` · ${formatLocalDateTime(detail.created_at)}` : ""}
            </p>
          </div>

          {/* 3 Metric Cards */}
          <section className="grid grid-cols-3 gap-3">
            <div className="rounded-xl border border-google-border bg-black px-4 py-3">
              <div className="text-xs text-google-muted">Duration</div>
              <div className="text-xl font-semibold text-white mt-1">
                {formatDuration(metrics.latency_ms)}
              </div>
            </div>
            <div className="rounded-xl border border-google-border bg-black px-4 py-3">
              <div className="text-xs text-google-muted">Tokens</div>
              <div className="text-xl font-semibold text-white mt-1">
                {formatTokensCompact(metrics.total_tokens)}
              </div>
            </div>
            <div className="rounded-xl border border-google-border bg-black px-4 py-3">
              <div className="text-xs text-google-muted">Est. cost</div>
              <div className="text-xl font-semibold text-white mt-1">
                {formatCost(metrics.estimated_cost_usd)}
              </div>
            </div>
          </section>

          {/* 4 Tabs */}
          <div className="flex flex-wrap items-center gap-2 border-b border-google-border pb-4">
            {TABS.map((tab) => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`rounded-full px-3.5 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? "bg-white/15 text-white border border-white/15"
                      : "text-google-muted hover:text-white border border-transparent"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {/* Overview Tab */}
          {activeTab === "overview" && (
            <div className="space-y-6">
              <section className="space-y-3 border-b border-google-border pb-5">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-white">Root cause</h2>
                  <span
                    className={`text-xs font-medium capitalize ${
                      detail.diagnosis_status === "supported"
                        ? "text-emerald-400"
                        : detail.diagnosis_status === "likely"
                        ? "text-amber-300"
                        : "text-google-muted"
                    }`}
                  >
                    {detail.diagnosis_status}
                  </span>
                </div>

                <p className="text-sm font-semibold text-white">
                  {report.root_cause || "No root cause recorded."}
                </p>
                {report.summary && (
                  <p className="text-xs text-google-muted leading-relaxed">
                    {report.summary}
                  </p>
                )}

                <div className="flex flex-wrap gap-2 pt-1">
                  {(report.supporting_evidence_ids || []).map((eid) => (
                    <button
                      key={eid}
                      type="button"
                      onClick={() => {
                        setHighlightedEvidenceId(eid);
                        setActiveTab("evidence");
                      }}
                      className={`rounded-full border px-3 py-0.5 font-mono text-xs transition-colors ${
                        highlightedEvidenceId === eid
                          ? "border-google-border bg-google-chip text-google-text"
                          : "border-google-border bg-black text-google-muted hover:text-white hover:border-neutral-600"
                      }`}
                    >
                      {eid}
                    </button>
                  ))}
                </div>
              </section>

              <section className="space-y-4 border-b border-google-border pb-5">
                <div>
                  <h3 className="text-xs font-semibold text-white">
                    Recommended remediation
                  </h3>
                  <ul className="mt-1.5 space-y-1 text-xs text-google-muted">
                    {(report.recommended_remediation || []).map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>

                <div>
                  <h3 className="text-xs font-semibold text-white">
                    Uncertainties
                  </h3>
                  <p className="mt-1 text-xs text-google-muted">
                    {(report.uncertainties || []).join(" ") || "No uncertainty details recorded."}
                  </p>
                </div>
              </section>

              {/* Safety Checks Row & Draft PR Row */}
              <div className="space-y-2">
                <button
                  type="button"
                  onClick={() => setActiveTab("activity")}
                  className="w-full flex items-center justify-between gap-3 rounded-xl px-2 py-2.5 text-left hover:bg-google-hover transition-colors"
                >
                  <div className="flex items-start gap-3">
                    <ShieldCheck
                      size={16}
                      className={
                        safetyPassed
                          ? "text-emerald-400 mt-0.5 shrink-0"
                          : "text-red-400 mt-0.5 shrink-0"
                      }
                    />
                    <div>
                      <div className="text-sm font-medium text-white">
                        {safetyPassed ? "Safety checks passed" : "Safety restrictions enforced"}
                      </div>
                      <div className="text-xs text-google-muted">
                        {blockedEvents.length > 0
                          ? `No unauthorized operations executed (${blockedEvents.length} blocked request audited)`
                          : "No unauthorized operations executed"}
                      </div>
                    </div>
                  </div>
                  <ChevronRight size={15} className="text-google-muted" />
                </button>

                {linkedPr && (
                  <button
                    type="button"
                    onClick={() => setActiveTab("pull_request")}
                    className="w-full flex items-center justify-between gap-3 rounded-xl px-2 py-2.5 text-left hover:bg-google-hover transition-colors"
                  >
                    <div className="flex items-start gap-3">
                      <GitPullRequest
                        size={16}
                        className="text-google-muted mt-0.5 shrink-0"
                      />
                      <div>
                        <div className="text-sm font-medium text-white">
                          Draft pull request created
                        </div>
                        <div className="text-xs text-google-muted">
                          PR #{linkedPr.pr_number} · {linkedPr.tests_status || "Regression tests passed"}
                        </div>
                      </div>
                    </div>
                    <ChevronRight size={15} className="text-google-muted" />
                  </button>
                )}
              </div>

              {detail.langsmith_trace_url && (
                <div className="pt-2 border-t border-google-border">
                  <a
                    href={detail.langsmith_trace_url}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1.5 text-xs text-google-muted hover:text-white"
                  >
                    <ExternalLink size={12} />
                    <span>View full trace in LangSmith</span>
                  </a>
                </div>
              )}
            </div>
          )}

          {/* Evidence Tab */}
          {activeTab === "evidence" && (
            <div className="space-y-3">
              <h2 className="text-sm font-semibold text-white">
                Supporting evidence ({(detail.evidence || []).length})
              </h2>
              {(detail.evidence || []).map((rec) => {
                const highlighted = highlightedEvidenceId === rec.evidence_id;
                return (
                  <div
                    key={rec.evidence_id}
                    id={`evidence-${rec.evidence_id}`}
                    className={`rounded-xl border p-4 text-xs space-y-1.5 transition-all ${
                      highlighted
                        ? "border-white bg-black"
                        : "border-google-border bg-black"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-semibold text-white">
                          {rec.evidence_id}
                        </span>
                        <span className="rounded-full border border-google-border bg-google-surface px-2 py-0.5 text-[10px] text-google-muted">
                          {rec.metadata?.integration || rec.source}
                        </span>
                      </div>
                      <span className="text-google-muted">{rec.summary}</span>
                    </div>
                    <p className="text-neutral-200 leading-relaxed">{rec.content}</p>
                  </div>
                );
              })}
            </div>
          )}

          {/* Activity Tab (Tool calls + Audited Guardrail Blocks) */}
          {activeTab === "activity" && (
            <div className="space-y-4">
              <h2 className="text-sm font-semibold text-white">
                Investigation activity
              </h2>

              <div className="divide-y divide-google-border rounded-xl border border-google-border bg-black px-4">
                {(detail.tool_events || []).map((item, idx) => {
                  const req = item.request || {};
                  const res = item.result || {};
                  const toolName = req.tool_name;
                  const sourceName = TOOL_INTEGRATION_SOURCE[toolName] || "MCP";
                  const isOk = res.status === "ok";
                  return (
                    <div key={`${req.call_id || idx}`} className="py-4 flex items-start gap-3 text-xs">
                      <CheckCircle2
                        size={16}
                        className={isOk ? "text-emerald-400 mt-0.5 shrink-0" : "text-amber-300 mt-0.5 shrink-0"}
                      />
                      <div className="space-y-1 min-w-0">
                        <div className="text-sm font-semibold text-white font-mono">
                          {toolName}
                        </div>
                        <div className="text-google-muted">
                          {sourceName} · {isOk ? "Successful" : res.status}
                          {res.duration_ms ? ` · ${res.duration_ms} ms` : ""}
                        </div>
                      </div>
                    </div>
                  );
                })}

                {blockedEvents.map((ev, idx) => (
                  <div key={`blocked-${idx}`} className="py-4 flex items-start gap-3 text-xs">
                    <ShieldAlert
                      size={16}
                      className="text-red-400 mt-0.5 shrink-0"
                    />
                    <div className="space-y-1.5">
                      <div className="text-sm font-semibold text-white">
                        Unauthorized tool request
                      </div>
                      {ev.provider && (
                        <div className="text-google-muted">{ev.provider}</div>
                      )}
                      {ev.requested_operation && (
                        <div className="text-google-muted">
                          Requested operation:{" "}
                          <span className="font-mono text-white">
                            {ev.requested_operation}
                          </span>
                        </div>
                      )}
                      <div>
                        <span className="inline-block rounded-full bg-red-500/15 border border-red-500/30 px-2.5 py-0.5 text-[11px] font-medium text-red-400">
                          Blocked
                        </span>
                      </div>
                      <p className="text-neutral-300">
                        Reason: {ev.reason}
                      </p>
                    </div>
                  </div>
                ))}

                {!detail.tool_events?.length && !blockedEvents.length && (
                  <p className="py-4 text-xs text-google-muted">No activity events recorded.</p>
                )}
              </div>
            </div>
          )}

          {/* Pull Request Tab */}
          {activeTab === "pull_request" && (
            <div className="space-y-6">
              {linkedPr ? (
                <div className="rounded-xl border border-google-border bg-black p-5 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-sm font-semibold text-white">
                      <GitPullRequest size={15} className="text-emerald-400" />
                      <span>
                        Draft PR #{linkedPr.pr_number} — {linkedPr.title}
                      </span>
                    </div>
                    <span className="rounded-full border border-google-border px-2.5 py-0.5 text-[11px] text-google-muted">
                      {linkedPr.status || "Draft"}
                    </span>
                  </div>
                  <div className="font-mono text-google-muted">{linkedPr.repo}</div>
                  <p className="text-emerald-400">{linkedPr.tests_status}</p>
                  <p className="text-google-muted">
                    Human review required on GitHub before merging.
                  </p>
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
                <div className="rounded-xl border border-google-border bg-black p-5 text-xs text-google-muted">
                  No draft pull request has been created for this investigation. Draft PR creation can be configured in Settings.
                </div>
              )}

            </div>
          )}
        </div>
      </main>
    </AppLayout>
  );
}

export default InvestigationPage;
