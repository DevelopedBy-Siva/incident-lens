import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { incidentsAPI, investigationsAPI } from "../services/api";
import { formatLocalDateTime, formatMetricValue, isSafeHttpUrl } from "../utils/dateTime";
import {
  executionStatusStyle,
  formatDuration,
  formatStatusLabel,
  formatWorkflowLabel,
} from "../utils/investigationPresentation";
import {
  ArrowLeft,
  ArrowRight,
  ExternalLink,
  GitPullRequest,
  Loader2,
  Play,
  Activity,
} from "lucide-react";

const RECENT_INVESTIGATIONS_LIMIT = 5;

const SEVERITY_BADGE = {
  P1: { label: "Critical", cls: "bg-red-500/15 text-red-400 border-red-500/30" },
  P2: { label: "High", cls: "bg-orange-500/15 text-orange-300 border-orange-500/30" },
  P3: { label: "Medium", cls: "bg-amber-500/15 text-amber-300 border-amber-500/30" },
  P4: { label: "Low", cls: "bg-neutral-800 text-neutral-300 border-neutral-700" },
};

const WORKFLOW_OPTIONS = [
  { id: "agentic", label: "Agentic" },
  { id: "single_call_llm", label: "Single-call LLM" },
  { id: "deterministic", label: "Deterministic" },
];

function alertStateClass(state) {
  if (["Firing", "Alert", "Critical"].includes(state)) {
    return "border-red-500/30 bg-red-500/10 text-red-300";
  }
  if (["Resolved", "Recovered"].includes(state)) {
    return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  }
  if (["Warning", "Warn", "Pending"].includes(state)) {
    return "border-amber-500/30 bg-amber-500/10 text-amber-300";
  }
  return "border-google-border bg-black/30 text-neutral-300";
}

function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { updateIncidentStatus, triggerInvestigation, settings } = useAppData();
  const [incident, setIncident] = useState(null);
  const [loadedIncidentId, setLoadedIncidentId] = useState(null);
  const [incidentLoading, setIncidentLoading] = useState(true);
  const [selectedWorkflow, setSelectedWorkflow] = useState("agentic");
  const [showAllRuns, setShowAllRuns] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [activeInvestigationId, setActiveInvestigationId] = useState(null);
  const [activeInvestigationStatus, setActiveInvestigationStatus] = useState(null);

  useEffect(() => {
    setActiveInvestigationId(null);
    setActiveInvestigationStatus(null);
  }, [id]);

  useEffect(() => {
    if (!activeInvestigationId) return undefined;
    let active = true;
    let timer;
    const poll = async () => {
      try {
        const response = await investigationsAPI.get(activeInvestigationId);
        if (!active) return;
        const status = String(response.data?.status || "queued").toLowerCase();
        setActiveInvestigationStatus(status);
        if (["completed", "failed", "timed_out", "interrupted"].includes(status)) {
          incidentsAPI.get(id).then((latest) => {
            if (active) setIncident(latest.data);
          }).catch(() => {});
          return;
        }
      } catch (_requestError) {
        // Retry transient progress read failures; they don't indicate worker failure.
      }
      if (active) timer = window.setTimeout(poll, 2000);
    };
    poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [activeInvestigationId, id]);

  useEffect(() => {
    let active = true;
    setIncident(null);
    setLoadedIncidentId(null);
    setIncidentLoading(true);
    setShowAllRuns(false);
    setError("");
    incidentsAPI
      .get(id)
      .then((response) => {
        if (active) {
          setIncident(response.data);
          setLoadedIncidentId(id);
          const currentRun = (response.data.investigations || []).find((run) =>
            ["queued", "running"].includes(String(run.status || "").toLowerCase())
          );
          if (currentRun) {
            setActiveInvestigationId(currentRun.investigation_id);
            setActiveInvestigationStatus(String(currentRun.status).toLowerCase());
          }
        }
      })
      .catch((requestError) => {
        if (active) {
          setError(requestError.response?.data?.detail || "Could not load this incident.");
          setLoadedIncidentId(id);
        }
      })
      .finally(() => {
        if (active) setIncidentLoading(false);
      });
    return () => {
      active = false;
    };
  }, [id]);

  const incidentIsCurrent = loadedIncidentId === id;
  if (!incidentIsCurrent || incidentLoading) {
    return (
      <AppLayout>
        <div
          className="flex min-h-[60vh] flex-col items-center justify-center gap-3 text-sm text-neutral-400"
          role="status"
        >
          <Loader2 size={28} className="animate-spin text-neutral-400" aria-hidden="true" />
          <span>Loading incident…</span>
        </div>
      </AppLayout>
    );
  }

  if (!incident) {
    return (
      <AppLayout>
        <div className="max-w-4xl mx-auto px-4 py-12 text-sm text-neutral-400">
          {error || "Incident not found."}
        </div>
      </AppLayout>
    );
  }

  const sev = SEVERITY_BADGE[incident.priority] || SEVERITY_BADGE.P3;
  const linkedPrs = incident.linked_prs || [];
  const incidentInvestigations = incident.investigations || [];
  const timelineItems = incident.alert_timeline || [];

  const detectedLabel = formatLocalDateTime(incident.first_seen);
  const latestMetric = incident.latest_metric || {};
  const latestMetricValue = formatMetricValue(latestMetric.value, latestMetric.unit);
  const thresholdValue = formatMetricValue(latestMetric.threshold, latestMetric.unit);
  const alertCondition =
    incident.detection_rule || incident.alert_summary || "Not provided by the alert source";

  const isResolved = ["resolved", "closed"].includes(incident.status);
  const visibleInvestigations = showAllRuns
    ? incidentInvestigations
    : incidentInvestigations.slice(0, RECENT_INVESTIGATIONS_LIMIT);
  const olderCount = Math.max(0, incidentInvestigations.length - RECENT_INVESTIGATIONS_LIMIT);
  const investigationIsActive = ["queued", "running"].includes(activeInvestigationStatus);
  const investigationIsFinished = Boolean(
    activeInvestigationId && activeInvestigationStatus && !investigationIsActive
  );

  const changeStatus = async (status) => {
    try {
      await updateIncidentStatus(incident.id, status);
      setIncident((value) => ({ ...value, status }));
    } catch (requestError) {
      setError(requestError.response?.data?.detail || "Could not update incident status.");
    }
  };

  const handleTrigger = async () => {
    if (investigationIsFinished) {
      navigate(`/investigations/${activeInvestigationId}`);
      return;
    }
    if (activeInvestigationId) return;
    setBusy(true);
    setError("");
    try {
      const invId = await triggerInvestigation(incident.id, selectedWorkflow);
      if (invId) {
        setActiveInvestigationId(invId);
        setActiveInvestigationStatus("queued");
      }
    } catch (requestError) {
      setError(requestError.response?.data?.detail || "Could not start the investigation.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppLayout>
      <main className="mx-auto w-full min-w-0 max-w-5xl px-4 sm:px-6 lg:px-8 pt-10 pb-16">
        <div className="min-w-0 rounded-2xl border border-google-border bg-google-surface p-5 sm:p-6 space-y-6">
          {/* Header: Breadcrumb, Title, Severity/Service/Status, Prominent Investigate CTA */}
          <header className="space-y-4 border-b border-google-border pb-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Link
                to="/incidents"
                className="inline-flex items-center gap-1.5 text-xs text-neutral-400 hover:text-white"
              >
                <ArrowLeft size={13} />
                <span>Incidents</span>
              </Link>

              <div className="flex items-center gap-2 text-xs">
                <span className={`rounded-full border px-2.5 py-0.5 font-medium ${sev.cls}`}>
                  {sev.label}
                </span>
                <span className="rounded-full border border-google-border bg-black/40 px-2.5 py-0.5 font-medium capitalize text-neutral-200">
                  {incident.status}
                </span>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
              <div className="min-w-0 space-y-1">
                <h1 className="break-words text-2xl sm:text-3xl font-semibold tracking-[-0.025em] text-google-text">
                  {incident.title}
                </h1>
                <p className="text-xs text-neutral-400">
                  Service: <span className="text-neutral-200">{incident.source}</span>
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <select
                  aria-label="Investigation approach"
                  value={selectedWorkflow}
                  onChange={(e) => setSelectedWorkflow(e.target.value)}
                  disabled={busy || investigationIsActive}
                  className="rounded-lg border border-google-border bg-black/60 px-2.5 py-2 text-xs font-medium text-neutral-200 focus:border-neutral-500 focus:outline-none"
                >
                  {WORKFLOW_OPTIONS.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={handleTrigger}
                  disabled={busy || investigationIsActive}
                  title={activeInvestigationStatus === "queued" ? "Investigation accepted and queued" : undefined}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-xs font-semibold text-black hover:bg-neutral-200 transition-colors disabled:opacity-60"
                >
                  {busy ? (
                    <Loader2 size={13} className="animate-spin" />
                  ) : investigationIsActive ? (
                    <Activity size={13} />
                  ) : investigationIsFinished ? (
                    <ArrowRight size={13} />
                  ) : (
                    <Play size={12} className="fill-current" />
                  )}
                  <span>
                    {busy
                      ? "Starting…"
                      : investigationIsActive
                      ? "Investigating…"
                      : investigationIsFinished
                      ? activeInvestigationStatus === "completed"
                        ? "View results"
                        : "View investigation"
                      : "Investigate"}
                  </span>
                </button>
                {investigationIsActive && (
                  <Link
                    to={`/investigations/${activeInvestigationId}`}
                    className="text-[11px] text-neutral-400 underline-offset-2 hover:text-white hover:underline"
                  >
                    View live progress
                  </Link>
                )}
              </div>
            </div>
          </header>

          {/* Compact Essential Metadata */}
          <dl className="grid grid-cols-1 sm:grid-cols-3 gap-4 border-b border-google-border pb-5 text-xs">
            <div className="min-w-0">
              <dt className="text-[11px] uppercase tracking-wider text-neutral-400">
                Detection time
              </dt>
              <dd className="mt-1 text-sm font-medium text-neutral-100">
                {detectedLabel}
              </dd>
            </div>

            <div className="min-w-0">
              <dt className="text-[11px] uppercase tracking-wider text-neutral-400">
                Alert condition
              </dt>
              <dd className="mt-1 break-words text-sm font-medium text-neutral-100 [overflow-wrap:anywhere]">
                {alertCondition}
              </dd>
            </div>

            {latestMetricValue !== null && (
              <div className="min-w-0">
                <dt className="text-[11px] uppercase tracking-wider text-neutral-400">
                  Observed value{latestMetric.name ? ` (${latestMetric.name})` : ""}
                </dt>
                <dd className="mt-1 text-sm font-medium text-white">
                  {latestMetricValue}
                  {thresholdValue !== null && (
                    <span className="ml-1.5 text-xs font-normal text-neutral-400">
                      (threshold {latestMetric.comparator ? `${latestMetric.comparator} ` : ""}
                      {thresholdValue})
                    </span>
                  )}
                </dd>
              </div>
            )}
          </dl>

          {/* Compact Alert Timeline */}
          <section className="space-y-2.5">
            <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
              Alert timeline
            </h2>
            {timelineItems.length === 0 ? (
              <p className="rounded-xl border border-google-border bg-black/35 px-4 py-3 text-xs text-neutral-400">
                No alert timeline recorded.
              </p>
            ) : (
              <div className="rounded-xl border border-google-border bg-black/35 divide-y divide-google-border/70">
                {timelineItems.map((item, idx) => (
                  <article key={item.id || idx} className="px-4 py-3 space-y-1.5 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 min-w-0">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${alertStateClass(
                            item.alert_state
                          )}`}
                        >
                          {item.alert_state || "Alert"}
                        </span>
                        <span className="text-neutral-200 break-words [overflow-wrap:anywhere]">
                          {item.summary || item.message || item.description || "Alert notification"}
                        </span>
                      </div>
                      <time className="text-[11px] text-neutral-400 shrink-0">
                        {formatLocalDateTime(item.received_at || item.triggered_at)}
                      </time>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-neutral-400">
                      {item.observed_value !== null && item.observed_value !== undefined && (
                        <span>
                          Observed:{" "}
                          <strong className="font-medium text-neutral-200">
                            {formatMetricValue(item.observed_value, item.metric_unit) ||
                              String(item.observed_value)}
                          </strong>
                        </span>
                      )}
                      {item.threshold !== null && item.threshold !== undefined && (
                        <span>
                          Threshold:{" "}
                          <strong className="font-medium text-neutral-200">
                            {item.comparator ? `${item.comparator} ` : ""}
                            {formatMetricValue(item.threshold, item.metric_unit) ||
                              String(item.threshold)}
                          </strong>
                        </span>
                      )}
                      {[["Source", item.generator_url], ["Dashboard", item.dashboard_url], ["Panel", item.panel_url]].map(
                        ([label, href]) =>
                          isSafeHttpUrl(href) && (
                            <a
                              key={label}
                              href={href}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-neutral-300 hover:text-white"
                            >
                              {label}
                              <ExternalLink size={11} />
                            </a>
                          )
                      )}
                    </div>

                    <details className="text-[11px] text-neutral-400 pt-0.5">
                      <summary className="cursor-pointer select-none hover:text-white">
                        Raw alert details
                      </summary>
                      <pre className="mt-2 max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-google-border bg-black p-3 text-[11px] text-neutral-300 [overflow-wrap:anywhere]">
                        {JSON.stringify(
                          { alert: item.raw_alert, notification: item.raw_payload },
                          null,
                          2
                        )}
                      </pre>
                    </details>
                  </article>
                ))}
              </div>
            )}
          </section>

          {/* Compact Investigation History Table */}
          <section className="border-t border-google-border pt-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
                Investigation history
              </h2>
              {olderCount > 0 && (
                <button
                  type="button"
                  onClick={() => setShowAllRuns((prev) => !prev)}
                  className="text-xs text-neutral-300 hover:text-white"
                >
                  {showAllRuns
                    ? "Show recent only"
                    : `Show older runs (${olderCount})`}
                </button>
              )}
            </div>

            {settings &&
              settings.llm_api_key_configured === false &&
              selectedWorkflow !== "deterministic" && (
                <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                  No API key is configured for{" "}
                  {settings.llm_provider === "gemini"
                    ? "Google Gemini"
                    : settings.llm_provider === "nvidia"
                    ? "NVIDIA"
                    : "Groq"} in Settings.
                  Configure credentials in Settings or choose the Deterministic approach.
                </p>
              )}

            {incidentInvestigations.length === 0 ? (
              <div className="rounded-xl border border-google-border bg-black/40 px-4 py-4 text-xs text-neutral-400">
                No investigations yet. Click Investigate above to run an investigation.
              </div>
            ) : (
              <div className="rounded-xl border border-google-border bg-black/40 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-google-border text-[11px] text-neutral-400">
                    <tr>
                      <th className="px-4 py-2.5 font-medium">Investigation</th>
                      <th className="px-4 py-2.5 font-medium">Approach</th>
                      <th className="px-4 py-2.5 font-medium">Status</th>
                      <th className="px-4 py-2.5 font-medium">Duration</th>
                      <th className="px-4 py-2.5 font-medium text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-google-border/70">
                    {visibleInvestigations.map((inv) => (
                      <tr
                        key={inv.investigation_id}
                        className="hover:bg-google-hover/40 transition-colors"
                      >
                        <td className="px-4 py-2.5 font-mono font-medium text-white whitespace-nowrap">
                          {inv.display_id}
                        </td>
                        <td className="px-4 py-2.5 text-neutral-200 whitespace-nowrap">
                          {formatWorkflowLabel(inv.workflow)}
                        </td>
                        <td className="px-4 py-2.5 whitespace-nowrap">
                          <span
                            className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${executionStatusStyle(
                              inv.status
                            )}`}
                          >
                            {formatStatusLabel(inv.status)}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 font-mono text-neutral-300 whitespace-nowrap">
                          {formatDuration(inv.latency_ms)}
                        </td>
                        <td className="px-4 py-2.5 text-right whitespace-nowrap">
                          <Link
                            to={`/investigations/${inv.investigation_id}`}
                            className="inline-flex items-center gap-1 font-medium text-white hover:underline"
                          >
                            <span>View investigation</span>
                            <ArrowRight size={12} />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Linked Draft Pull Requests (when present) */}
          {linkedPrs.map((pr) => (
            <div
              key={pr.pr_number}
              className="rounded-xl border border-google-border bg-black/40 p-4 flex items-center justify-between gap-3 text-xs"
            >
              <div className="flex items-start gap-2.5">
                <GitPullRequest size={15} className="text-emerald-400 mt-0.5 shrink-0" />
                <div>
                  <div className="text-sm font-semibold text-white">
                    PR #{pr.pr_number} — {pr.title}
                  </div>
                  <div className="text-neutral-400 mt-0.5">
                    {pr.status} · Awaiting GitHub review
                  </div>
                </div>
              </div>
              {pr.url && (
                <a
                  href={pr.url}
                  target="_blank"
                  rel="noreferrer"
                  aria-label={`Open PR #${pr.pr_number} on GitHub`}
                  className="text-neutral-400 hover:text-white"
                >
                  <ExternalLink size={14} />
                </a>
              )}
            </div>
          ))}

          {/* Incident Resolution Actions */}
          {error && (
            <p role="alert" className="text-sm text-red-300">
              {error}
            </p>
          )}
          <div className="pt-1 flex flex-col sm:flex-row gap-2.5">
            {!isResolved ? (
              <>
                <button
                  type="button"
                  onClick={() => changeStatus("resolved")}
                  className="flex-1 rounded-xl border border-google-border bg-black py-2.5 px-4 text-sm font-medium text-white hover:bg-google-hover transition-colors"
                >
                  Mark incident resolved
                </button>
                <button
                  type="button"
                  onClick={() => changeStatus("closed")}
                  className="rounded-xl border border-google-border bg-black py-2.5 px-5 text-sm font-medium text-neutral-300 hover:text-white hover:bg-google-hover transition-colors"
                >
                  Close
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => changeStatus("open")}
                className="flex-1 rounded-xl border border-google-border bg-black py-2.5 px-4 text-sm font-medium text-white hover:bg-google-hover transition-colors"
              >
                Reopen incident
              </button>
            )}
          </div>
        </div>
      </main>
    </AppLayout>
  );
}

export default IncidentDetailPage;
