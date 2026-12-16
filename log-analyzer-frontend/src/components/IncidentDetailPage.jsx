import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { incidentsAPI } from "../services/api";
import { formatLocalDateTime, formatMetricValue, isSafeHttpUrl } from "../utils/dateTime";
import {
  ArrowLeft,
  ArrowRight,
  ExternalLink,
  GitPullRequest,
  Loader2,
  Plus,
} from "lucide-react";

const SEVERITY_BADGE = {
  P1: { label: "Critical", cls: "bg-red-500/15 text-red-400 border-red-500/30" },
  P2: { label: "High", cls: "bg-orange-500/15 text-orange-300 border-orange-500/30" },
  P3: { label: "Medium", cls: "bg-amber-500/15 text-amber-300 border-amber-500/30" },
  P4: { label: "Low", cls: "bg-neutral-800 text-neutral-300 border-neutral-700" },
};

function formatDuration(ms) {
  if (!ms) return "—";
  return `${Math.round(ms / 1000)} seconds`;
}

function alertStateClass(state) {
  if (["Firing", "Alert", "Critical"].includes(state)) return "border-red-500/30 bg-red-500/10 text-red-300";
  if (["Resolved", "Recovered"].includes(state)) return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
  if (["Warning", "Warn", "Pending"].includes(state)) return "border-amber-500/30 bg-amber-500/10 text-amber-300";
  return "border-google-border bg-black/30 text-google-muted";
}

function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { updateIncidentStatus, triggerInvestigation } = useAppData();
  const [incident, setIncident] = useState(null);
  const [loadedIncidentId, setLoadedIncidentId] = useState(null);
  const [incidentLoading, setIncidentLoading] = useState(true);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    setIncident(null);
    setLoadedIncidentId(null);
    setIncidentLoading(true);
    setError("");
    incidentsAPI.get(id)
      .then((response) => {
        if (active) {
          setIncident(response.data);
          setLoadedIncidentId(id);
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
    return () => { active = false; };
  }, [id]);

  const incidentIsCurrent = loadedIncidentId === id;
  if (!incidentIsCurrent || incidentLoading) {
    return (
      <AppLayout>
        <div className="flex min-h-[60vh] flex-col items-center justify-center gap-3 text-sm text-google-muted" role="status">
          <Loader2 size={30} className="animate-spin text-google-muted" aria-hidden="true" />
          <span>Loading incident…</span>
        </div>
      </AppLayout>
    );
  }

  if (!incident) {
    return (
      <AppLayout>
        <div className="max-w-4xl mx-auto px-4 py-12 text-sm text-google-muted">
          {error || "Incident not found."}
        </div>
      </AppLayout>
    );
  }

  const sev = SEVERITY_BADGE[incident.priority] || SEVERITY_BADGE.P3;
  const linkedPrs = incident.linked_prs || [];
  const incidentInvestigations = incident.investigations || [];
  const timelineItems = incident.alert_timeline || [];

  const firstDetectedLabel = formatLocalDateTime(incident.first_seen);
  const lastObservedLabel = formatLocalDateTime(incident.last_seen);
  const latestMetric = incident.latest_metric || {};
  const latestMetricValue = formatMetricValue(latestMetric.value, latestMetric.unit);
  const thresholdValue = formatMetricValue(latestMetric.threshold, latestMetric.unit);

  const isResolved = ["resolved", "closed"].includes(incident.status);

  const changeStatus = async (status) => {
    try {
      await updateIncidentStatus(incident.id, status);
      setIncident((value) => ({ ...value, status }));
    } catch (requestError) {
      setError(requestError.response?.data?.detail || "Could not update incident status.");
    }
  };

  const handleTrigger = async () => {
    setBusy(true);
    setError("");
    try {
      const invId = await triggerInvestigation(incident.id);
      if (invId) navigate(`/investigations/${invId}`);
    } catch (requestError) {
      setError(requestError.response?.data?.detail || "Could not start the investigation.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <AppLayout>
      <main className="mx-auto w-full min-w-0 max-w-4xl px-4 sm:px-6 pt-8 pb-16 space-y-6">
        <div className="min-w-0 rounded-2xl border border-google-border bg-google-surface p-6 space-y-6">
          {/* Breadcrumb & Header */}
          <div className="space-y-3 border-b border-google-border pb-5">
            <Link
              to="/incidents"
              className="inline-flex items-center gap-1.5 text-xs text-google-muted hover:text-white"
            >
              <ArrowLeft size={13} />
              <span>Incidents / {incident.display_id || incident.id}</span>
            </Link>

            <div className="flex items-center gap-2.5 flex-wrap">
              <span
                className={`rounded-full border px-2.5 py-0.5 text-xs font-medium ${sev.cls}`}
              >
                {sev.label}
              </span>
              <span className="text-xs font-medium capitalize text-google-muted">
                {incident.status}
              </span>
            </div>

            <div>
              <h1 className="break-words text-2xl font-semibold tracking-tight text-white">
                {incident.title}
              </h1>
              <p className="text-xs text-google-muted mt-1">
                Service: {incident.source} · Provider: {incident.alert_provider || "Alert source"}
              </p>
            </div>
          </div>

          {/* Alert Metadata */}
          <div className="grid min-w-0 grid-cols-1 gap-x-8 gap-y-4 text-xs sm:grid-cols-2">
            <div className="min-w-0">
              <div className="text-google-muted">Alert name</div>
              <div className="mt-0.5 break-words text-sm font-medium text-white [overflow-wrap:anywhere]">
                {incident.monitor_name || incident.source}
              </div>
            </div>
            <div className="min-w-0">
              <div className="text-google-muted">First detected</div>
              <div className="mt-0.5 break-words text-sm font-medium text-white [overflow-wrap:anywhere]">
                {firstDetectedLabel}
              </div>
            </div>
            <div className="min-w-0">
              <div className="text-google-muted">Last observed</div>
              <div className="mt-0.5 break-words text-sm font-medium text-white [overflow-wrap:anywhere]">
                {lastObservedLabel}
              </div>
            </div>
            <div className="min-w-0">
              <div className="text-google-muted">Alert condition</div>
              <div className="mt-0.5 break-words text-sm font-medium text-white [overflow-wrap:anywhere]">
                {incident.detection_rule || incident.alert_summary || "Not provided by the alert source"}
              </div>
            </div>
            <div className="min-w-0">
              <div className="text-google-muted">Occurrences</div>
              <div className="text-sm font-medium text-white mt-0.5">{incident.count}</div>
            </div>
            {incident.alert_state && (
              <div className="min-w-0">
                <div className="text-google-muted">Current alert state</div>
                <div className="mt-1">
                  <span className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-medium ${alertStateClass(incident.alert_state)}`}>
                    {incident.alert_state}
                  </span>
                </div>
              </div>
            )}
            {latestMetricValue !== null && (
              <div className="min-w-0">
                <div className="text-google-muted">Latest observed value{latestMetric.name ? ` · ${latestMetric.name}` : ""}</div>
                <div className="mt-0.5 break-words text-sm font-medium text-white [overflow-wrap:anywhere]">
                  {latestMetricValue}
                </div>
              </div>
            )}
            {thresholdValue !== null && (
              <div className="min-w-0">
                <div className="text-google-muted">Configured threshold</div>
                <div className="mt-0.5 text-sm font-medium text-white">
                  {latestMetric.comparator ? `${latestMetric.comparator} ` : ""}{thresholdValue}
                </div>
              </div>
            )}
            {incident.folder && (
              <div className="min-w-0">
                <div className="text-google-muted">Grafana folder</div>
                <div className="mt-0.5 text-sm font-medium text-white">{incident.folder}</div>
              </div>
            )}
          </div>

          {/* Alert Timeline */}
          <div className="min-w-0 space-y-3 pt-2">
            <h2 className="text-sm font-semibold text-white">Alert timeline</h2>
            {timelineItems.length === 0 && <p className="text-xs text-google-muted">No alert timeline recorded.</p>}
            {timelineItems.map((item, idx) => (
              <article key={item.id || idx} className="min-w-0 rounded-xl border border-google-border bg-black/30 p-4 space-y-3">
                <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
                  <span className={`inline-flex rounded-full border px-2.5 py-1 text-[11px] font-medium ${alertStateClass(item.alert_state)}`}>
                    {item.alert_state || "Alert"}
                  </span>
                  <time className="text-[11px] text-google-muted">
                    {formatLocalDateTime(item.received_at || item.triggered_at)}
                  </time>
                </div>
                <div className="break-words text-sm text-white [overflow-wrap:anywhere]">
                  {item.summary || item.message || item.description || "Alert notification"}
                </div>
                {((item.observed_value !== null && item.observed_value !== undefined) || (item.threshold !== null && item.threshold !== undefined)) && (
                  <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-google-muted">
                    {item.observed_value !== null && item.observed_value !== undefined && (
                      <span>Observed: <strong className="font-medium text-white">{formatMetricValue(item.observed_value, item.metric_unit) || String(item.observed_value)}</strong></span>
                    )}
                    {item.threshold !== null && item.threshold !== undefined && (
                      <span>Threshold: <strong className="font-medium text-white">{item.comparator ? `${item.comparator} ` : ""}{formatMetricValue(item.threshold, item.metric_unit) || String(item.threshold)}</strong></span>
                    )}
                  </div>
                )}
                {(item.generator_url || item.dashboard_url || item.panel_url) && (
                  <div className="flex flex-wrap gap-4 text-xs">
                    {[["Source", item.generator_url], ["Dashboard", item.dashboard_url], ["Panel", item.panel_url]].map(([label, href]) => (
                      isSafeHttpUrl(href) && (
                        <a key={label} href={href} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-google-blue hover:underline">
                          {label}<ExternalLink size={12} />
                        </a>
                      )
                    ))}
                  </div>
                )}
                <details className="text-xs text-google-muted">
                  <summary className="cursor-pointer select-none hover:text-white">Raw alert details</summary>
                  <pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-google-border bg-black p-3 text-[11px] text-neutral-300 [overflow-wrap:anywhere]">
                    {JSON.stringify({ alert: item.raw_alert, notification: item.raw_payload }, null, 2)}
                  </pre>
                </details>
              </article>
            ))}
          </div>

          {/* Investigations Section */}
          <div className="border-t border-google-border pt-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">
                Investigations
              </h2>
              <button
                type="button"
                onClick={handleTrigger}
                disabled={busy}
                className="inline-flex items-center gap-1 text-xs font-medium text-google-muted hover:text-white transition-colors"
              >
                <Plus size={13} />
                <span>{busy ? "Starting…" : "Investigate"}</span>
              </button>
            </div>

            {incidentInvestigations.length === 0 ? (
              <div className="rounded-xl border border-google-border bg-black p-4 text-xs text-google-muted">
                No investigations yet. Click Reinvestigate to run a bounded read-only investigation.
              </div>
            ) : (
              <div className="space-y-3">
                {incidentInvestigations.map((inv) => {
                  return (
                    <div
                      key={inv.investigation_id}
                      className="rounded-xl border border-google-border bg-black p-4 space-y-2.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="text-google-muted font-mono">
                          {inv.display_id} · {inv.workflow}
                        </span>
                        <span className="rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-0.5 text-[11px] font-medium text-emerald-400 capitalize">
                          {inv.status}
                        </span>
                      </div>

                      <div className="break-words text-sm font-semibold text-white [overflow-wrap:anywhere]">
                        {inv.root_cause || inv.summary || "Investigation report not available yet."}
                      </div>

                      <div className="text-xs text-google-muted">
                        {inv.diagnosis_status || "Diagnosis pending"}
                      </div>

                      <div className="pt-1 flex items-center justify-between gap-2 text-xs">
                        <span className="text-google-muted">
                          {formatDuration(inv.latency_ms)}
                        </span>
                        <Link
                          to={`/investigations/${inv.investigation_id}`}
                          className="inline-flex items-center gap-1 font-medium text-white hover:underline"
                        >
                          <span>View investigation</span>
                          <ArrowRight size={13} />
                        </Link>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {/* Linked Draft Pull Requests */}
          {linkedPrs.map((pr) => (
            <div
              key={pr.pr_number}
              className="rounded-xl border border-google-border bg-black p-4 flex items-center justify-between gap-3 text-xs"
            >
              <div className="flex items-start gap-2.5">
                <GitPullRequest size={15} className="text-emerald-400 mt-0.5 shrink-0" />
                <div>
                  <div className="text-sm font-semibold text-white">
                    PR #{pr.pr_number} — {pr.title}
                  </div>
                  <div className="text-google-muted mt-0.5">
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
                  className="text-google-muted hover:text-white"
                >
                  <ExternalLink size={14} />
                </a>
              )}
            </div>
          ))}

          {/* Resolve / Close / Reopen Actions */}
          {error && <p role="alert" className="text-sm text-red-300">{error}</p>}
          <div className="pt-2 flex flex-col sm:flex-row gap-2.5">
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
                  className="rounded-xl border border-google-border bg-black py-2.5 px-5 text-sm font-medium text-google-muted hover:text-white hover:bg-google-hover transition-colors"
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
