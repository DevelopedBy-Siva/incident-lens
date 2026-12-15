import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { incidentsAPI } from "../services/api";
import {
  ArrowLeft,
  ArrowRight,
  ExternalLink,
  GitPullRequest,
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

function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { updateIncidentStatus, triggerInvestigation, loading, loadError } = useAppData();
  const [incident, setIncident] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    incidentsAPI.get(id)
      .then((response) => { if (active) setIncident(response.data); })
      .catch((requestError) => {
        if (active) setError(requestError.response?.data?.detail || "Could not load this incident.");
      });
    return () => { active = false; };
  }, [id]);

  if (!incident) {
    return (
      <AppLayout>
        <div className="max-w-4xl mx-auto px-4 py-12 text-sm text-google-muted">
          {error || loadError || (loading ? "Loading incident…" : "Incident not found.")}
        </div>
      </AppLayout>
    );
  }

  const sev = SEVERITY_BADGE[incident.priority] || SEVERITY_BADGE.P3;
  const linkedPrs = incident.linked_prs || [];
  const incidentInvestigations = incident.investigations || [];
  const timelineItems = incident.alert_timeline || [];

  const firstDetectedLabel = incident.first_seen
    ? new Date(incident.first_seen).toLocaleTimeString([], {
        hour: "numeric",
        minute: "2-digit",
      })
    : "—";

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
      <main className="max-w-4xl mx-auto px-4 sm:px-6 pt-8 pb-16 space-y-6">
        <div className="rounded-2xl border border-google-border bg-google-surface p-6 space-y-6">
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
              <h1 className="text-2xl font-semibold tracking-tight text-white">
                {incident.title}
              </h1>
              <p className="text-xs text-google-muted mt-1">
                {incident.source}
              </p>
            </div>
          </div>

          {/* 2x2 Alert Metadata */}
          <div className="grid grid-cols-2 gap-y-4 gap-x-8 text-xs">
            <div>
              <div className="text-google-muted">Detected by</div>
              <div className="text-sm font-medium text-white mt-0.5">
                {incident.monitor_name || incident.source}
              </div>
            </div>
            <div>
              <div className="text-google-muted">First detected</div>
              <div className="text-sm font-medium text-white mt-0.5">
                {firstDetectedLabel}
              </div>
            </div>
            <div>
              <div className="text-google-muted">Alert condition</div>
              <div className="text-sm font-medium text-white mt-0.5">
                {incident.detection_rule || "Not provided by the alert source"}
              </div>
            </div>
            <div>
              <div className="text-google-muted">Occurrences</div>
              <div className="text-sm font-medium text-white mt-0.5">{incident.count}</div>
            </div>
          </div>

          {/* Numbered Incident Timeline */}
          <div className="space-y-3 pt-2">
            {timelineItems.length === 0 && <p className="text-xs text-google-muted">No alert timeline recorded.</p>}
            {timelineItems.map((item, idx) => (
              <div key={idx} className="flex gap-3 text-xs">
                <div className="flex flex-col items-center">
                  <span className="text-google-muted font-mono w-4 text-center">
                    {idx + 1}
                  </span>
                  {idx < timelineItems.length - 1 && (
                    <div className="w-px flex-1 bg-google-border my-1" />
                  )}
                </div>
                <div className="pb-2">
                  <div className="text-sm text-white">{item.message || item.monitor_name || item.alert_state}</div>
                  <div className="text-[11px] text-google-muted mt-0.5">
                    {item.triggered_at ? new Date(item.triggered_at).toLocaleString() : ""}
                  </div>
                </div>
              </div>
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

                      <div className="text-sm font-semibold text-white">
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
