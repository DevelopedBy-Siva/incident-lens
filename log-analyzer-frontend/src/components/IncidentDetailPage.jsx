import React from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useMockStore } from "../data/MockStoreContext";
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

const DEFAULT_SERIES = [
  { label: "10:05", value: 1.5 },
  { label: "10:10", value: 2.2 },
  { label: "10:15", value: 6.8 },
  { label: "10:20", value: 12.2 },
  { label: "10:25", value: 14.2 },
];

function ErrorRateChart({ series }) {
  const points = series && series.length >= 2 ? series : DEFAULT_SERIES;
  const maxVal = Math.max(16, ...points.map((p) => Number(p.value || 0)));
  const width = 640;
  const height = 180;
  const padLeft = 36;
  const padRight = 16;
  const padTop = 14;
  const padBottom = 18;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const coords = points.map((pt, idx) => {
    const x = padLeft + (idx / Math.max(1, points.length - 1)) * innerW;
    const y = padTop + innerH - (Number(pt.value || 0) / maxVal) * innerH;
    return { x, y, label: pt.label, value: pt.value };
  });

  const polyline = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");
  const gridTicks = [4, 8, 12, 16];

  return (
    <div className="space-y-2">
      <div className="text-xs font-medium text-white">Error rate</div>
      <div className="w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-44"
          role="img"
          aria-label="Incident error rate chart"
        >
          {gridTicks.map((tick) => {
            const y = padTop + innerH - (tick / maxVal) * innerH;
            return (
              <g key={tick}>
                <line
                  x1={padLeft}
                  y1={y}
                  x2={width - padRight}
                  y2={y}
                  stroke="#26262b"
                  strokeDasharray="3 4"
                  strokeWidth="1"
                />
                <text
                  x={padLeft - 8}
                  y={y + 3}
                  textAnchor="end"
                  fill="#8e8e93"
                  fontSize="10"
                >
                  {tick}%
                </text>
              </g>
            );
          })}
          <polyline
            fill="none"
            stroke="#3b82f6"
            strokeWidth="2"
            strokeLinejoin="round"
            strokeLinecap="round"
            points={polyline}
          />
          {coords.map((c, idx) => (
            <circle
              key={idx}
              cx={c.x}
              cy={c.y}
              r="3.2"
              fill="#3b82f6"
              stroke="#1d4ed8"
              strokeWidth="1"
            />
          ))}
        </svg>
      </div>
    </div>
  );
}

function formatDuration(ms) {
  if (!ms) return "—";
  return `${Math.round(ms / 1000)} seconds`;
}

function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const {
    incidents,
    investigations,
    updateIncidentStatus,
    triggerInvestigation,
  } = useMockStore();

  const incident =
    incidents.find((item) => item.id === id) || incidents[0] || null;

  if (!incident) {
    return (
      <AppLayout>
        <div className="max-w-4xl mx-auto px-4 py-12 text-sm text-google-muted">
          Incident not found.
        </div>
      </AppLayout>
    );
  }

  const sev = SEVERITY_BADGE[incident.priority] || SEVERITY_BADGE.P3;
  const linkedPrs = incident.linked_prs || [];
  const incidentInvestigations = (incident.investigation_ids || [])
    .map((invId) => investigations[invId])
    .filter(Boolean);

  const timelineItems =
    incident.incident_timeline && incident.incident_timeline.length > 0
      ? incident.incident_timeline
      : (incident.alert_timeline || []).map((evt, idx) => ({
          step: idx + 1,
          title: evt.message || evt.monitor_name,
          time: new Date(evt.triggered_at).toLocaleTimeString([], {
            hour: "numeric",
            minute: "2-digit",
          }),
        }));

  const firstDetectedLabel = incident.first_seen
    ? new Date(incident.first_seen).toLocaleTimeString([], {
        hour: "numeric",
        minute: "2-digit",
      })
    : "—";

  const isResolved = ["resolved", "closed"].includes(incident.status);

  const handleTrigger = () => {
    const invId = triggerInvestigation(incident.id);
    if (invId) {
      navigate(`/investigations/${invId}`);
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
                {incident.provider || "Grafana"}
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
                {incident.detection_rule || "Threshold exceeded"}
              </div>
            </div>
            <div>
              <div className="text-google-muted">Current error rate</div>
              <div className="text-sm font-medium text-white mt-0.5">
                {incident.current_error_rate || "14.2%"}
              </div>
            </div>
          </div>

          {/* Error Rate Line Chart */}
          <ErrorRateChart series={incident.error_rate_series} />

          {/* Numbered Incident Timeline */}
          <div className="space-y-3 pt-2">
            {timelineItems.map((item, idx) => (
              <div key={idx} className="flex gap-3 text-xs">
                <div className="flex flex-col items-center">
                  <span className="text-google-muted font-mono w-4 text-center">
                    {item.step}
                  </span>
                  {idx < timelineItems.length - 1 && (
                    <div className="w-px flex-1 bg-google-border my-1" />
                  )}
                </div>
                <div className="pb-2">
                  <div className="text-sm text-white">{item.title}</div>
                  <div className="text-[11px] text-google-muted mt-0.5">
                    {item.time}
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
                className="inline-flex items-center gap-1 text-xs font-medium text-google-muted hover:text-white transition-colors"
              >
                <Plus size={13} />
                <span>Reinvestigate</span>
              </button>
            </div>

            {incidentInvestigations.length === 0 ? (
              <div className="rounded-xl border border-google-border bg-black p-4 text-xs text-google-muted">
                No investigations yet. Click Reinvestigate to run a bounded read-only investigation.
              </div>
            ) : (
              <div className="space-y-3">
                {incidentInvestigations.map((inv) => {
                  const evCount = (inv.report?.supporting_evidence_ids || inv.evidence || []).length;
                  const toolCalls = inv.metrics?.tool_calls ?? (inv.tool_events || []).length;
                  return (
                    <div
                      key={inv.investigation_id}
                      className="rounded-xl border border-google-border bg-black p-4 space-y-2.5"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="text-google-muted font-mono">
                          {inv.display_id} · {inv.workflow === "agentic" ? "Automatic" : inv.workflow}
                        </span>
                        <span className="rounded-full bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-0.5 text-[11px] font-medium text-emerald-400 capitalize">
                          {inv.status}
                        </span>
                      </div>

                      <div className="text-sm font-semibold text-white">
                        {inv.report?.root_cause || inv.report?.summary}
                      </div>

                      <div className="text-xs text-google-muted">
                        {evCount} supporting evidence records · {toolCalls} tool calls
                      </div>

                      <div className="pt-1 flex items-center justify-between gap-2 text-xs">
                        <span className="text-google-muted">
                          {formatDuration(inv.metrics?.latency_ms)} · $
                          {Number(inv.metrics?.estimated_cost_usd || 0).toFixed(3)}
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
          <div className="pt-2 flex flex-col sm:flex-row gap-2.5">
            {!isResolved ? (
              <>
                <button
                  type="button"
                  onClick={() => updateIncidentStatus(incident.id, "resolved")}
                  className="flex-1 rounded-xl border border-google-border bg-black py-2.5 px-4 text-sm font-medium text-white hover:bg-google-hover transition-colors"
                >
                  Mark incident resolved
                </button>
                <button
                  type="button"
                  onClick={() => updateIncidentStatus(incident.id, "closed")}
                  className="rounded-xl border border-google-border bg-black py-2.5 px-5 text-sm font-medium text-google-muted hover:text-white hover:bg-google-hover transition-colors"
                >
                  Close
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => updateIncidentStatus(incident.id, "open")}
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
