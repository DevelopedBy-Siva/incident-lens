import React, { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { incidentsAPI, investigationsAPI } from "../services/api";
import { formatLocalDateTime, formatMetricValue, isSafeHttpUrl } from "../utils/dateTime";
import { incidentSeverityPalette, incidentStatusClass } from "../utils/incidentStatus";
import {
  executionStatusStyle,
  formatDuration,
  formatStatusLabel,
  formatWorkflowLabel,
} from "../utils/investigationPresentation";
import {
  ArrowLeft,
  ArrowRight,
  Loader2,
  Play,
  Activity,
  ExternalLink,
} from "lucide-react";

const RECENT_INVESTIGATIONS_LIMIT = 5;

const SEVERITY_BADGE = incidentSeverityPalette;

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

function formatAlertChartTime(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(date);
}

function IncidentDetailPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { updateIncidentStatus, triggerInvestigation, settings } = useAppData();
  const [incident, setIncident] = useState(null);
  const [loadedIncidentId, setLoadedIncidentId] = useState(null);
  const [incidentLoading, setIncidentLoading] = useState(true);
  const [showAllRuns, setShowAllRuns] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [statusAction, setStatusAction] = useState(null);
  const [hoveredAlertPoint, setHoveredAlertPoint] = useState(null);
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
  const incidentInvestigations = incident.investigations || [];
  const timelineItems = incident.alert_timeline || [];
  const latestMetric = incident.latest_metric || {};
  const firingMetric = incident.firing_metric || {};
  const firstFiringEvent = [...timelineItems].reverse().find((item) =>
    ["firing", "alert"].includes(String(item.alert_state || "").toLowerCase())
  );
  const displayFiringMetric = Object.keys(firingMetric).length
    ? firingMetric
    : firstFiringEvent
      ? {
          name: firstFiringEvent.metric_name,
          unit: firstFiringEvent.metric_unit,
          value: firstFiringEvent.observed_value,
          comparator: firstFiringEvent.comparator,
          threshold: firstFiringEvent.threshold,
          received_at: firstFiringEvent.received_at,
        }
      : {};
  const recoveryEvent = timelineItems.find((item) =>
    ["resolved", "recovered"].includes(String(item.alert_state || "").toLowerCase())
  );
  const recoveryAt = recoveryEvent?.ends_at || null;
  const firingObservations = timelineItems
    .filter((item) => ["firing", "alert"].includes(String(item.alert_state || "").toLowerCase()))
    .map((item) => ({ item, value: Number.parseFloat(item.observed_value) }))
    .filter((entry) => Number.isFinite(entry.value));
  const peakFiringObservation = firingObservations.reduce(
    (peak, entry) => (!peak || entry.value > peak.value ? entry : peak),
    null
  );
  const alertSeries = timelineItems
    .slice()
    .reverse()
    .map((item, index) => {
      const value = Number.parseFloat(item.observed_value);
      const threshold = Number.parseFloat(item.threshold);
      const timestamp = item.received_at;
      return {
        item,
        index,
        value,
        threshold,
        timestamp,
      };
    })
    .filter((point) => Number.isFinite(point.value));
  const chartValues = alertSeries.map((point) => point.value);
  const chartThreshold = Number.parseFloat(latestMetric.threshold ?? displayFiringMetric.threshold);
  if (Number.isFinite(chartThreshold) && (chartThreshold >= 0 || chartValues.some((value) => value < 0))) {
    chartValues.push(chartThreshold);
  }
  const chartMin = chartValues.length ? Math.min(...chartValues) : 0;
  const chartMax = chartValues.length ? Math.max(...chartValues) : 1;
  const chartPadding = chartMax === chartMin ? Math.max(Math.abs(chartMax) * 0.1, 1) : (chartMax - chartMin) * 0.12;
  const chartLow = chartMin >= 0 ? 0 : chartMin - chartPadding;
  const chartHigh = chartMax === chartMin ? chartMax + chartPadding : chartMax + chartPadding;
  const chartX = (index) =>
    alertSeries.length < 2 ? 500 : 34 + (index / (alertSeries.length - 1)) * 932;
  const chartY = (value) => 132 - ((value - chartLow) / (chartHigh - chartLow)) * 104;
  const chartPoints = alertSeries.map((point, index) => ({
    x: chartX(index),
    y: chartY(point.value),
  }));
  const chartPath = chartPoints.reduce((path, point, index) => {
    if (index === 0) return `M${point.x},${point.y}`;
    const previous = chartPoints[index - 1];
    const beforePrevious = chartPoints[index - 2] || previous;
    const next = chartPoints[index + 1] || point;
    const firstControlX = previous.x + (point.x - beforePrevious.x) / 6;
    const firstControlY = previous.y + (point.y - beforePrevious.y) / 6;
    const secondControlX = point.x - (next.x - previous.x) / 6;
    const secondControlY = point.y - (next.y - previous.y) / 6;
    return `${path} C${firstControlX},${firstControlY} ${secondControlX},${secondControlY} ${point.x},${point.y}`;
  }, "");
  const chartAreaPath = chartPoints.length
    ? `${chartPath} L${chartPoints[chartPoints.length - 1].x},140 L${chartPoints[0].x},140 Z`
    : "";
  const detectionTime = timelineItems.length
    ? timelineItems.find((item) => item.starts_at)?.starts_at
    : incident.first_seen;
  const detectedLabel = detectionTime ? formatLocalDateTime(detectionTime) : "Unavailable";
  const latestMetricValue = formatMetricValue(latestMetric.value, latestMetric.unit);
  const firingMetricValue = formatMetricValue(displayFiringMetric.value, displayFiringMetric.unit);
  const thresholdValue = formatMetricValue(displayFiringMetric.threshold, displayFiringMetric.unit);
  const alertCondition =
    incident.detection_rule || incident.alert_summary || "Not provided by the alert source";
  const alertConditionLabel =
    displayFiringMetric.name && thresholdValue !== null
      ? `${displayFiringMetric.name} ${displayFiringMetric.comparator || ""} ${thresholdValue}`.trim()
      : alertCondition;
  const alertStateLabel =
    String(incident.alert_state || "").toLowerCase() === "resolved"
      ? "Alert recovered"
      : incident.alert_state
        ? `Alert ${String(incident.alert_state).toLowerCase()}`
        : "Alert state unavailable";

  const isResolved = ["resolved", "closed"].includes(incident.status);
  const incidentBadgeClass = isResolved
    ? "border-sky-400/25 bg-sky-400/10 text-sky-300"
    : incidentStatusClass(incident.status);
  const visibleInvestigations = showAllRuns
    ? incidentInvestigations
    : incidentInvestigations.slice(0, RECENT_INVESTIGATIONS_LIMIT);
  const olderCount = Math.max(0, incidentInvestigations.length - RECENT_INVESTIGATIONS_LIMIT);
  const investigationIsActive = ["queued", "running"].includes(activeInvestigationStatus);
  const investigationIsFinished = Boolean(
    activeInvestigationId && activeInvestigationStatus && !investigationIsActive
  );

  const changeStatus = async (status) => {
    if (statusAction) return;
    setStatusAction(status);
    setError("");
    try {
      await updateIncidentStatus(incident.id, status);
      setIncident((value) => ({ ...value, status }));
    } catch (requestError) {
      setError(requestError.response?.data?.detail || "Could not update incident status.");
    } finally {
      setStatusAction(null);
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
      const invId = await triggerInvestigation(incident.id, "agentic");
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

              <div className="flex flex-wrap items-center justify-end gap-2 text-xs">
                <span className={`rounded-full border px-2.5 py-0.5 font-medium ${sev.badge}`}>
                  {sev.label}
                </span>
                <span className={`rounded-full border px-2.5 py-0.5 font-medium ${alertStateClass(incident.alert_state)}`}>
                  {alertStateLabel}
                </span>
                <span className={`rounded-full border px-2.5 py-0.5 font-medium capitalize ${incidentBadgeClass}`}>
                  Incident: {incident.status}
                </span>
              </div>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
              <div className="min-w-0 space-y-1">
                <h1 className="break-words text-2xl sm:text-3xl font-semibold tracking-[-0.025em] text-google-text">
                  {incident.title}
                </h1>
                <p className="text-xs text-neutral-400">
                  Service: <span className="text-neutral-200">{incident.telemetry_service || incident.source}</span>
                  {incident.application_operation && (
                    <span> · operation: <span className="text-neutral-200">{incident.application_operation}</span></span>
                  )}
                  {incident.alert_service_label && incident.alert_service_label !== incident.telemetry_service && (
                    <span> · alert label: <span className="text-neutral-200">{incident.alert_service_label}</span></span>
                  )}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleTrigger}
                  disabled={busy || investigationIsActive}
                  title={activeInvestigationStatus === "queued" ? "Investigation accepted and queued" : undefined}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-xs font-normal text-black hover:bg-neutral-200 transition-colors disabled:opacity-60"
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

          {error && (
            <p role="alert" className="-mt-3 text-sm text-red-300">
              {error}
            </p>
          )}

          <dl className="grid grid-cols-1 gap-x-8 gap-y-5 pb-2 sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="text-[11px] font-normal uppercase tracking-wider text-neutral-400">Detection time</dt>
              <dd className="mt-1 text-sm font-normal text-neutral-100">{detectedLabel}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-[11px] font-normal uppercase tracking-wider text-neutral-400">Recovery notification</dt>
              <dd className="mt-1 text-sm font-normal text-neutral-100">
                {recoveryAt ? formatLocalDateTime(recoveryAt) : "Unavailable"}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-[11px] font-normal uppercase tracking-wider text-neutral-400">First firing value</dt>
              <dd className="mt-1 text-xl font-normal text-red-400">
                {firingMetricValue ?? "Unavailable"}
                {thresholdValue !== null && (
                  <span className="ml-2 text-xs font-normal text-neutral-400">
                    threshold {displayFiringMetric.comparator ? `${displayFiringMetric.comparator} ` : ""}{thresholdValue}
                  </span>
                )}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-[11px] font-normal uppercase tracking-wider text-neutral-400">Latest recorded value</dt>
              <dd className="mt-1 text-xl font-normal text-white">{latestMetricValue ?? "Unavailable"}</dd>
            </div>
            <div className="min-w-0">
              <dt className="text-[11px] font-normal uppercase tracking-wider text-neutral-400">Peak recorded alert value</dt>
              <dd className="mt-1 text-xl font-normal text-white">
                {peakFiringObservation
                  ? formatMetricValue(peakFiringObservation.value, peakFiringObservation.item.metric_unit || displayFiringMetric.unit) || String(peakFiringObservation.value)
                  : "Unavailable"}
              </dd>
            </div>
            <div className="min-w-0">
              <dt className="text-[11px] font-normal uppercase tracking-wider text-neutral-400">Alert condition</dt>
              <dd className="mt-1 break-words text-sm font-normal text-neutral-100 [overflow-wrap:anywhere]">
                {alertConditionLabel}
              </dd>
            </div>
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
              <div className="space-y-3">
                {alertSeries.length > 0 && (
                  <div className="rounded-xl border border-google-border bg-black/35 p-4">
                    <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
                      <div>
                        <h3 className="text-sm font-medium text-neutral-100">
                          {latestMetric.name || "Recorded alert value"} observations
                        </h3>
                        <p className="mt-0.5 text-[11px] text-neutral-400">
                          {alertSeries.length} recorded {alertSeries.length === 1 ? "notification value" : "notification values"}
                        </p>
                      </div>
                      <div className="text-right">
                        <div className="font-mono text-lg font-normal text-white">
                          {latestMetricValue || "—"}
                        </div>
                        <div className="text-[10px] text-neutral-500">latest recorded</div>
                      </div>
                    </div>

                    <div className="overflow-hidden rounded-lg border border-google-border/70 bg-black/30 px-2 pt-2">
                      <svg
                        viewBox="0 0 1000 170"
                        className="h-36 w-full overflow-visible sm:h-44"
                        role="img"
                        aria-label={`${latestMetric.name || "Alert metric"}: ${alertSeries.length} recorded notification values`}
                        preserveAspectRatio="none"
                      >
                        <defs>
                          <linearGradient id="alertTrendFill" x1="0" x2="0" y1="0" y2="1">
                            <stop offset="0%" stopColor="#60a5fa" stopOpacity="0.25" />
                            <stop offset="100%" stopColor="#60a5fa" stopOpacity="0" />
                          </linearGradient>
                        </defs>
                        {[0, 1, 2].map((line) => {
                          const y = 28 + line * 52;
                          return <line key={line} x1="30" x2="970" y1={y} y2={y} stroke="rgba(163,163,163,0.12)" strokeDasharray="3 6" />;
                        })}
                        <text x="4" y="23" fill="#737373" fontSize="10">
                          {formatMetricValue(chartHigh, latestMetric.unit) || chartHigh}
                        </text>
                        <text x="4" y="137" fill="#737373" fontSize="10">
                          {formatMetricValue(chartLow, latestMetric.unit) || chartLow}
                        </text>
                        <path d={chartAreaPath} fill="url(#alertTrendFill)" />
                        <path d={chartPath} fill="none" stroke="#60a5fa" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
                        {Number.isFinite(chartThreshold) && chartThreshold >= chartLow && chartThreshold <= chartHigh && (
                          <line
                            x1="30"
                            x2="970"
                            y1={chartY(chartThreshold)}
                            y2={chartY(chartThreshold)}
                            stroke="#fbbf24"
                            strokeDasharray="5 5"
                          />
                        )}
                        {alertSeries.map((point, index) => {
                          const resolved = ["resolved", "recovered"].includes(String(point.item.alert_state || "").toLowerCase());
                          const fill = resolved ? "#34d399" : "#f87171";
                          const pointState = resolved ? "Recovered" : point.item.alert_state || "Firing";
                          const pointValue = formatMetricValue(point.value, point.item.metric_unit) || point.value;
                          const pointTimestamp = point.timestamp
                            ? `Notification received ${formatLocalDateTime(point.timestamp)}`
                            : "Notification receipt time unavailable";
                          return (
                            <circle
                              key={point.item.id || `${point.index}-${index}`}
                              cx={chartX(index)}
                              cy={chartY(point.value)}
                              r={hoveredAlertPoint === index ? "7" : "5"}
                              fill={fill}
                              stroke="#111827"
                              strokeWidth="2"
                              tabIndex="0"
                              role="img"
                              aria-label={`${pointState}: ${pointValue}; ${pointTimestamp}`}
                              className="cursor-crosshair outline-none"
                              onMouseEnter={() => setHoveredAlertPoint(index)}
                              onMouseLeave={() => setHoveredAlertPoint(null)}
                              onFocus={() => setHoveredAlertPoint(index)}
                              onBlur={() => setHoveredAlertPoint(null)}
                            />
                          );
                        })}
                        {hoveredAlertPoint !== null && alertSeries[hoveredAlertPoint] && (() => {
                          const point = alertSeries[hoveredAlertPoint];
                          const x = chartX(hoveredAlertPoint);
                          const y = chartY(point.value);
                          const tooltipX = Math.max(8, Math.min(770, x - 110));
                          const tooltipY = y < 60 ? y + 12 : y - 52;
                          const pointValue = formatMetricValue(point.value, point.item.metric_unit) || point.value;
                          const pointState = ["resolved", "recovered"].includes(String(point.item.alert_state || "").toLowerCase())
                            ? "Recovered"
                            : point.item.alert_state || "Firing";
                          const pointTimestamp = point.timestamp ? formatLocalDateTime(point.timestamp) : "Timestamp unavailable";
                          return (
                            <g pointerEvents="none">
                              <rect x={tooltipX} y={tooltipY} width="222" height="40" rx="6" fill="#171717" stroke="#525252" />
                              <text x={tooltipX + 10} y={tooltipY + 15} fill="#f5f5f5" fontSize="11" fontWeight="400">
                                {pointState} · {pointValue}
                              </text>
                              <text x={tooltipX + 10} y={tooltipY + 31} fill="#a3a3a3" fontSize="10">
                                {pointTimestamp}
                              </text>
                            </g>
                          );
                        })()}
                      </svg>
                    </div>

                    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[10px] text-neutral-500">
                      <span>{formatAlertChartTime(alertSeries[0].timestamp) || "First notification"}</span>
                      <div className="flex items-center gap-3 text-neutral-400">
                        <span className="inline-flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-red-400" />Firing</span>
                        <span className="inline-flex items-center gap-1.5"><i className="h-2 w-2 rounded-full bg-emerald-400" />Recovered</span>
                      </div>
                      <span>{formatAlertChartTime(alertSeries[alertSeries.length - 1].timestamp) || "Latest notification"}</span>
                    </div>
                  </div>
                )}

                <details className="group overflow-hidden rounded-xl border border-google-border bg-black/35">
                  <summary className="flex cursor-pointer list-none items-center justify-between gap-3 px-4 py-3 text-xs text-neutral-300 hover:bg-white/[0.03]">
                    <span className="font-medium">Event history</span>
                    <span className="text-neutral-500">{timelineItems.length} events</span>
                  </summary>
                  <div className="divide-y divide-google-border/70 border-t border-google-border/70">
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
                      <span className="text-[11px] text-neutral-400 shrink-0">
                        {item.received_at
                          ? `Received ${formatLocalDateTime(item.received_at)}`
                          : "Receipt time unavailable"}
                      </span>
                    </div>

                    {item.ends_at && ["resolved", "recovered"].includes(String(item.alert_state || "").toLowerCase()) && (
                      <p className="text-[11px] text-neutral-400">
                        Grafana recovery time: {formatLocalDateTime(item.ends_at)}
                      </p>
                    )}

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
                </details>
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
              settings.llm_api_key_configured === false && (
                <p className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                  No API key is configured for{" "}
                  {settings.llm_provider === "gemini"
                    ? "Google Gemini"
                    : settings.llm_provider === "nvidia"
                    ? "NVIDIA"
                  : "Groq"} in Settings.
                  Configure credentials in Settings to run an Agentic investigation.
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
                            className="inline-flex items-center gap-1 font-normal text-white hover:underline"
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

          <div className="flex flex-wrap justify-end gap-2 border-t border-google-border pt-4">
            {!isResolved ? (
              <>
                <button
                  type="button"
                  onClick={() => changeStatus("resolved")}
                  disabled={Boolean(statusAction)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-400 px-3.5 py-2 text-xs font-medium text-neutral-950 shadow-sm transition-colors hover:bg-emerald-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-300 focus-visible:ring-offset-2 focus-visible:ring-offset-google-surface disabled:cursor-wait disabled:opacity-70"
                >
                  {statusAction === "resolved" && <Loader2 size={13} className="animate-spin" />}
                  {statusAction === "resolved" ? "Resolving…" : "Mark incident resolved"}
                </button>
                <button
                  type="button"
                  onClick={() => changeStatus("closed")}
                  disabled={Boolean(statusAction)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-google-border bg-neutral-900 px-3.5 py-2 text-xs font-medium text-neutral-300 transition-colors hover:border-neutral-600 hover:bg-neutral-800 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-500 disabled:cursor-wait disabled:opacity-60"
                >
                  {statusAction === "closed" && <Loader2 size={13} className="animate-spin" />}
                  {statusAction === "closed" ? "Closing…" : "Close"}
                </button>
              </>
            ) : (
              <button
                type="button"
                onClick={() => changeStatus("open")}
                  disabled={Boolean(statusAction)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-google-border bg-neutral-900 px-3.5 py-2 text-xs font-medium text-neutral-200 transition-colors hover:border-neutral-600 hover:bg-neutral-800 hover:text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-neutral-500 disabled:cursor-wait disabled:opacity-60"
              >
                  {statusAction === "open" && <Loader2 size={13} className="animate-spin" />}
                  {statusAction === "open" ? "Reopening…" : "Reopen incident"}
              </button>
            )}
          </div>

        </div>
      </main>
    </AppLayout>
  );
}

export default IncidentDetailPage;
