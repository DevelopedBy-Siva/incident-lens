import React, { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { incidentSeverityPalette, incidentStatusClass } from "../utils/incidentStatus";
import {
  Activity,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  CircleDot,
  Loader2,
  RefreshCw,
  Search,
} from "lucide-react";

const PAGE_SIZE = 10;

const SEVERITY_STYLE = incidentSeverityPalette;

const FILTER_TABS = [
  { id: "open", label: "Open" },
  { id: "investigating", label: "Investigating" },
  { id: "resolved", label: "Resolved" },
  { id: "all", label: "All" },
];

function statusMatches(incident, filter) {
  const status = String(incident.status || "").toLowerCase();
  if (filter === "resolved") return ["resolved", "closed"].includes(status);
  if (filter === "all") return true;
  return status === filter;
}

function formatStartedAt(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(date);
}

function incidentSubtitle(incident) {
  const signature = String(incident.signature || "").trim();
  if (!signature || /^alert:[a-f0-9]{12,}$/i.test(signature)) return "";
  return signature;
}

function buildWeeklySeverityBuckets(incidents) {
  const weekMs = 7 * 24 * 60 * 60 * 1000;
  const now = Date.now();
  const buckets = Array.from({ length: 8 }, (_, index) => ({
    label: index === 7 ? "This week" : `${7 - index} weeks ago`,
    shortLabel: index === 7 ? "Now" : `${7 - index}w`,
    P1: 0,
    P2: 0,
    P3: 0,
    P4: 0,
    total: 0,
  }));

  incidents.forEach((incident) => {
    const timestamp = new Date(incident.first_seen || "").getTime();
    if (!Number.isFinite(timestamp) || timestamp > now) return;
    const age = Math.floor((now - timestamp) / weekMs);
    if (age < 0 || age > 7) return;
    const bucket = buckets[7 - age];
    const severity = SEVERITY_STYLE[incident.priority] ? incident.priority : "P3";
    bucket[severity] += 1;
    bucket.total += 1;
  });

  return buckets;
}

function SummaryCard({ label, value, icon: Icon, tone }) {
  return (
    <article className="min-w-0 rounded-xl border border-google-border bg-google-surface px-4 py-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium text-neutral-400">{label}</p>
          <p className={`mt-2 text-4xl font-semibold tracking-tight ${tone}`}>{value}</p>
        </div>
        <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-white/[0.06] bg-white/[0.03] text-neutral-300">
          <Icon size={17} aria-hidden="true" />
        </span>
      </div>
    </article>
  );
}

function IncidentsPage() {
  const navigate = useNavigate();
  const { incidents, loading, loadError, refresh } = useAppData();
  const [filterTab, setFilterTab] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [page, setPage] = useState(1);

  const counts = useMemo(() => ({
    open: incidents.filter((incident) => String(incident.status).toLowerCase() === "open").length,
    investigating: incidents.filter((incident) => String(incident.status).toLowerCase() === "investigating").length,
    resolved: incidents.filter((incident) => ["resolved", "closed"].includes(String(incident.status).toLowerCase())).length,
    all: incidents.length,
  }), [incidents]);

  const weeklyBuckets = useMemo(() => buildWeeklySeverityBuckets(incidents), [incidents]);
  const maxWeeklyCount = Math.max(1, ...weeklyBuckets.map((bucket) => bucket.total));

  const filteredIncidents = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    return incidents.filter((incident) => {
      if (!statusMatches(incident, filterTab)) return false;
      if (severityFilter !== "all" && incident.priority !== severityFilter) return false;
      if (!query) return true;
      return [
        incident.display_id,
        incident.title,
        incident.source,
        incident.signature,
        incident.status,
        incident.priority,
      ].some((value) => String(value || "").toLowerCase().includes(query));
    });
  }, [incidents, filterTab, severityFilter, searchQuery]);

  const pageCount = Math.max(1, Math.ceil(filteredIncidents.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount);
  const pageIncidents = useMemo(
    () => filteredIncidents.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE),
    [filteredIncidents, currentPage]
  );

  const setFilter = (filter) => {
    setFilterTab(filter);
    setPage(1);
  };

  const handleSearch = (event) => {
    setSearchQuery(event.target.value);
    setPage(1);
  };

  return (
    <AppLayout>
      <main className="mx-auto w-full max-w-7xl space-y-6 px-4 pb-16 pt-8 sm:px-6 lg:px-8">
        <header className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <h1 className="text-3xl font-semibold tracking-[-0.03em] text-google-text sm:text-4xl">
              Incidents
            </h1>
            <p className="mt-1.5 text-sm text-google-muted">
              Monitor active alerts and review recent incident activity.
            </p>
          </div>
          <button
            type="button"
            onClick={refresh}
            disabled={loading}
            className="inline-flex items-center gap-2 rounded-lg border border-google-border bg-white/[0.03] px-3 py-2 text-xs font-medium text-neutral-300 transition-colors hover:bg-white/[0.07] hover:text-white disabled:cursor-wait disabled:opacity-60"
          >
            <RefreshCw size={14} className={loading ? "animate-spin" : ""} />
            Refresh
          </button>
        </header>

        <section aria-label="Incident overview" className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
          <SummaryCard
            label="Open now"
            value={counts.open}
            icon={CircleDot}
            tone={counts.open > 0 ? "text-amber-200" : "text-neutral-100"}
          />
          <SummaryCard
            label="Investigating"
            value={counts.investigating}
            icon={Activity}
            tone="text-sky-300"
          />
          <SummaryCard
            label="Resolved"
            value={counts.resolved}
            icon={CheckCircle2}
            tone="text-emerald-300"
          />
          <section className="min-w-0 rounded-xl border border-google-border bg-google-surface px-4 py-3.5 sm:col-span-2" aria-label="New incidents over the last eight weeks">
            <div className="flex items-baseline justify-between gap-2">
              <h2 className="text-sm font-medium text-neutral-200">Incident volume</h2>
              <span className="shrink-0 text-[10px] text-neutral-500">Last 8 weeks</span>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-neutral-500">
              {["P1", "P2", "P3", "P4"].map((severity) => (
                <span key={severity} className="inline-flex items-center gap-1.5">
                  <i className={`h-2 w-2 rounded-full ${SEVERITY_STYLE[severity].dot}`} />
                  {SEVERITY_STYLE[severity].label}
                </span>
              ))}
            </div>
            <div className="mt-2 grid h-[5.2rem] grid-cols-8 items-end gap-2">
              {weeklyBuckets.map((bucket) => (
                <div
                  key={bucket.label}
                  tabIndex={0}
                  aria-label={`${bucket.label}: ${bucket.total} ${bucket.total === 1 ? "incident" : "incidents"}; Critical ${bucket.P1}, High ${bucket.P2}, Medium ${bucket.P3}, Low ${bucket.P4}`}
                  className="group relative flex h-full min-w-0 flex-col justify-end outline-none focus-visible:z-10"
                >
                  <div
                    role="tooltip"
                    className="pointer-events-none absolute bottom-[calc(100%+4px)] left-1/2 z-20 w-32 -translate-x-1/2 rounded-md border border-google-border bg-neutral-900 px-2.5 py-2 text-[10px] text-neutral-100 opacity-0 shadow-lg transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100"
                  >
                    <div className="mb-1 border-b border-google-border pb-1 font-medium">
                      {bucket.label}: {bucket.total} {bucket.total === 1 ? "incident" : "incidents"}
                    </div>
                    {["P1", "P2", "P3", "P4"].map((severity) => (
                      <div key={severity} className="flex items-center justify-between gap-2 py-0.5">
                        <span className="inline-flex items-center gap-1.5 text-neutral-300">
                          <i className={`h-1.5 w-1.5 rounded-full ${SEVERITY_STYLE[severity].dot}`} />
                          {SEVERITY_STYLE[severity].label}
                        </span>
                        <span className="font-mono tabular-nums">{bucket[severity]}</span>
                      </div>
                    ))}
                  </div>
                  <span className="mb-1 h-3 text-center text-[9px] tabular-nums text-neutral-500">
                    {bucket.total || ""}
                  </span>
                  <div className="flex h-[3.4rem] min-h-1 flex-col justify-end overflow-hidden rounded-t-[3px] bg-white/[0.025]">
                    {bucket.total > 0 && ["P4", "P3", "P2", "P1"].map((severity) => (
                      bucket[severity] > 0 && (
                        <span
                          key={severity}
                          className={SEVERITY_STYLE[severity].dot}
                          style={{ height: `${Math.max(5, (bucket[severity] / maxWeeklyCount) * 54)}px` }}
                        />
                      )
                    ))}
                  </div>
                  <span className="mt-1 text-center text-[9px] text-neutral-500">{bucket.shortLabel}</span>
                </div>
              ))}
            </div>
          </section>
        </section>

        <section className="overflow-hidden rounded-xl border border-google-border bg-google-surface">
          <div className="flex flex-col gap-3 border-b border-google-border px-3 py-3 sm:px-4 lg:flex-row lg:items-center lg:justify-between">
            <nav aria-label="Incident status filters" className="flex min-w-0 items-center gap-1 overflow-x-auto">
              {FILTER_TABS.map((tab) => {
                const active = filterTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setFilter(tab.id)}
                    aria-pressed={active}
                    aria-label={tab.label}
                    className={`inline-flex shrink-0 items-center gap-2 border-b-2 px-3 py-2 text-xs font-medium transition-colors ${
                      active
                        ? "border-emerald-400 text-neutral-100"
                        : "border-transparent text-neutral-500 hover:text-neutral-200"
                    }`}
                  >
                    {tab.label}
                    <span className={`rounded-full px-1.5 py-0.5 text-[10px] ${active ? "bg-emerald-400/10 text-emerald-200" : "bg-white/[0.04] text-neutral-500"}`}>
                      {counts[tab.id]}
                    </span>
                  </button>
                );
              })}
            </nav>

            <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
              <label className="relative min-w-0 sm:w-56">
                <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-neutral-500" />
                <input
                  type="search"
                  value={searchQuery}
                  onChange={handleSearch}
                  placeholder="Search incidents"
                  aria-label="Search incidents"
                  className="w-full rounded-lg border border-google-border bg-black/30 py-2 pl-9 pr-3 text-xs text-neutral-200 placeholder:text-neutral-600 focus:border-neutral-600 focus:outline-none"
                />
              </label>
              <label className="sr-only" htmlFor="incident-severity-filter">Filter by severity</label>
              <select
                id="incident-severity-filter"
                aria-label="Filter by severity"
                value={severityFilter}
                onChange={(event) => {
                  setSeverityFilter(event.target.value);
                  setPage(1);
                }}
                className="rounded-lg border border-google-border bg-black/30 px-3 py-2 text-xs text-neutral-300 focus:border-neutral-600 focus:outline-none"
              >
                <option value="all">All severities</option>
                {Object.entries(SEVERITY_STYLE).map(([value, style]) => (
                  <option key={value} value={value}>{style.label}</option>
                ))}
              </select>
              {pageCount > 1 && (
                <nav aria-label="Incident pages" className="flex shrink-0 items-center gap-1.5 self-start sm:self-auto">
                  <button
                    type="button"
                    onClick={() => setPage((current) => Math.max(1, current - 1))}
                    disabled={currentPage === 1}
                    aria-label="Previous page"
                    className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-google-border text-neutral-400 hover:bg-white/[0.05] hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ChevronLeft size={14} />
                  </button>
                  <span className="min-w-12 text-center text-xs font-medium text-neutral-300" aria-live="polite">
                    {currentPage} / {pageCount}
                  </span>
                  <button
                    type="button"
                    onClick={() => setPage((current) => Math.min(pageCount, current + 1))}
                    disabled={currentPage === pageCount}
                    aria-label="Next page"
                    className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-google-border text-neutral-400 hover:bg-white/[0.05] hover:text-white disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <ChevronRight size={14} />
                  </button>
                </nav>
              )}
            </div>
          </div>

          {loadError ? (
            <div role="alert" className="px-5 py-12 text-center text-sm text-red-300">{loadError}</div>
          ) : loading ? (
            <div role="status" className="flex min-h-52 flex-col items-center justify-center gap-3 text-sm text-neutral-400">
              <Loader2 size={24} className="animate-spin" aria-hidden="true" />
              <span>Loading incidents…</span>
            </div>
          ) : incidents.length === 0 ? (
            <div className="flex min-h-52 flex-col items-center justify-center px-5 text-center">
              <CircleAlert size={22} className="mb-3 text-neutral-600" />
              <p className="text-sm font-medium text-neutral-300">No incidents yet</p>
              <p className="mt-1 text-xs text-neutral-500">New alerts will appear here when they’re received.</p>
            </div>
          ) : filteredIncidents.length === 0 ? (
            <div className="px-5 py-12 text-center text-sm text-neutral-400">
              No incidents match these filters.
            </div>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full min-w-[820px] text-left">
                  <thead className="border-b border-google-border bg-black/15 text-[10px] font-semibold uppercase tracking-wider text-neutral-500">
                    <tr>
                      <th scope="col" className="px-4 py-3 font-medium">Incident</th>
                      <th scope="col" className="px-3 py-3 font-medium">Severity</th>
                      <th scope="col" className="px-3 py-3 font-medium">Status</th>
                      <th scope="col" className="px-3 py-3 font-medium">Service</th>
                      <th scope="col" className="px-3 py-3 text-right font-medium">Alert events</th>
                      <th scope="col" className="px-4 py-3 text-right font-medium">First seen</th>
                      <th scope="col" className="w-8 px-2 py-3"><span className="sr-only">Open</span></th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-google-border/70">
                    {pageIncidents.map((incident) => {
                      const severity = SEVERITY_STYLE[incident.priority] || SEVERITY_STYLE.P3;
                      const eventCount = Number(incident.alert_event_count ?? incident.count ?? 0);
                      return (
                        <tr
                          key={incident.id}
                          role="link"
                          tabIndex={0}
                          aria-label={`Open ${incident.title}`}
                          onClick={() => navigate(`/incidents/${incident.id}`)}
                          onKeyDown={(event) => {
                            if (event.key === "Enter" || event.key === " ") {
                              event.preventDefault();
                              navigate(`/incidents/${incident.id}`);
                            }
                          }}
                          className="group cursor-pointer transition-colors hover:bg-white/[0.025] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-emerald-400"
                        >
                          <td className="max-w-[27rem] px-4 py-3.5">
                            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                              <span className="text-sm font-normal text-neutral-100 group-hover:text-white">{incident.title}</span>
                              <span className="font-mono text-[10px] text-neutral-600">{incident.display_id}</span>
                            </span>
                            {incidentSubtitle(incident) && (
                              <span className="mt-1 block truncate text-[11px] text-neutral-500">
                                {incidentSubtitle(incident)}
                              </span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-3.5">
                            <span className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-1 text-[10px] font-medium ${severity.badge}`}>
                              <i className={`h-1.5 w-1.5 rounded-full ${severity.dot}`} />
                              {severity.label}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-3 py-3.5">
                            <span className={`inline-flex items-center rounded-full border px-2 py-1 text-[10px] font-medium capitalize ${incidentStatusClass(incident.status)}`}>
                              {incident.status}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-3 py-3.5 text-xs text-neutral-300">{incident.source || "Unknown"}</td>
                          <td className="whitespace-nowrap px-3 py-3.5 text-right font-mono text-xs text-neutral-300">{eventCount.toLocaleString()}</td>
                          <td className="whitespace-nowrap px-4 py-3.5 text-right text-xs text-neutral-400">
                            <time dateTime={incident.first_seen || undefined}>{formatStartedAt(incident.first_seen)}</time>
                          </td>
                          <td className="px-2 py-3.5 text-neutral-600 transition-colors group-hover:text-neutral-300">
                            <ChevronRight size={15} aria-hidden="true" />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <footer className="flex flex-wrap items-center justify-between gap-3 border-t border-google-border px-4 py-3 text-[11px] text-neutral-500">
                <span>
                  Showing {(currentPage - 1) * PAGE_SIZE + 1}–{Math.min(currentPage * PAGE_SIZE, filteredIncidents.length)} of {filteredIncidents.length} incidents
                </span>
              </footer>
            </>
          )}
        </section>
      </main>
    </AppLayout>
  );
}

export default IncidentsPage;
