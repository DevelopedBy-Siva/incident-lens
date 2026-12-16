import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { formatLocalDateTime } from "../utils/dateTime";
import { ChevronLeft, ChevronRight, Loader2, RefreshCw } from "lucide-react";

const PAGE_SIZE = 10;

const SEVERITY_STYLE = {
  P1: { dot: "bg-red-500", text: "text-red-400", label: "Critical" },
  P2: { dot: "bg-orange-400", text: "text-orange-300", label: "High" },
  P3: { dot: "bg-amber-400", text: "text-amber-300", label: "Medium" },
  P4: { dot: "bg-neutral-500", text: "text-neutral-400", label: "Low" },
};

const FILTER_TABS = [
  { id: "all", label: "All" },
  { id: "open", label: "Open" },
  { id: "investigating", label: "Investigating" },
  { id: "resolved", label: "Resolved" },
];

function statusLabelStyle(status) {
  switch (String(status || "").toLowerCase()) {
    case "open":
      return "border-amber-500/30 bg-amber-500/10 text-amber-300";
    case "investigating":
      return "border-sky-500/30 bg-sky-500/10 text-sky-300";
    case "resolved":
    case "closed":
      return "border-emerald-500/30 bg-emerald-500/10 text-emerald-300";
    default:
      return "border-google-border bg-black/40 text-neutral-300";
  }
}

function IncidentsPage() {
  const { incidents, loading, loadError, refresh } = useAppData();
  const [filterTab, setFilterTab] = useState("all");
  const [page, setPage] = useState(1);

  const filteredIncidents = useMemo(() => {
    if (filterTab === "all") return incidents;
    if (filterTab === "resolved") {
      return incidents.filter((i) => ["resolved", "closed"].includes(i.status));
    }
    return incidents.filter((i) => i.status === filterTab);
  }, [incidents, filterTab]);

  const pageCount = Math.max(1, Math.ceil(filteredIncidents.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount);
  const pageIncidents = useMemo(
    () => filteredIncidents.slice((currentPage - 1) * PAGE_SIZE, currentPage * PAGE_SIZE),
    [filteredIncidents, currentPage]
  );

  return (
    <AppLayout>
      <main className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 pt-10 pb-16 space-y-6">
        {/* Header */}
        <div>
          <div className="flex items-center gap-3">
            <h1 className="text-3xl sm:text-4xl font-semibold tracking-[-0.03em] text-google-text">
              Incidents
            </h1>
            <button
              type="button"
              onClick={refresh}
              disabled={loading}
              aria-label="Refresh incidents"
              title="Refresh incidents"
              className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-google-border text-google-muted transition-colors hover:bg-google-hover hover:text-google-text disabled:cursor-wait disabled:opacity-60"
            >
              <RefreshCw size={15} className={loading ? "animate-spin" : ""} />
            </button>
          </div>
          <p className="text-sm text-google-muted mt-1.5">
            Select an incident to inspect its timeline or run an AI investigation.
          </p>
        </div>

        {/* Filter Bar & Pagination */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {FILTER_TABS.map((tab) => {
              const active = filterTab === tab.id;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setFilterTab(tab.id);
                    setPage(1);
                  }}
                  className={`rounded-full px-3 py-1 text-xs font-medium transition-colors ${
                    active
                      ? "bg-white/15 text-white border border-white/15"
                      : "text-neutral-400 hover:text-white border border-transparent"
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
          </div>

          {filteredIncidents.length > PAGE_SIZE && (
            <nav aria-label="Incident pages" className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPage(() => Math.max(1, currentPage - 1))}
                disabled={currentPage === 1}
                className="inline-flex items-center gap-1 rounded-lg border border-google-border px-2.5 py-1 text-xs font-medium text-neutral-300 hover:text-white hover:bg-google-hover disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ChevronLeft size={13} /> Back
              </button>
              <span className="text-xs text-neutral-400 whitespace-nowrap" aria-live="polite">
                {currentPage} / {pageCount}
              </span>
              <button
                type="button"
                onClick={() => setPage(() => Math.min(pageCount, currentPage + 1))}
                disabled={currentPage === pageCount}
                className="inline-flex items-center gap-1 rounded-lg border border-google-border px-2.5 py-1 text-xs font-medium text-neutral-300 hover:text-white hover:bg-google-hover disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next <ChevronRight size={13} />
              </button>
            </nav>
          )}
        </div>

        {/* Clickable Incident Cards */}
        <section>
          {loadError ? (
            <div
              role="alert"
              className="rounded-xl border border-red-500/30 bg-google-surface py-10 text-center text-sm text-red-300"
            >
              {loadError}
            </div>
          ) : loading ? (
            <div
              role="status"
              className="flex min-h-44 flex-col items-center justify-center gap-3 rounded-xl border border-google-border bg-google-surface text-sm text-neutral-400"
            >
              <Loader2 size={24} className="animate-spin" aria-hidden="true" />
              <span>Loading incidents…</span>
            </div>
          ) : filteredIncidents.length === 0 ? (
            <div className="rounded-xl border border-google-border bg-google-surface py-10 text-center text-sm text-neutral-400">
              No incidents have been recorded.
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-3">
              {pageIncidents.map((inc) => {
                const sev = SEVERITY_STYLE[inc.priority] || SEVERITY_STYLE.P3;
                const detectedAt = formatLocalDateTime(inc.first_seen);

                return (
                  <Link
                    key={inc.id}
                    to={`/incidents/${inc.id}`}
                    className="flex min-h-28 flex-col justify-between gap-5 rounded-xl border border-google-border bg-google-surface px-5 py-6 transition-colors hover:bg-google-hover/60 sm:flex-row sm:items-center"
                  >
                    <div className="min-w-0 space-y-2">
                      <p className="font-mono text-xs font-bold tracking-wide text-neutral-400">
                        {inc.display_id}
                      </p>
                      <h2 className="text-base font-semibold leading-snug text-google-text">
                        {inc.title}
                      </h2>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-neutral-400">
                        <span className="text-neutral-300">{inc.source}</span>
                        <span aria-hidden="true">·</span>
                        <time>{detectedAt}</time>
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-3 text-xs">
                      <div className="flex items-center gap-3">
                        <span className={`inline-flex items-center gap-1.5 font-medium ${sev.text}`}>
                          <span className={`h-1.5 w-1.5 rounded-full ${sev.dot}`} />
                          <span>{sev.label}</span>
                        </span>

                        <span
                          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${statusLabelStyle(
                            inc.status
                          )}`}
                        >
                          {inc.status}
                        </span>
                      </div>

                      <ChevronRight size={16} className="text-neutral-500" />
                    </div>
                  </Link>
                );
              })}
            </div>
          )}
        </section>
      </main>
    </AppLayout>
  );
}

export default IncidentsPage;
