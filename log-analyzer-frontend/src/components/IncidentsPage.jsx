import React, { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { formatLocalDateTime } from "../utils/dateTime";
import { ChevronLeft, ChevronRight, Loader2, RefreshCw } from "lucide-react";

const PAGE_SIZE = 5;

const SEVERITY_DOT = {
  P1: { color: "bg-red-500", text: "text-red-400", label: "Critical" },
  P2: { color: "bg-orange-400", text: "text-orange-400", label: "High" },
  P3: { color: "bg-amber-400", text: "text-amber-300", label: "Medium" },
  P4: { color: "bg-neutral-500", text: "text-neutral-400", label: "Low" },
};

const FILTER_TABS = [
  { id: "all", label: "All" },
  { id: "open", label: "Open" },
  { id: "resolved", label: "Resolved" },
  { id: "investigating", label: "Investigating" },
];

function formatRelative(inc) {
  return formatLocalDateTime(inc.first_seen);
}

function IncidentsPage() {
  const { incidents, loading, loadError, refresh } = useAppData();
  const [filterTab, setFilterTab] = useState("all");
  const [page, setPage] = useState(1);

  const stats = useMemo(() => {
    const open = incidents.filter((i) => i.status === "open").length;
    const critical = incidents.filter(
      (i) => i.priority === "P1" && !["resolved", "closed"].includes(i.status)
    ).length;
    const investigating = incidents.filter(
      (i) => i.status === "investigating"
    ).length;
    const resolved = incidents.filter((i) =>
      ["resolved", "closed"].includes(i.status)
    ).length;
    return { open, critical, investigating, resolved };
  }, [incidents]);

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
      <main className="max-w-5xl mx-auto px-4 sm:px-6 pt-8 pb-16 space-y-6">
        {/* Title Row */}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-white">
              Incidents
            </h1>
            <p className="text-sm text-google-muted mt-1">
              Monitor and investigate application incidents.
            </p>
          </div>
        </div>

        {/* 4 Summary Metric Cards */}
        <section className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          {[
            { label: "Open", value: stats.open },
            { label: "Critical", value: stats.critical },
            { label: "Investigating", value: stats.investigating },
            { label: "Resolved", value: stats.resolved },
          ].map(({ label, value }) => (
            <div
              key={label}
              className="rounded-xl border border-google-border bg-google-surface px-4 py-3.5"
            >
              <div className="text-xs text-google-muted">{label}</div>
              <div className="text-2xl font-semibold text-white mt-1.5">
                {value}
              </div>
            </div>
          ))}
        </section>

        {/* Pill Filter Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex flex-wrap items-center gap-2">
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
            {filteredIncidents.length > PAGE_SIZE && (
              <nav aria-label="Incident pages" className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.max(1, currentPage - 1))}
                  disabled={currentPage === 1}
                  className="inline-flex items-center gap-1 rounded-lg border border-google-border px-2.5 py-1.5 text-xs font-medium text-google-muted hover:text-white hover:bg-google-hover disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ChevronLeft size={14} /> Back
                </button>
                <span className="text-xs text-google-muted whitespace-nowrap" aria-live="polite">
                  {currentPage} / {pageCount}
                </span>
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.min(pageCount, currentPage + 1))}
                  disabled={currentPage === pageCount}
                  className="inline-flex items-center gap-1 rounded-lg border border-google-border px-2.5 py-1.5 text-xs font-medium text-google-muted hover:text-white hover:bg-google-hover disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Next <ChevronRight size={14} />
                </button>
              </nav>
            )}
          </div>
          <button
            type="button"
            onClick={refresh}
            disabled={loading}
            aria-label="Refresh incidents"
            title="Refresh incidents"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-google-border text-google-muted transition-colors hover:bg-google-hover hover:text-white disabled:cursor-wait disabled:opacity-60"
          >
            <RefreshCw size={20} className={loading ? "animate-spin" : ""} />
          </button>
        </div>

        {/* Incident List */}
        <section className="space-y-3">
          {loadError ? (
            <div role="alert" className="rounded-2xl border border-red-500/30 bg-google-surface py-12 text-center text-sm text-red-300">
              {loadError}
            </div>
          ) : loading ? (
            <div role="status" className="flex min-h-48 flex-col items-center justify-center gap-3 rounded-2xl border border-google-border bg-google-surface text-sm text-google-muted">
              <Loader2 size={26} className="animate-spin" aria-hidden="true" />
              <span>Loading incidents…</span>
            </div>
          ) : filteredIncidents.length === 0 ? (
            <div className="rounded-2xl border border-google-border bg-google-surface py-12 text-center text-sm text-google-muted">
              No incidents have been recorded.
            </div>
          ) : (
            pageIncidents.map((inc) => {
              const sev = SEVERITY_DOT[inc.priority] || SEVERITY_DOT.P3;

              return (
                <Link
                  key={inc.id}
                  to={`/incidents/${inc.id}`}
                  className="block rounded-2xl border border-google-border bg-google-surface p-5 hover:border-neutral-600 transition-colors"
                >
                  <div className="flex items-center justify-between gap-3 text-xs">
                    <span className="font-mono text-google-muted">
                      {inc.display_id}
                    </span>
                    <span className={`inline-flex items-center gap-1.5 font-medium ${sev.text}`}>
                      <span className={`h-1.5 w-1.5 rounded-full ${sev.color}`} />
                      <span>{sev.label}</span>
                    </span>
                  </div>

                  <div className="mt-2">
                    <h2 className="text-base font-semibold text-white">
                      {inc.title}
                    </h2>
                    <p className="text-xs text-google-muted mt-1">
                      {inc.source} · {formatRelative(inc)}
                    </p>
                  </div>

                  <div className="mt-4 pt-3 border-t border-google-border flex items-center justify-between text-xs">
                    <span className="capitalize text-google-muted">
                      {inc.status}
                    </span>
                    <ChevronRight size={14} className="text-google-muted" />
                  </div>
                </Link>
              );
            })
          )}
        </section>

      </main>
    </AppLayout>
  );
}

export default IncidentsPage;
