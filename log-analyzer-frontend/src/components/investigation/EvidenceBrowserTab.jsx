import React, { useEffect, useMemo, useState } from "react";
import { Check, ChevronDown, ChevronRight, Copy, Search } from "lucide-react";
import { severityPillStyle } from "../../utils/investigationPresentation";

const PAGE_SIZE = 10;

function MetadataField({ label, value }) {
  if (!value) return null;
  return (
    <div className="min-w-0">
      <dt className="text-[10px] uppercase tracking-wide text-google-muted">{label}</dt>
      <dd className="mt-0.5 font-mono text-[11px] text-neutral-200 break-all">{String(value)}</dd>
    </div>
  );
}

function EvidenceBrowserTab({
  evidenceIndex,
  isFailedRun,
  highlightedRef,
  onClearHighlight,
}) {
  const {
    normalizedRecords,
    totalCount,
    citedCount,
    provisionalCount = 0,
    citationsValidated = true,
    uncitedCount,
  } = evidenceIndex;

  const [searchQuery, setSearchQuery] = useState("");
  const [citationFilter, setCitationFilter] = useState("all");
  const [typeFilter, setTypeFilter] = useState("all");
  const [serviceFilter, setServiceFilter] = useState("all");
  const [sourceFilter, setSourceFilter] = useState("all");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [expandedRefs, setExpandedRefs] = useState({});
  const [rawOpenRefs, setRawOpenRefs] = useState({});
  const [copiedRef, setCopiedRef] = useState(null);
  const [page, setPage] = useState(1);

  // Distinct available filter options (hide filter dropdowns when irrelevant)
  const filterOptions = useMemo(() => {
    const types = new Set();
    const services = new Set();
    const sources = new Set();
    const severities = new Set();
    for (const rec of normalizedRecords) {
      if (rec.typeLabel) types.add(rec.typeLabel);
      if (rec.service) services.add(rec.service);
      if (rec.integration) sources.add(rec.integration);
      if (rec.severity) severities.add(rec.severity);
    }
    return {
      types: Array.from(types),
      services: Array.from(services),
      sources: Array.from(sources),
      severities: Array.from(severities),
    };
  }, [normalizedRecords]);

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return normalizedRecords.filter((rec) => {
      if (citationFilter === "cited" && !rec.cited && !rec.provisional) return false;
      if (typeFilter !== "all" && rec.typeLabel !== typeFilter) return false;
      if (serviceFilter !== "all" && rec.service !== serviceFilter) return false;
      if (sourceFilter !== "all" && rec.integration !== sourceFilter) return false;
      if (severityFilter !== "all" && rec.severity !== severityFilter) return false;
      if (!q) return true;
      const haystack = [
        rec.shortRef,
        rec.rawId,
        rec.headline,
        rec.service,
        rec.integration,
        rec.severity,
        rec.typeLabel,
        rec.rawPayloadText,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [
    normalizedRecords,
    searchQuery,
    citationFilter,
    typeFilter,
    serviceFilter,
    sourceFilter,
    severityFilter,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredRecords.length / PAGE_SIZE));
  const safePage = Math.min(page, totalPages);
  const pageStart = (safePage - 1) * PAGE_SIZE;
  const visibleRecords = filteredRecords.slice(pageStart, pageStart + PAGE_SIZE);

  // Reset pagination when filters change
  useEffect(() => {
    setPage(1);
  }, [searchQuery, citationFilter, typeFilter, serviceFilter, sourceFilter, severityFilter]);

  // Expand, jump to page, and scroll into view when navigated via [E#] citation
  useEffect(() => {
    if (!highlightedRef) return;
    const idx = filteredRecords.findIndex(
      (r) => r.shortRef === highlightedRef || r.rawId === highlightedRef
    );
    const targetRec =
      idx >= 0
        ? filteredRecords[idx]
        : normalizedRecords.find(
            (r) => r.shortRef === highlightedRef || r.rawId === highlightedRef
          );
    if (!targetRec) return;

    if (idx < 0) {
      setSearchQuery("");
      setCitationFilter("all");
      setTypeFilter("all");
      setServiceFilter("all");
      setSourceFilter("all");
      setSeverityFilter("all");
    } else {
      const targetPage = Math.floor(idx / PAGE_SIZE) + 1;
      setPage(targetPage);
    }

    setExpandedRefs((prev) => ({ ...prev, [targetRec.shortRef]: true }));
    requestAnimationFrame(() => {
      const el = document.getElementById(`evidence-record-${targetRec.shortRef}`);
      if (el && typeof el.scrollIntoView === "function") {
        el.scrollIntoView({ behavior: "smooth", block: "nearest" });
      }
    });
  }, [highlightedRef, filteredRecords, normalizedRecords]);

  const toggleExpand = (shortRef) => {
    if (highlightedRef === shortRef && typeof onClearHighlight === "function") {
      onClearHighlight();
    }
    setExpandedRefs((prev) => ({ ...prev, [shortRef]: !prev[shortRef] }));
  };

  const toggleRaw = (shortRef) => {
    setRawOpenRefs((prev) => ({ ...prev, [shortRef]: !prev[shortRef] }));
  };

  const copyPayload = async (rec) => {
    try {
      await navigator.clipboard.writeText(rec.rawPayloadText);
      setCopiedRef(rec.shortRef);
      setTimeout(() => setCopiedRef(null), 1800);
    } catch {
      // Clipboard API may be unavailable in restricted headless contexts
    }
  };

  const hasActiveFilters =
    Boolean(searchQuery.trim()) ||
    citationFilter !== "all" ||
    typeFilter !== "all" ||
    serviceFilter !== "all" ||
    sourceFilter !== "all" ||
    severityFilter !== "all";

  const clearFilters = () => {
    setSearchQuery("");
    setCitationFilter("all");
    setTypeFilter("all");
    setServiceFilter("all");
    setSourceFilter("all");
    setSeverityFilter("all");
  };

  return (
    <div className="space-y-3.5 min-w-0">
      {/* Header counts */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-google-muted">
            Evidence browser
          </h2>
          <span className="text-xs text-google-muted">
            {totalCount} collected ·{" "}
            {!citationsValidated && provisionalCount > 0
              ? `${provisionalCount} provisional`
              : `${citedCount} cited`}{" "}
            · {uncitedCount} uncited
          </span>
        </div>

        {totalCount > 0 && (
          <div className="inline-flex items-center rounded-lg border border-google-border bg-black/50 p-0.5 text-[11px]">
            <button
              type="button"
              onClick={() => setCitationFilter("all")}
              className={`rounded-md px-2.5 py-1 transition-colors ${
                citationFilter === "all"
                  ? "bg-google-chip text-white font-medium"
                  : "text-google-muted hover:text-white"
              }`}
            >
              All ({totalCount})
            </button>
            <button
              type="button"
              onClick={() => setCitationFilter("cited")}
              className={`rounded-md px-2.5 py-1 transition-colors ${
                citationFilter === "cited"
                  ? "bg-google-chip text-white font-medium"
                  : "text-google-muted hover:text-white"
              }`}
            >
              {!citationsValidated && provisionalCount > 0
                ? `Provisional (${provisionalCount})`
                : `Cited (${citedCount})`}
            </button>
          </div>
        )}
      </div>

      {/* Search & relevant filters */}
      {totalCount > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 min-w-[200px]">
            <Search
              size={13}
              className="absolute left-3 top-1/2 -translate-y-1/2 text-google-muted"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search evidence content, ID, trace, correlation…"
              aria-label="Search evidence"
              className="w-full rounded-lg border border-google-border bg-black/60 pl-8 pr-3 py-1.5 text-xs text-white placeholder:text-google-muted focus:border-neutral-500 focus:outline-none"
            />
          </div>

          {filterOptions.types.length > 1 && (
            <select
              aria-label="Filter by type"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="rounded-lg border border-google-border bg-black/60 px-2.5 py-1.5 text-xs text-neutral-200"
            >
              <option value="all">All types</option>
              {filterOptions.types.map((val) => (
                <option key={val} value={val}>
                  {val}
                </option>
              ))}
            </select>
          )}

          {filterOptions.services.length > 1 && (
            <select
              aria-label="Filter by service"
              value={serviceFilter}
              onChange={(e) => setServiceFilter(e.target.value)}
              className="rounded-lg border border-google-border bg-black/60 px-2.5 py-1.5 text-xs text-neutral-200"
            >
              <option value="all">All services</option>
              {filterOptions.services.map((val) => (
                <option key={val} value={val}>
                  {val}
                </option>
              ))}
            </select>
          )}

          {filterOptions.sources.length > 1 && (
            <select
              aria-label="Filter by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="rounded-lg border border-google-border bg-black/60 px-2.5 py-1.5 text-xs text-neutral-200"
            >
              <option value="all">All sources</option>
              {filterOptions.sources.map((val) => (
                <option key={val} value={val}>
                  {val}
                </option>
              ))}
            </select>
          )}

          {filterOptions.severities.length > 1 && (
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded-lg border border-google-border bg-black/60 px-2.5 py-1.5 text-xs text-neutral-200"
            >
              <option value="all">All severities</option>
              {filterOptions.severities.map((val) => (
                <option key={val} value={val}>
                  {val}
                </option>
              ))}
            </select>
          )}

          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="rounded-lg border border-google-border px-2.5 py-1.5 text-xs text-google-muted hover:text-white"
            >
              Clear
            </button>
          )}
        </div>
      )}

      {/* Empty states */}
      {totalCount === 0 && (
        <p className="rounded-xl border border-google-border bg-black/40 p-4 text-xs text-google-muted">
          {isFailedRun
            ? "No evidence retrieved before execution failed."
            : "No evidence records retrieved for this investigation."}
        </p>
      )}

      {totalCount > 0 && filteredRecords.length === 0 && (
        <div className="rounded-xl border border-google-border bg-black/40 p-5 text-center space-y-2">
          <p className="text-xs text-google-muted">
            No evidence records match your current search or filter criteria.
          </p>
          <button
            type="button"
            onClick={clearFilters}
            className="rounded-md border border-google-border px-3 py-1 text-xs text-white hover:bg-google-hover"
          >
            Reset filters
          </button>
        </div>
      )}

      {/* Compact evidence list */}
      {visibleRecords.length > 0 && (
        <div className="divide-y divide-google-border rounded-xl border border-google-border bg-black/50 overflow-hidden">
          {visibleRecords.map((rec) => {
            const expanded = Boolean(expandedRefs[rec.shortRef]);
            const rawOpen = Boolean(rawOpenRefs[rec.shortRef]);
            const isHighlighted = highlightedRef === rec.shortRef || highlightedRef === rec.rawId;

            return (
              <article
                key={rec.rawId || rec.shortRef}
                id={`evidence-record-${rec.shortRef}`}
                className={`min-w-0 transition-colors ${
                  isHighlighted ? "bg-white/[0.04]" : ""
                }`}
              >
                <button
                  type="button"
                  onClick={() => toggleExpand(rec.shortRef)}
                  aria-expanded={expanded}
                  className="w-full px-4 py-3 text-left hover:bg-google-hover/60 transition-colors"
                >
                  <div className="flex items-start justify-between gap-3 min-w-0">
                    <div className="min-w-0 space-y-1 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        <span className="font-mono font-semibold text-white">
                          {rec.shortRef}
                        </span>
                        {rec.service && (
                          <>
                            <span className="text-google-muted">·</span>
                            <span className="text-neutral-300">{rec.service}</span>
                          </>
                        )}
                        {rec.integration && (
                          <>
                            <span className="text-google-muted">·</span>
                            <span className="text-google-muted">{rec.integration}</span>
                          </>
                        )}
                        <span className="text-google-muted">·</span>
                        <span className="text-google-muted">{rec.typeLabel}</span>
                        {rec.severity && (
                          <span
                            className={`rounded-full border px-1.5 py-0.2 text-[10px] font-medium ${severityPillStyle(
                              rec.severity
                            )}`}
                          >
                            {rec.severity}
                          </span>
                        )}
                        {rec.cited && (
                          <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.2 text-[10px] font-medium text-emerald-300">
                            Cited
                          </span>
                        )}
                        {!rec.cited && rec.provisional && (
                          <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.2 text-[10px] font-medium text-amber-300">
                            Provisional
                          </span>
                        )}
                      </div>

                      <div className="text-xs font-medium text-neutral-100 break-words [overflow-wrap:anywhere]">
                        {rec.headline}
                      </div>

                      {rec.previewItems.length > 0 && (
                        <div className="text-[11px] text-google-muted flex flex-wrap gap-x-2 gap-y-0.5">
                          {rec.previewItems.join(" | ")}
                        </div>
                      )}
                    </div>

                    <div className="flex items-center gap-2 shrink-0 text-[11px] text-google-muted">
                      {rec.timestampLabel && (
                        <span className="hidden sm:inline font-mono">
                          {rec.timestampLabel}
                        </span>
                      )}
                      {expanded ? (
                        <ChevronDown size={14} className="text-neutral-300" />
                      ) : (
                        <ChevronRight size={14} />
                      )}
                    </div>
                  </div>
                </button>

                {expanded && (
                  <div className="border-t border-google-border/70 bg-google-surface/50 px-4 py-3 space-y-3 text-xs">
                    {rec.timestampLabel && (
                      <div className="sm:hidden text-[11px] font-mono text-google-muted">
                        {rec.timestampLabel}
                      </div>
                    )}

                    <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-2.5">
                      <MetadataField label="Evidence ID" value={rec.metadataSummary.evidenceId} />
                      <MetadataField label="Correlation ID" value={rec.metadataSummary.correlationId} />
                      <MetadataField label="Trace ID" value={rec.metadataSummary.traceId} />
                      <MetadataField label="Span ID" value={rec.metadataSummary.spanId} />
                      <MetadataField label="Parent span ID" value={rec.metadataSummary.parentSpanId} />
                      <MetadataField label="Request ID" value={rec.metadataSummary.requestId} />
                      <MetadataField label="Event name" value={rec.metadataSummary.eventName} />
                      <MetadataField label="Source provider" value={rec.metadataSummary.provider} />
                      <MetadataField label="Environment" value={rec.metadataSummary.environment} />
                      {Object.entries(rec.structuredFields).map(([k, v]) => (
                        <MetadataField
                          key={k}
                          label={k.replace(/_/g, " ")}
                          value={typeof v === "object" ? JSON.stringify(v) : String(v)}
                        />
                      ))}
                    </dl>

                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-google-border/50">
                      <button
                        type="button"
                        onClick={() => toggleRaw(rec.shortRef)}
                        className="text-[11px] font-medium text-neutral-300 hover:text-white"
                      >
                        {rawOpen ? "Hide raw payload" : "View raw payload"}
                      </button>

                      <button
                        type="button"
                        onClick={() => copyPayload(rec)}
                        className="inline-flex items-center gap-1 rounded border border-google-border px-2 py-1 text-[11px] text-neutral-200 hover:bg-google-hover"
                      >
                        {copiedRef === rec.shortRef ? (
                          <>
                            <Check size={11} className="text-emerald-400" />
                            <span>Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy size={11} />
                            <span>{rec.isJsonPayload ? "Copy JSON" : "Copy content"}</span>
                          </>
                        )}
                      </button>
                    </div>

                    {rawOpen && (
                      <pre className="max-w-full overflow-x-auto whitespace-pre rounded-lg border border-google-border bg-black p-3 font-mono text-[11px] leading-relaxed text-neutral-200">
                        {rec.rawPayloadText}
                      </pre>
                    )}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}

      {/* Pagination */}
      {filteredRecords.length > PAGE_SIZE && (
        <div className="flex items-center justify-between gap-3 pt-1 text-xs text-google-muted">
          <span>
            Showing {pageStart + 1}–{Math.min(pageStart + PAGE_SIZE, filteredRecords.length)} of{" "}
            {filteredRecords.length}
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-google-border px-2.5 py-1 text-neutral-200 hover:bg-google-hover disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Previous
            </button>
            <span className="font-mono text-[11px] px-1">
              {safePage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="rounded border border-google-border px-2.5 py-1 text-neutral-200 hover:bg-google-hover disabled:opacity-40 disabled:cursor-not-allowed"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default EvidenceBrowserTab;
