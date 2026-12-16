import React, { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Loader2 } from "lucide-react";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { investigationsAPI } from "../services/api";
import { formatLocalDateTime } from "../utils/dateTime";
import {
  buildEvidenceIndex,
  evaluateSafetyAndConfidence,
  executionStatusStyle,
  formatStatusLabel,
} from "../utils/investigationPresentation";
import InvestigationHeader from "./investigation/InvestigationHeader";
import InvestigationOverviewTab from "./investigation/InvestigationOverviewTab";
import EvidenceBrowserTab from "./investigation/EvidenceBrowserTab";
import ActivityTimelineTab from "./investigation/ActivityTimelineTab";
import RemediationTab from "./investigation/RemediationTab";

const TABS = [
  { id: "overview", label: "Overview" },
  { id: "evidence", label: "Evidence" },
  { id: "activity", label: "Activity" },
  { id: "remediation", label: "Remediation" },
];

function InvestigationPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const { investigations, loading, loadError } = useAppData();
  const [activeTab, setActiveTab] = useState("overview");
  const [highlightedRef, setHighlightedRef] = useState(null);
  const [detail, setDetail] = useState(null);
  const [detailError, setDetailError] = useState("");
  const [retrying, setRetrying] = useState(false);

  const list = Object.values(investigations);

  useEffect(() => {
    setDetail(null);
    setDetailError("");
    setActiveTab("overview");
    setHighlightedRef(null);
    if (!id) return;
    let active = true;
    let timer;
    const loadProgress = async () => {
      try {
        const response = await investigationsAPI.get(id);
        if (!active) return;
        setDetail(response.data);
        if (["queued", "running"].includes(String(response.data.status).toLowerCase())) {
          timer = window.setTimeout(loadProgress, 2000);
        }
      } catch (error) {
        if (active) {
          setDetailError(
            error.response?.data?.detail || "Could not load this investigation."
          );
        }
      }
    };
    loadProgress();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [id]);

  const evidenceIndex = useMemo(() => buildEvidenceIndex(detail), [detail]);
  const safety = useMemo(() => evaluateSafetyAndConfidence(detail), [detail]);

  const handleSelectEvidenceRef = (shortRef) => {
    setHighlightedRef(shortRef);
    setActiveTab("evidence");
  };

  const handleRetry = async () => {
    if (!detail?.investigation_id || retrying) return;
    setRetrying(true);
    try {
      const response = await investigationsAPI.retry(detail.investigation_id);
      const nextId = response.data?.investigation_id;
      if (nextId) {
        navigate(`/investigations/${nextId}`);
      }
    } catch (error) {
      setDetailError(
        error.response?.data?.detail || "Could not retry this investigation."
      );
    } finally {
      setRetrying(false);
    }
  };

  if (!id) {
    return (
      <AppLayout>
        <main className="max-w-5xl mx-auto px-4 sm:px-6 pt-8 pb-16 space-y-3">
          <h1 className="text-2xl font-semibold text-white">Investigations</h1>
          {loadError && (
            <p role="alert" className="text-sm text-red-300">
              {loadError}
            </p>
          )}
          {loading ? (
            <div
              role="status"
              className="flex min-h-48 flex-col items-center justify-center gap-3 text-sm text-google-muted"
            >
              <Loader2 size={28} className="animate-spin text-google-muted" aria-hidden="true" />
              <span>Loading investigations…</span>
            </div>
          ) : list.length === 0 ? (
            <p className="rounded-xl border border-google-border bg-google-surface p-6 text-sm text-google-muted">
              No investigations have been recorded.
            </p>
          ) : (
            <div className="divide-y divide-google-border rounded-xl border border-google-border bg-google-surface overflow-hidden">
              {list.map((item) => (
                <Link
                  key={item.investigation_id}
                  to={`/investigations/${item.investigation_id}`}
                  className="block px-4 py-3 hover:bg-google-hover/60 transition-colors"
                >
                  <div className="flex items-center justify-between gap-3">
                    <span className="font-mono text-sm font-medium text-white">
                      {item.display_id}
                    </span>
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${executionStatusStyle(
                        item.status
                      )}`}
                    >
                      {formatStatusLabel(item.status)}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-google-muted">
                    {item.incident_id || item.scenario_id} · {item.workflow} ·{" "}
                    {formatLocalDateTime(item.created_at)}
                  </p>
                </Link>
              ))}
            </div>
          )}
        </main>
      </AppLayout>
    );
  }

  if (!detail) {
    return (
      <AppLayout>
        {detailError ? (
          <div className="mx-auto max-w-5xl px-4 py-12 text-sm text-google-muted">
            {detailError}
          </div>
        ) : (
          <div
            role="status"
            className="flex min-h-[60vh] flex-col items-center justify-center gap-3 text-sm text-google-muted"
          >
            <Loader2 size={30} className="animate-spin text-google-muted" aria-hidden="true" />
            <span>Loading investigation…</span>
          </div>
        )}
      </AppLayout>
    );
  }

  const isFailedRun = ["failed", "timed_out", "interrupted"].includes(detail.status);

  return (
    <AppLayout>
      <main className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 pt-10 pb-16">
        <div className="min-w-0 overflow-hidden rounded-2xl border border-google-border bg-google-surface p-5 sm:p-6 space-y-5">
          <InvestigationHeader
            detail={detail}
            tabs={TABS}
            activeTab={activeTab}
            onSelectTab={setActiveTab}
            evidenceCount={evidenceIndex.totalCount}
            retrying={retrying}
            onRetry={detail.telemetry_source === "fixture_replay" ? handleRetry : undefined}
          />

          {activeTab === "overview" && (
            <InvestigationOverviewTab
              detail={detail}
              evidenceIndex={evidenceIndex}
              safety={safety}
              onSelectEvidenceRef={handleSelectEvidenceRef}
              onSwitchTab={setActiveTab}
            />
          )}

          {activeTab === "evidence" && (
            <EvidenceBrowserTab
              evidenceIndex={evidenceIndex}
              isFailedRun={isFailedRun}
              highlightedRef={highlightedRef}
              onClearHighlight={() => setHighlightedRef(null)}
            />
          )}

          {activeTab === "activity" && (
            <ActivityTimelineTab
              detail={detail}
              evidenceIndex={evidenceIndex}
              safety={safety}
              onSelectEvidenceRef={handleSelectEvidenceRef}
            />
          )}

          {activeTab === "remediation" && (
            <RemediationTab detail={detail} safety={safety} />
          )}
        </div>
      </main>
    </AppLayout>
  );
}

export default InvestigationPage;
