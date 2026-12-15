import React, { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import Navbar from "./Navbar";
import { investigationsAPI, logServerAPI, scenariosAPI } from "../services/api";
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Cpu,
  FlaskConical,
  Play,
  Server,
} from "lucide-react";

const WORKFLOW_META = {
  deterministic: {
    label: "Deterministic",
    subtitle: "Predefined tool queries and rule-based correlation",
  },
  single_call_llm: {
    label: "Single-Call LLM",
    subtitle: "Predefined evidence collection followed by one structured model call",
  },
  agentic: {
    label: "Agentic (LangGraph)",
    subtitle: "Bounded iterative tool selection and reasoning graph",
  },
};

const STATUS_BADGE = {
  completed: "bg-green-500/15 text-google-green border-google-green/30",
  running: "bg-google-blue/10 text-google-text border-google-border",
  queued: "bg-google-chip text-google-muted border-google-border",
  failed: "bg-red-500/15 text-google-red border-google-red/30",
  timed_out: "bg-orange-500/15 text-orange-700 border-orange-400/30",
  interrupted: "bg-yellow-500/15 text-yellow-700 border-yellow-400/30",
};

function ScenariosPage() {
  const navigate = useNavigate();
  const [scenarios, setScenarios] = useState([]);
  const [workflows, setWorkflows] = useState([
    "deterministic",
    "single_call_llm",
    "agentic",
  ]);
  const [llmConfigured, setLlmConfigured] = useState(false);
  const [logServerStatus, setLogServerStatus] = useState({
    configured: false,
    reachable: false,
  });
  const [telemetrySource, setTelemetrySource] = useState("fixture_replay");
  const [activeLogServerRun, setActiveLogServerRun] = useState(null);
  const [selectedScenarioId, setSelectedScenarioId] = useState("");
  const [selectedWorkflow, setSelectedWorkflow] = useState("deterministic");
  const [recentRuns, setRecentRuns] = useState([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    Promise.all([
      scenariosAPI.list(),
      investigationsAPI.list({ limit: 8 }).catch(() => ({ data: { investigations: [] } })),
      logServerAPI.status().catch(() => ({ data: { configured: false, reachable: false } })),
    ])
      .then(([scRes, invRes, lsRes]) => {
        if (!active) return;
        const list = scRes.data?.scenarios || [];
        setScenarios(list);
        setWorkflows(scRes.data?.workflows || ["deterministic", "single_call_llm", "agentic"]);
        setLlmConfigured(Boolean(scRes.data?.llm_configured));
        setLogServerStatus(lsRes.data || { configured: false, reachable: false });
        if (list.length > 0) {
          setSelectedScenarioId((prev) => prev || list[0].scenario_id);
        }
        setRecentRuns(invRes.data?.investigations || []);
      })
      .catch((err) => {
        if (!active) return;
        setError(err.response?.data?.detail || "Failed to load scenarios.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const selectedScenario = scenarios.find(
    (s) => s.scenario_id === selectedScenarioId
  );

  useEffect(() => {
    setActiveLogServerRun(null);
  }, [selectedScenarioId]);

  const handleStartLogServerRun = async () => {
    if (!selectedScenarioId) return;
    setError("");
    try {
      const res = await logServerAPI.startRun({
        scenario_id: selectedScenarioId,
        replay_immediately: true,
      });
      setActiveLogServerRun(res.data);
      setTelemetrySource("log_server");
    } catch (err) {
      setError(
        err.response?.data?.detail || "Could not start log-server scenario run."
      );
    }
  };

  const handleResetLogServerRun = async () => {
    if (!activeLogServerRun?.run_id) return;
    setError("");
    try {
      const res = await logServerAPI.resetRun(activeLogServerRun.run_id);
      setActiveLogServerRun(res.data);
    } catch (err) {
      setError(err.response?.data?.detail || "Could not reset log-server run.");
    }
  };

  const handleLaunch = async () => {
    if (!selectedScenarioId) return;
    setSubmitting(true);
    setError("");
    try {
      const payload = {
        scenario_id: selectedScenarioId,
        workflow: selectedWorkflow,
        telemetry_source: telemetrySource,
      };
      if (
        telemetrySource === "log_server" &&
        activeLogServerRun?.scenario_id === selectedScenarioId
      ) {
        payload.log_server_run_id = activeLogServerRun.run_id;
      }
      const res = await investigationsAPI.create(payload);
      navigate(`/investigations/${res.data.investigation_id}`);
    } catch (err) {
      setError(
        err.response?.data?.detail || "Could not start investigation. Please retry."
      );
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-google-bg text-google-text">
      <Navbar />

      <main className="max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-google-muted">
              Incident Workbench
            </p>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight mt-1">
              Incidents
            </h1>
            <p className="text-sm text-google-muted mt-1 max-w-2xl">
              Select an active incident signal, choose a telemetry source and investigation engine,
              and inspect evidence-backed root cause analysis.
            </p>
          </div>
          <Link
            to="/evaluations"
            className="inline-flex items-center gap-2 rounded-lg border border-google-border bg-google-surface px-4 py-2 text-sm font-medium text-google-text hover:bg-google-hover"
          >
            <span>Workflow Benchmarks</span>
            <ArrowRight size={15} />
          </Link>
        </div>

        {error && (
          <div className="rounded-xl border border-google-red/30 bg-red-500/10 px-4 py-3 text-sm text-google-red flex items-center gap-2">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
        )}

        {loading ? (
          <div className="rounded-2xl border border-google-border bg-google-surface p-10 text-center text-sm text-google-muted">
            Loading incidents...
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-[1.35fr_1fr] gap-6 items-start">
            {/* Left: Incident queue */}
            <section className="space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-google-text flex items-center gap-2">
                  <FlaskConical size={16} />
                  <span>Active Incident Queue ({scenarios.length})</span>
                </h2>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {scenarios.map((sc) => {
                  const active = sc.scenario_id === selectedScenarioId;
                  const inc = sc.incident || {};
                  return (
                    <button
                      key={sc.scenario_id}
                      type="button"
                      onClick={() => setSelectedScenarioId(sc.scenario_id)}
                      className={`text-left rounded-xl border p-4 transition-all ${
                        active
                          ? "border-google-text bg-google-surface shadow-google ring-1 ring-google-text"
                          : "border-google-border bg-google-surface hover:bg-google-hover"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-mono font-semibold text-google-muted">
                          {sc.scenario_id}
                        </span>
                        <span className="rounded-full bg-google-chip px-2.5 py-0.5 text-[11px] font-medium text-google-text">
                          {inc.source || "service"}
                        </span>
                      </div>
                      <h3 className="text-sm font-semibold text-google-text mt-2">
                        {sc.title}
                      </h3>
                      <p className="text-xs text-google-muted mt-1 line-clamp-2">
                        {sc.description}
                      </p>
                      <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px] text-google-muted">
                        <span className="inline-flex items-center gap-1">
                          <Clock size={12} />
                          {inc.first_seen
                            ? new Date(inc.first_seen).toLocaleString()
                            : "n/a"}
                        </span>
                        <span>• {inc.count ?? 1} events</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </section>

            {/* Right: Selected symptom detail & launcher */}
            <aside className="rounded-2xl border border-google-border bg-google-surface p-5 shadow-google space-y-5 lg:sticky lg:top-24">
              {selectedScenario ? (
                <>
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-mono text-google-muted">
                        {selectedScenario.scenario_id}
                      </span>
                      <span className="text-xs font-medium text-google-muted">
                        env: {selectedScenario.incident?.environment || "prod"}
                      </span>
                    </div>
                    <h2 className="text-lg font-semibold mt-1">
                      {selectedScenario.title}
                    </h2>
                    <p className="text-sm text-google-muted mt-1">
                      {selectedScenario.description}
                    </p>
                  </div>

                  <div className="space-y-2">
                    <div className="text-xs font-semibold uppercase tracking-wide text-google-muted flex items-center gap-1.5">
                      <Server size={13} />
                      <span>Allowed Service Scope</span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {(selectedScenario.allowed_services || []).map((svc) => (
                        <span
                          key={svc}
                          className="rounded-md bg-google-subtle border border-google-border px-2 py-0.5 text-[11px] font-mono text-google-text"
                        >
                          {svc}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="text-xs font-semibold uppercase tracking-wide text-google-muted">
                      Initial Alert Samples
                    </div>
                    <div className="rounded-lg bg-google-subtle border border-google-border p-3 space-y-1.5 font-mono text-xs text-google-text overflow-x-auto">
                      {(selectedScenario.incident?.sample_lines || []).map((line, i) => (
                        <div key={i} className="whitespace-pre-wrap break-words">
                          {line}
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-2">
                    <div className="text-xs font-semibold uppercase tracking-wide text-google-muted flex items-center justify-between gap-2">
                      <span>Telemetry Source</span>
                      <span className="text-[11px] font-normal">
                        {logServerStatus?.reachable
                          ? "Stream Online"
                          : "Stream Offline"}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-xs">
                      <button
                        type="button"
                        onClick={() => setTelemetrySource("fixture_replay")}
                        className={`rounded-lg border px-3 py-2 text-left transition-colors ${
                          telemetrySource === "fixture_replay"
                            ? "border-google-text bg-google-subtle font-semibold"
                            : "border-google-border bg-white hover:bg-google-hover"
                        }`}
                      >
                        <div>Snapshot Store</div>
                        <div className="text-[11px] font-normal text-google-muted">
                          Recorded telemetry
                        </div>
                      </button>
                      <button
                        type="button"
                        disabled={!logServerStatus?.reachable}
                        onClick={() => setTelemetrySource("log_server")}
                        className={`rounded-lg border px-3 py-2 text-left transition-colors ${
                          telemetrySource === "log_server"
                            ? "border-google-text bg-google-subtle font-semibold"
                            : "border-google-border bg-white hover:bg-google-hover"
                        } ${!logServerStatus?.reachable ? "opacity-50 cursor-not-allowed" : ""}`}
                      >
                        <div>Telemetry Stream</div>
                        <div className="text-[11px] font-normal text-google-muted">
                          {logServerStatus?.reachable ? "Live log-server stream" : "Unavailable"}
                        </div>
                      </button>
                    </div>
                    {logServerStatus?.reachable && telemetrySource === "log_server" && (
                      <div className="rounded-lg border border-google-border bg-google-subtle p-2.5 text-[11px] space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-google-text">
                            {activeLogServerRun
                              ? `Stream ${activeLogServerRun.run_id} (${activeLogServerRun.released_records}/${activeLogServerRun.total_records})`
                              : "Auto-attaches telemetry stream on run"}
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={handleStartLogServerRun}
                              className="rounded border border-google-border bg-white px-2 py-0.5 font-medium hover:bg-google-hover"
                            >
                              {activeLogServerRun ? "New Stream" : "Stage Stream"}
                            </button>
                            {activeLogServerRun && (
                              <button
                                type="button"
                                onClick={handleResetLogServerRun}
                                className="rounded border border-google-border bg-white px-2 py-0.5 font-medium hover:bg-google-hover"
                              >
                                Reset
                              </button>
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="space-y-2">
                    <div className="text-xs font-semibold uppercase tracking-wide text-google-muted flex items-center gap-1.5">
                      <Cpu size={13} />
                      <span>Investigation Approach</span>
                    </div>
                    <div className="space-y-2">
                      {workflows.map((wf) => {
                        const meta = WORKFLOW_META[wf] || { label: wf, subtitle: "" };
                        const requiresLlm = wf !== "deterministic";
                        const disabled = requiresLlm && !llmConfigured;
                        return (
                          <label
                            key={wf}
                            className={`flex items-start gap-3 rounded-xl border p-3 transition-colors ${
                              selectedWorkflow === wf
                                ? "border-google-text bg-google-subtle"
                                : "border-google-border bg-white hover:bg-google-hover"
                            } ${disabled ? "opacity-60 cursor-not-allowed" : "cursor-pointer"}`}
                          >
                            <input
                              type="radio"
                              name="workflow"
                              value={wf}
                              disabled={disabled}
                              checked={selectedWorkflow === wf}
                              onChange={() => setSelectedWorkflow(wf)}
                              className="mt-1"
                            />
                            <div className="flex-1">
                              <div className="text-sm font-medium text-google-text flex items-center justify-between gap-2">
                                <span>{meta.label}</span>
                                {disabled && (
                                  <span className="text-[11px] text-google-muted font-normal">
                                    LLM credentials not configured
                                  </span>
                                )}
                              </div>
                              <p className="text-xs text-google-muted mt-0.5">
                                {meta.subtitle}
                              </p>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={submitting}
                    onClick={handleLaunch}
                    className="w-full inline-flex items-center justify-center gap-2 rounded-xl bg-google-blue px-4 py-3 text-sm font-semibold text-white hover:bg-google-blue-dark disabled:opacity-50"
                  >
                    <Play size={15} />
                    <span>
                      {submitting ? "Starting Investigation..." : "Run Investigation"}
                    </span>
                  </button>
                </>
              ) : (
                <p className="text-sm text-google-muted">
                  Select a scenario to inspect its symptom details.
                </p>
              )}
            </aside>
          </div>
        )}

        {/* Recent investigations */}
        <section className="rounded-2xl border border-google-border bg-google-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold">Recent Investigations</h2>
              <p className="text-xs text-google-muted">
                Session investigation history and terminal outcomes.
              </p>
            </div>
            <Link
              to="/investigations"
              className="text-xs font-medium text-google-text hover:underline"
            >
              View all
            </Link>
          </div>
          {recentRuns.length === 0 ? (
            <p className="text-sm text-google-muted py-2">
              No investigations started yet. Choose a scenario above to run one.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-google-muted border-b border-google-border">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Investigation</th>
                    <th className="py-2 pr-4 font-medium">Incident</th>
                    <th className="py-2 pr-4 font-medium">Engine</th>
                    <th className="py-2 pr-4 font-medium">Status</th>
                    <th className="py-2 pr-4 font-medium">Diagnosis</th>
                    <th className="py-2 font-medium">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-google-border">
                  {recentRuns.map((run) => (
                    <tr key={run.investigation_id} className="hover:bg-google-hover">
                      <td className="py-2.5 pr-4 font-mono">
                        <Link
                          to={`/investigations/${run.investigation_id}`}
                          className="text-google-text font-semibold hover:underline"
                        >
                          {run.investigation_id}
                        </Link>
                      </td>
                      <td className="py-2.5 pr-4 font-mono">{run.scenario_id}</td>
                      <td className="py-2.5 pr-4">{run.workflow}</td>
                      <td className="py-2.5 pr-4">
                        <span
                          className={`inline-block rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                            STATUS_BADGE[run.status] || STATUS_BADGE.queued
                          }`}
                        >
                          {run.status}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4">{run.diagnosis_status || "—"}</td>
                      <td className="py-2.5">
                        {run.latency_ms != null ? `${run.latency_ms.toFixed(1)} ms` : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}

export default ScenariosPage;
