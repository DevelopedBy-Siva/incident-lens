import { useState, useEffect, useCallback } from "react";
import { Link } from "react-router-dom";
import {
  incidentsAPI,
  integrationsAPI,
  monitorsAPI,
  rulesAPI,
  safetyPoliciesAPI,
} from "../services/api";
import Navbar from "./Navbar";
import IncidentCard from "./IncidentCard";
import {
  Activity,
  AlertTriangle,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Lock,
  Plus,
  RefreshCw,
  Shield,
  Sliders,
  Trash2,
} from "lucide-react";

const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"];
const PRIORITY_OPTIONS = ["P1", "P2", "P3", "P4"];

function SeveritySelect({ value, onChange }) {
  const toggle = (severity) => {
    onChange(
      value.includes(severity)
        ? value.filter((item) => item !== severity)
        : [...value, severity],
    );
  };

  const selectionLabel =
    value.length === 0 || value.length === SEVERITY_OPTIONS.length
      ? "All severities"
      : `${value.length} selected`;

  return (
    <details className="group relative">
      <summary className="flex w-full cursor-pointer list-none items-center justify-between rounded-lg border border-google-border bg-white px-3 py-2 text-sm text-google-muted focus:ring-1 focus:ring-google-blue [&::-webkit-details-marker]:hidden">
        <span>{selectionLabel}</span>
        <ChevronDown
          size={14}
          className="transition-transform group-open:rotate-180"
        />
      </summary>
      <div className="absolute z-50 mt-1 w-full rounded-lg border border-google-border bg-white p-2 shadow-google">
        {SEVERITY_OPTIONS.map((severity) => (
          <label
            key={severity}
            className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-2 text-sm text-google-text hover:bg-google-hover"
          >
            <input
              type="checkbox"
              checked={value.includes(severity)}
              onChange={() => toggle(severity)}
              className="h-4 w-4 rounded border-google-border text-google-blue focus:ring-google-blue"
            />
            <span className="capitalize">{severity}</span>
          </label>
        ))}
      </div>
    </details>
  );
}

function useDebounce(value, delay) {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const h = setTimeout(() => setDebounced(value), delay);
    return () => clearTimeout(h);
  }, [value, delay]);
  return debounced;
}

function Dashboard() {
  const [activeTab, setActiveTab] = useState("incidents");
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [liveReady, setLiveReady] = useState(null);
  const [filters, setFilters] = useState({
    status: "",
    severity: [],
    search: "",
  });
  const [pagination, setPagination] = useState({
    page: 1,
    pageSize: 10,
    total: 0,
    totalPages: 0,
  });

  // Monitors & Rules state
  const [monitors, setMonitors] = useState([]);
  const [datadogConnected, setDatadogConnected] = useState(false);
  const [syncingMonitors, setSyncingMonitors] = useState(false);
  const [rules, setRules] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [rulesError, setRulesError] = useState("");
  const [newRule, setNewRule] = useState({
    name: "",
    priorities: ["P1"],
    servicesText: "",
    auto_investigate: true,
  });
  const [newPolicy, setNewPolicy] = useState({
    title: "",
    description: "",
  });

  const debouncedFilters = useDebounce(filters, 400);

  useEffect(() => {
    integrationsAPI
      .list()
      .then((res) => {
        setLiveReady(Boolean(res.data?.live_workflow_ready));
        const dd = (res.data?.integrations || []).find((i) => i.key === "datadog");
        setDatadogConnected(Boolean(dd?.connected));
      })
      .catch(() => {});
  }, []);

  const fetchIncidents = useCallback(async (f, page, pageSize) => {
    try {
      const res = await incidentsAPI.list({
        status: f.status || undefined,
        search: f.search || undefined,
        severity: f.severity.length ? f.severity.join(",") : undefined,
        page,
        page_size: pageSize,
      });
      setIncidents(res.data.items);
      setPagination((current) => ({
        ...current,
        page: res.data.page,
        pageSize: res.data.page_size,
        total: res.data.total,
        totalPages: res.data.total_pages,
      }));
    } catch (e) {
      console.error("fetch incidents:", e);
    } finally {
      setLoading(false);
    }
  }, []);

  const fetchMonitorsAndRules = useCallback(async () => {
    try {
      const [mRes, rRes, pRes] = await Promise.all([
        monitorsAPI.list(),
        rulesAPI.list(),
        safetyPoliciesAPI.list(),
      ]);
      setMonitors(mRes.data?.monitors || []);
      setDatadogConnected(Boolean(mRes.data?.datadog_connected));
      setRules(rRes.data?.rules || []);
      setPolicies(pRes.data?.policies || []);
      setRulesError("");
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Failed to load monitors and rules.");
    }
  }, []);

  useEffect(() => {
    setLoading(true);
    fetchIncidents(
      debouncedFilters,
      pagination.page,
      pagination.pageSize,
    );
  }, [
    debouncedFilters,
    pagination.page,
    pagination.pageSize,
    fetchIncidents,
  ]);

  useEffect(() => {
    if (activeTab === "rules") {
      fetchMonitorsAndRules();
    }
  }, [activeTab, fetchMonitorsAndRules]);

  useEffect(() => {
    const t = setInterval(
      () =>
        fetchIncidents(
          debouncedFilters,
          pagination.page,
          pagination.pageSize,
        ),
      5000,
    );
    return () => clearInterval(t);
  }, [
    debouncedFilters,
    pagination.page,
    pagination.pageSize,
    fetchIncidents,
  ]);

  const updateFilters = (changes) => {
    setFilters((current) => ({ ...current, ...changes }));
    setPagination((current) => ({ ...current, page: 1 }));
  };

  const handleClose = async (id) => {
    await incidentsAPI.close(id);
    fetchIncidents(debouncedFilters, pagination.page, pagination.pageSize);
  };
  const handleIgnore = async (id) => {
    await incidentsAPI.ignore(id);
    fetchIncidents(debouncedFilters, pagination.page, pagination.pageSize);
  };
  const handleAnalyze = async (id) => {
    await incidentsAPI.investigate(id, { workflow: "auto" });
    await fetchIncidents(debouncedFilters, pagination.page, pagination.pageSize);
  };

  const handleSyncMonitors = async () => {
    setSyncingMonitors(true);
    setRulesError("");
    try {
      await monitorsAPI.sync({ create_incidents_for_alerting: true });
      await fetchMonitorsAndRules();
      await fetchIncidents(debouncedFilters, pagination.page, pagination.pageSize);
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Failed to sync Datadog monitors.");
    } finally {
      setSyncingMonitors(false);
    }
  };

  const handleCreateRule = async (e) => {
    e.preventDefault();
    if (!newRule.name.trim()) return;
    setRulesError("");
    try {
      await rulesAPI.create({
        name: newRule.name.trim(),
        priorities: newRule.priorities,
        services: newRule.servicesText
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        auto_investigate: newRule.auto_investigate,
        enabled: true,
      });
      setNewRule({ name: "", priorities: ["P1"], servicesText: "", auto_investigate: true });
      await fetchMonitorsAndRules();
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Could not create investigation rule.");
    }
  };

  const handleToggleRule = async (rule) => {
    try {
      await rulesAPI.update(rule.id, {
        name: rule.name,
        description: rule.description,
        enabled: !rule.enabled,
        auto_investigate: rule.auto_investigate,
        priorities: rule.priorities,
        services: rule.services,
        monitor_ids: rule.monitor_ids,
        tags: rule.tags,
      });
      await fetchMonitorsAndRules();
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Could not update rule.");
    }
  };

  const handleDeleteRule = async (ruleId) => {
    try {
      await rulesAPI.remove(ruleId);
      await fetchMonitorsAndRules();
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Could not delete rule.");
    }
  };

  const handleCreatePolicy = async (e) => {
    e.preventDefault();
    if (!newPolicy.title.trim() || !newPolicy.description.trim()) return;
    setRulesError("");
    try {
      await safetyPoliciesAPI.create({
        title: newPolicy.title.trim(),
        description: newPolicy.description.trim(),
        action_scope: "prohibit_mutation",
        enabled: true,
      });
      setNewPolicy({ title: "", description: "" });
      await fetchMonitorsAndRules();
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Could not create safety policy.");
    }
  };

  const handleTogglePolicy = async (policy) => {
    if (policy.locked) return;
    try {
      await safetyPoliciesAPI.update(policy.id, { enabled: !policy.enabled });
      await fetchMonitorsAndRules();
    } catch (err) {
      setRulesError(err.response?.data?.detail || "Could not update safety policy.");
    }
  };

  const toggleNewRulePriority = (pri) => {
    setNewRule((prev) => ({
      ...prev,
      priorities: prev.priorities.includes(pri)
        ? prev.priorities.filter((p) => p !== pri)
        : [...prev.priorities, pri],
    }));
  };

  const stats = {
    total: pagination.total,
    totalEvents: incidents.reduce((s, i) => s + i.count, 0),
    investigated: incidents.filter((i) => i.latest_investigation || i.analysis).length,
    linkedPrs: incidents.filter((i) => (i.linked_prs || []).length > 0).length,
  };

  return (
    <div className="app-shell">
      <div className="app-canvas">
        <Navbar />
        <div className="max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8 pt-12 pb-16">
          <div className="mb-8 flex flex-col md:flex-row md:items-end justify-between gap-4">
            <div>
              <h1 className="text-4xl sm:text-5xl font-semibold tracking-[-0.04em] text-google-text">
                Incident Dashboard
              </h1>
              <p className="text-sm text-google-muted mt-2">
                Consume monitor alerts from Datadog, govern investigation rules, and manage incident lifecycles.
              </p>
            </div>
            <div className="inline-flex rounded-xl border border-google-border bg-white p-1">
              <button
                type="button"
                onClick={() => setActiveTab("incidents")}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition-colors ${
                  activeTab === "incidents"
                    ? "bg-google-text text-white"
                    : "text-google-muted hover:text-google-text"
                }`}
              >
                <Activity size={13} />
                <span>Incidents</span>
              </button>
              <button
                type="button"
                onClick={() => setActiveTab("rules")}
                className={`inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium transition-colors ${
                  activeTab === "rules"
                    ? "bg-google-text text-white"
                    : "text-google-muted hover:text-google-text"
                }`}
              >
                <Sliders size={13} />
                <span>Monitors &amp; Rules</span>
              </button>
            </div>
          </div>

          {liveReady === false && (
            <div className="mb-8 flex flex-col gap-4 rounded-lg border border-amber-300 bg-amber-50 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex items-start gap-3">
                <AlertTriangle
                  className="mt-0.5 shrink-0 text-amber-700"
                  size={18}
                />
                <div>
                  <p className="text-sm font-medium text-amber-800">
                    Connect Datadog and LLM Provider
                  </p>
                  <p className="mt-0.5 text-xs text-amber-700">
                    Open Integrations to connect your Datadog monitors, alert webhook, and model access.
                  </p>
                </div>
              </div>
              <Link
                to="/integrations"
                className="shrink-0 rounded-lg border border-amber-400 bg-white px-4 py-2 text-center text-xs font-medium text-amber-800 transition-colors hover:bg-google-bg"
              >
                Open Integrations
              </Link>
            </div>
          )}

          {activeTab === "incidents" ? (
            <>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-8">
                {[
                  { label: "Matching incidents", value: stats.total },
                  { label: "Alert events", value: stats.totalEvents },
                  { label: "Investigated", value: stats.investigated },
                  { label: "Linked PRs", value: stats.linkedPrs },
                ].map(({ label, value }) => (
                  <div key={label} className="soft-card py-6 px-6">
                    <div className="text-4xl sm:text-5xl font-semibold tracking-[-0.04em] text-google-text">
                      {value}
                    </div>
                    <div className="text-xs font-medium text-google-muted mt-3">
                      {label}
                    </div>
                  </div>
                ))}
              </div>

              <div className="soft-card relative z-20 overflow-visible p-5 mb-6 space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div>
                    <label className="block text-xs text-google-muted mb-1.5">
                      Lifecycle Status
                    </label>
                    <select
                      value={filters.status}
                      onChange={(e) => updateFilters({ status: e.target.value })}
                      className="text-sm bg-white w-full px-3 py-2 border border-google-border rounded-lg text-google-muted focus:ring-1 focus:ring-google-blue"
                    >
                      <option value="">All statuses</option>
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="mitigated">Mitigated</option>
                      <option value="closed">Closed</option>
                      <option value="ignored">Ignored</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs text-google-muted mb-1.5">
                      Severity
                    </label>
                    <SeveritySelect
                      value={filters.severity}
                      onChange={(severity) => updateFilters({ severity })}
                    />
                  </div>
                  <div>
                    <label className="block text-xs text-google-muted mb-1.5">
                      Search incidents
                    </label>
                    <input
                      type="text"
                      value={filters.search}
                      onChange={(e) => updateFilters({ search: e.target.value })}
                      placeholder="Search service, monitor, or signature"
                      className="text-sm bg-white w-full px-3 py-2 border border-google-border rounded-lg text-google-muted placeholder:text-google-muted focus:ring-1 focus:ring-google-blue"
                    />
                  </div>
                </div>
              </div>

              <section className="relative z-0 rounded-2xl border border-google-border bg-google-subtle/90 p-4 sm:p-5">
                <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <p className="text-xs text-google-muted">
                      {pagination.total} matching incidents
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 sm:justify-end">
                    <label className="flex items-center gap-2 text-xs text-google-muted">
                      Per page
                      <select
                        value={pagination.pageSize}
                        onChange={(event) =>
                          setPagination((current) => ({
                            ...current,
                            page: 1,
                            pageSize: Number(event.target.value),
                          }))
                        }
                        className="rounded-lg border border-google-border bg-white px-2 py-1.5 text-xs text-google-text focus:ring-1 focus:ring-google-blue"
                      >
                        {[5, 10, 20, 50].map((size) => (
                          <option key={size} value={size}>
                            {size}
                          </option>
                        ))}
                      </select>
                    </label>

                    <span className="min-w-20 text-center text-xs text-google-muted">
                      Page {pagination.totalPages ? pagination.page : 0} of{" "}
                      {pagination.totalPages}
                    </span>

                    <button
                      type="button"
                      aria-label="Previous page"
                      disabled={pagination.page <= 1}
                      onClick={() =>
                        setPagination((current) => ({
                          ...current,
                          page: current.page - 1,
                        }))
                      }
                      className="rounded-lg border border-google-border bg-white p-1.5 text-google-muted transition-colors hover:bg-google-hover hover:text-google-text disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <ChevronLeft size={14} />
                    </button>
                    <button
                      type="button"
                      aria-label="Next page"
                      disabled={
                        pagination.totalPages === 0 ||
                        pagination.page >= pagination.totalPages
                      }
                      onClick={() =>
                        setPagination((current) => ({
                          ...current,
                          page: current.page + 1,
                        }))
                      }
                      className="rounded-lg border border-google-border bg-white p-1.5 text-google-muted transition-colors hover:bg-google-hover hover:text-google-text disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      <ChevronRight size={14} />
                    </button>
                  </div>
                </div>

                {loading ? (
                  <div className="rounded-xl border border-google-border bg-white py-12 text-center">
                    <span className="loader" />
                    <p className="mt-4 text-sm text-google-muted">
                      Loading incidents...
                    </p>
                  </div>
                ) : incidents.length === 0 ? (
                  <div className="rounded-xl border border-google-border bg-white py-16 text-center">
                    <AlertTriangle
                      className="mx-auto mb-3 text-google-muted"
                      size={32}
                    />
                    <p className="text-sm text-google-muted">
                      {filters.status || filters.severity.length || filters.search
                        ? "No incidents match your filters"
                        : "No monitor alerts received yet"}
                    </p>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 gap-3">
                    {incidents.map((incident) => (
                      <IncidentCard
                        key={incident.id}
                        incident={incident}
                        analysis={incident.analysis}
                        onClose={handleClose}
                        onIgnore={handleIgnore}
                        onAnalyze={handleAnalyze}
                      />
                    ))}
                  </div>
                )}
              </section>
            </>
          ) : (
            <div className="space-y-6">
              {rulesError && (
                <div className="rounded-xl border border-google-red/30 bg-red-50 px-4 py-3 text-xs text-google-red">
                  {rulesError}
                </div>
              )}

              {/* Three distinct rule types */}
              <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="soft-card p-5">
                  <span className="rounded-full border border-google-border bg-google-subtle px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-google-muted">
                    Owned by Datadog
                  </span>
                  <h2 className="text-sm font-semibold text-google-text mt-2">
                    1. Detection rules
                  </h2>
                  <p className="text-xs text-google-muted mt-1">
                    Thresholds, evaluation windows, and recovery conditions live in Datadog monitors (e.g., checkout HTTP 500 rate &gt; 5% for 5m).
                  </p>
                </div>
                <div className="soft-card p-5">
                  <span className="rounded-full border border-google-blue/30 bg-google-blue/10 px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-google-blue">
                    Owned by IncidentLens
                  </span>
                  <h2 className="text-sm font-semibold text-google-text mt-2">
                    2. Investigation rules
                  </h2>
                  <p className="text-xs text-google-muted mt-1">
                    Define how IncidentLens responds to incoming monitor alerts (e.g., auto-investigate P1 checkout or payment alerts).
                  </p>
                </div>
                <div className="soft-card p-5">
                  <span className="rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-amber-800">
                    Owned by IncidentLens
                  </span>
                  <h2 className="text-sm font-semibold text-google-text mt-2">
                    3. Agent safety policies
                  </h2>
                  <p className="text-xs text-google-muted mt-1">
                    Enforce strict operational guardrails (e.g., never restart a production service, require human PR review).
                  </p>
                </div>
              </section>

              {/* Datadog Monitors */}
              <section className="soft-card p-6 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div>
                    <h2 className="text-base font-semibold text-google-text">
                      Connected Datadog Monitors ({monitors.length})
                    </h2>
                    <p className="text-xs text-google-muted mt-0.5">
                      Monitors synced via the Datadog Monitors API with group states.
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={!datadogConnected || syncingMonitors}
                    onClick={handleSyncMonitors}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-google-border bg-white px-3.5 py-2 text-xs font-medium text-google-text hover:bg-google-hover disabled:opacity-50"
                  >
                    <RefreshCw size={13} className={syncingMonitors ? "animate-spin" : ""} />
                    <span>{syncingMonitors ? "Syncing..." : "Sync from Datadog"}</span>
                  </button>
                </div>

                {monitors.length === 0 ? (
                  <div className="rounded-xl border border-google-border bg-google-subtle p-4 text-xs text-google-muted">
                    {datadogConnected
                      ? "No monitors synced yet. Click Sync from Datadog to import your existing detection rules."
                      : "Connect Datadog in Integrations to sync monitors or receive alert webhooks."}
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="text-google-muted border-b border-google-border">
                        <tr>
                          <th className="py-2 pr-4 font-medium">Monitor</th>
                          <th className="py-2 pr-4 font-medium">Service</th>
                          <th className="py-2 pr-4 font-medium">Priority</th>
                          <th className="py-2 pr-4 font-medium">State</th>
                          <th className="py-2 font-medium">Detection Condition (Datadog)</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-google-border">
                        {monitors.map((m) => (
                          <tr key={m.id}>
                            <td className="py-2.5 pr-4 font-medium text-google-text">{m.name}</td>
                            <td className="py-2.5 pr-4 font-mono">{m.service}</td>
                            <td className="py-2.5 pr-4 font-mono">{m.priority}</td>
                            <td className="py-2.5 pr-4">{m.overall_state}</td>
                            <td className="py-2.5 font-mono text-google-muted max-w-md truncate">
                              {m.query || "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* Investigation Rules + Agent Safety Policies */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <section className="soft-card p-6 space-y-4">
                  <div>
                    <h2 className="text-base font-semibold text-google-text">
                      Investigation Rules ({rules.length})
                    </h2>
                    <p className="text-xs text-google-muted mt-0.5">
                      Choose which incoming alerts IncidentLens should automatically investigate.
                    </p>
                  </div>

                  <form onSubmit={handleCreateRule} className="rounded-xl border border-google-border bg-google-subtle p-3.5 space-y-3">
                    <input
                      type="text"
                      value={newRule.name}
                      onChange={(e) => setNewRule((p) => ({ ...p, name: e.target.value }))}
                      placeholder="e.g., Automatically investigate P1 checkout alerts"
                      className="w-full rounded-lg border border-google-border bg-white px-3 py-2 text-xs"
                    />
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[11px] text-google-muted">Priorities:</span>
                      {PRIORITY_OPTIONS.map((pri) => (
                        <button
                          key={pri}
                          type="button"
                          onClick={() => toggleNewRulePriority(pri)}
                          className={`rounded-md border px-2 py-0.5 text-[11px] font-mono ${
                            newRule.priorities.includes(pri)
                              ? "border-google-text bg-google-text text-white"
                              : "border-google-border bg-white text-google-muted"
                          }`}
                        >
                          {pri}
                        </button>
                      ))}
                    </div>
                    <input
                      type="text"
                      value={newRule.servicesText}
                      onChange={(e) => setNewRule((p) => ({ ...p, servicesText: e.target.value }))}
                      placeholder="Services (optional, comma-separated, e.g. checkout-service, payment-service)"
                      className="w-full rounded-lg border border-google-border bg-white px-3 py-2 text-xs"
                    />
                    <div className="flex items-center justify-between">
                      <label className="flex items-center gap-2 text-xs text-google-text">
                        <input
                          type="checkbox"
                          checked={newRule.auto_investigate}
                          onChange={(e) =>
                            setNewRule((p) => ({ ...p, auto_investigate: e.target.checked }))
                          }
                        />
                        <span>Auto-investigate on alert</span>
                      </label>
                      <button
                        type="submit"
                        className="inline-flex items-center gap-1 rounded-lg bg-google-blue px-3 py-1.5 text-xs font-medium text-white hover:bg-google-blue-dark"
                      >
                        <Plus size={13} />
                        <span>Add Rule</span>
                      </button>
                    </div>
                  </form>

                  <div className="space-y-2">
                    {rules.length === 0 ? (
                      <p className="text-xs text-google-muted">
                        No investigation rules configured. Alerts still create incidents for manual investigation.
                      </p>
                    ) : (
                      rules.map((rule) => (
                        <div
                          key={rule.id}
                          className="rounded-xl border border-google-border bg-white p-3.5 text-xs flex items-start justify-between gap-3"
                        >
                          <div>
                            <div className="font-semibold text-google-text">{rule.name}</div>
                            <div className="text-google-muted mt-1 flex flex-wrap gap-1.5">
                              <span>
                                {rule.auto_investigate ? "Auto-investigate" : "Manual review"}
                              </span>
                              {rule.priorities?.length > 0 && (
                                <span>· {rule.priorities.join(", ")}</span>
                              )}
                              {rule.services?.length > 0 && (
                                <span className="font-mono">· {rule.services.join(", ")}</span>
                              )}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <button
                              type="button"
                              onClick={() => handleToggleRule(rule)}
                              className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                                rule.enabled
                                  ? "border-google-green/30 bg-green-50 text-google-green"
                                  : "border-google-border bg-google-chip text-google-muted"
                              }`}
                            >
                              {rule.enabled ? "Enabled" : "Paused"}
                            </button>
                            <button
                              type="button"
                              aria-label="Delete rule"
                              onClick={() => handleDeleteRule(rule.id)}
                              className="text-google-muted hover:text-google-red"
                            >
                              <Trash2 size={14} />
                            </button>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </section>

                <section className="soft-card p-6 space-y-4">
                  <div>
                    <h2 className="text-base font-semibold text-google-text flex items-center gap-2">
                      <Shield size={16} />
                      <span>Agent Safety Policies ({policies.length})</span>
                    </h2>
                    <p className="text-xs text-google-muted mt-0.5">
                      Hard boundaries governing what investigation agents can and cannot do.
                    </p>
                  </div>

                  <div className="space-y-2">
                    {policies.map((pol) => (
                      <div
                        key={pol.id}
                        className="rounded-xl border border-google-border bg-white p-3.5 text-xs flex items-start justify-between gap-3"
                      >
                        <div>
                          <div className="font-semibold text-google-text flex items-center gap-1.5">
                            {pol.locked && <Lock size={12} className="text-amber-700" />}
                            <span>{pol.title}</span>
                          </div>
                          <p className="text-google-muted mt-1">{pol.description}</p>
                        </div>
                        <button
                          type="button"
                          disabled={pol.locked}
                          onClick={() => handleTogglePolicy(pol)}
                          className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium shrink-0 ${
                            pol.enabled
                              ? "border-google-green/30 bg-green-50 text-google-green"
                              : "border-google-border bg-google-chip text-google-muted"
                          } ${pol.locked ? "opacity-80 cursor-default" : ""}`}
                        >
                          {pol.locked ? "Enforced" : pol.enabled ? "Enabled" : "Disabled"}
                        </button>
                      </div>
                    ))}
                  </div>

                  <form onSubmit={handleCreatePolicy} className="rounded-xl border border-google-border bg-google-subtle p-3.5 space-y-2.5">
                    <div className="text-xs font-medium text-google-text">
                      Add Custom Safety Policy
                    </div>
                    <input
                      type="text"
                      value={newPolicy.title}
                      onChange={(e) => setNewPolicy((p) => ({ ...p, title: e.target.value }))}
                      placeholder="e.g., Never access payment PII tables"
                      className="w-full rounded-lg border border-google-border bg-white px-3 py-2 text-xs"
                    />
                    <input
                      type="text"
                      value={newPolicy.description}
                      onChange={(e) => setNewPolicy((p) => ({ ...p, description: e.target.value }))}
                      placeholder="Policy constraint description"
                      className="w-full rounded-lg border border-google-border bg-white px-3 py-2 text-xs"
                    />
                    <button
                      type="submit"
                      className="inline-flex items-center gap-1 rounded-lg border border-google-border bg-white px-3 py-1.5 text-xs font-medium text-google-text hover:bg-google-hover"
                    >
                      <Plus size={13} />
                      <span>Add Policy</span>
                    </button>
                  </form>
                </section>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
