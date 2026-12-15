import React, { createContext, useContext, useEffect, useState } from "react";
import {
  INITIAL_INCIDENTS,
  INITIAL_INTEGRATIONS,
  INITIAL_INVESTIGATIONS,
  INITIAL_MONITORS,
  INITIAL_PROJECT_SETTINGS,
  INITIAL_SAFETY_POLICIES,
} from "./mockData";

const MockStoreContext = createContext(null);

export function MockStoreProvider({ children }) {
  const [incidents, setIncidents] = useState(INITIAL_INCIDENTS);
  const [investigations, setInvestigations] = useState(INITIAL_INVESTIGATIONS);
  const [monitors, setMonitors] = useState(INITIAL_MONITORS);
  const [policies] = useState(INITIAL_SAFETY_POLICIES);
  const [integrations, setIntegrations] = useState(INITIAL_INTEGRATIONS);
  const [settings, setSettings] = useState(INITIAL_PROJECT_SETTINGS);

  useEffect(() => {
    const expected = INITIAL_INTEGRATIONS.map((i) => i.key).join(",");
    const current = integrations.map((i) => i.key).join(",");
    if (expected !== current) {
      setIntegrations(INITIAL_INTEGRATIONS);
    }
  }, [integrations]);

  const updateIncidentStatus = (incidentId, nextStatus) => {
    setIncidents((prev) =>
      prev.map((inc) =>
        inc.id === incidentId ? { ...inc, status: nextStatus } : inc
      )
    );
  };

  const triggerInvestigation = (incidentId) => {
    const inc = incidents.find((item) => item.id === incidentId);
    if (!inc) return null;
    const nextNum = Object.keys(investigations).length + 26;
    const invId = `INV-${String(nextNum).padStart(3, "0")}`;
    const nowIso = new Date().toISOString();
    const obsInt = integrations.find((i) => i.key === "grafana_mcp");
    const providerName = obsInt?.config?.provider === "grafana" ? "Grafana MCP" : "Grafana";

    const newInv = {
      investigation_id: invId,
      display_id: invId,
      incident_id: inc.id,
      incident_display_id: inc.display_id || inc.id,
      incident_title: inc.title,
      scenario_id: inc.monitor_id || inc.id,
      telemetry_source: "grafana_mcp",
      workflow: "agentic",
      status: "completed",
      diagnosis_status: "supported",
      langsmith_trace_id: `ls-run-${invId.toLowerCase()}`,
      langsmith_trace_url: `https://smith.langchain.com/o/shopeasy/projects/p/incident-lens/r/${invId.toLowerCase()}`,
      langsmith_trace_restricted: false,
      initial_incident: {
        incident_id: inc.id,
        source: inc.source,
        environment: inc.environment,
        first_seen: inc.first_seen,
        count: inc.count,
        sample_lines: inc.sample_lines || [],
      },
      steps: [
        {
          step_index: 1,
          stage: "queued",
          status: "completed",
          title: "Manual investigation triggered",
          detail: `Analyzing ${inc.source} (${inc.priority}) via ${providerName}.`,
        },
        {
          step_index: 2,
          stage: "finished",
          status: "completed",
          title: "Investigation completed",
          detail: `Incident remains ${inc.status === "open" ? "investigating" : inc.status} pending review.`,
        },
      ],
      evidence: [
        {
          evidence_id: "E001",
          source_type: "grafana_mcp",
          source: providerName,
          summary: `${inc.monitor_name || inc.source} alert sample`,
          content: inc.sample_lines?.[0] || inc.detection_rule || inc.title,
          metadata: { integration: providerName },
        },
      ],
      tool_events: [
        {
          request: { call_id: "c-new-1", tool_name: "search_logs", arguments: { service: inc.source } },
          result: { status: "ok", duration_ms: 320, evidence_ids: ["E001"] },
        },
      ],
      guardrail_decision: {
        allowed: true,
        effective_severity: inc.priority === "P1" ? "critical" : "high",
        effective_disposition: "NEEDS_ONCALL",
        reason: "Read-only investigation completed within project MCP exposure boundaries.",
        tags: ["read_only_tools", "human_lifecycle_control"],
        blocked_actions: [],
      },
      report: {
        summary: `Manual investigation completed for ${inc.title} on ${inc.source}.`,
        root_cause: inc.analysis?.suspected_root_cause || `Elevated error/latency signal detected by ${inc.monitor_name || inc.source}.`,
        observed_facts: [`[E001] ${inc.sample_lines?.[0] || inc.title}`],
        hypotheses: [],
        supporting_evidence_ids: ["E001"],
        recommended_remediation: [
          "Review exposed service telemetry and confirm mitigation before closing the incident.",
        ],
        structured_remediation: [
          {
            category: "human_reviewed_remediation",
            action: "Review exposed service telemetry and confirm mitigation before closing the incident.",
          },
        ],
        uncertainties: [],
      },
      linked_pr: null,
      metrics: {
        latency_ms: 8400,
        model_latency_ms: 7200,
        tool_latency_ms: 320,
        tool_calls: 1,
        model_calls: 2,
        redundant_tool_calls: 0,
        blocked_tool_calls: 0,
        input_tokens: 2800,
        output_tokens: 640,
        total_tokens: 3440,
        estimated_cost_usd: 0.009,
        model_name: settings.llm_model || "openai/gpt-oss-120b",
      },
      human_feedback: null,
      confirmed_root_cause: null,
      feedback_updated_at: null,
      created_at: nowIso,
      finished_at: nowIso,
    };

    setInvestigations((prev) => ({ ...prev, [invId]: newInv }));
    setIncidents((prev) =>
      prev.map((item) =>
        item.id === incidentId
          ? {
              ...item,
              status: item.status === "open" ? "investigating" : item.status,
              investigation_ids: [invId, ...(item.investigation_ids || [])],
            }
          : item
      )
    );
    return invId;
  };

  const submitInvestigationFeedback = (invId, { feedback, confirmed_root_cause }) => {
    const nowIso = new Date().toISOString();
    setInvestigations((prev) => {
      const existing = prev[invId];
      if (!existing) return prev;
      return {
        ...prev,
        [invId]: {
          ...existing,
          human_feedback: feedback,
          confirmed_root_cause: confirmed_root_cause || null,
          feedback_updated_at: nowIso,
        },
      };
    });
  };

  const syncMonitors = () => {
    const nowIso = new Date().toISOString();
    setMonitors((prev) => prev.map((m) => ({ ...m, last_synced_at: nowIso })));
  };

  const toggleMonitorAutoInvestigate = (monitorId) => {
    setMonitors((prev) =>
      prev.map((m) =>
        m.id === monitorId ? { ...m, auto_investigate: !m.auto_investigate } : m
      )
    );
  };

  const saveIntegration = (key, { connected, config }) => {
    setIntegrations((prev) =>
      prev.map((item) =>
        item.key === key
          ? {
              ...item,
              connected,
              provider: config.provider || item.provider,
              config: { ...item.config, ...config },
            }
          : item
      )
    );
  };

  const disconnectIntegration = (key) => {
    setIntegrations((prev) =>
      prev.map((item) => (item.key === key ? { ...item, connected: false } : item))
    );
  };

  const saveSettings = (updates) => {
    setSettings((prev) => ({ ...prev, ...updates }));
  };

  return (
    <MockStoreContext.Provider
      value={{
        incidents,
        investigations,
        monitors,
        policies,
        integrations,
        settings,
        updateIncidentStatus,
        triggerInvestigation,
        submitInvestigationFeedback,
        syncMonitors,
        toggleMonitorAutoInvestigate,
        saveIntegration,
        disconnectIntegration,
        saveSettings,
      }}
    >
      {children}
    </MockStoreContext.Provider>
  );
}

export function useMockStore() {
  const ctx = useContext(MockStoreContext);
  if (!ctx) {
    throw new Error("useMockStore must be used inside MockStoreProvider");
  }
  return ctx;
}
