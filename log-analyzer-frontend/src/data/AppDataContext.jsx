import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import {
  authAPI,
  incidentsAPI,
  integrationsAPI,
  investigationsAPI,
  isAuthenticated,
  monitorsAPI,
  safetyPoliciesAPI,
} from "../services/api";

const DataContext = createContext(null);

function toInvestigationMap(items = []) {
  return Object.fromEntries(
    items.map((item) => [
      item.investigation_id,
      {
        ...item,
        metrics: {
          latency_ms: item.latency_ms,
          total_tokens: item.total_tokens,
          estimated_cost_usd: item.estimated_cost_usd,
        },
      },
    ]),
  );
}

export function AppDataProvider({ children }) {
  const [incidents, setIncidents] = useState([]);
  const [investigations, setInvestigations] = useState({});
  const [monitors, setMonitors] = useState([]);
  const [policies, setPolicies] = useState([]);
  const [integrations, setIntegrations] = useState([]);
  const [settings, setSettings] = useState({});
  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState("");

  const refresh = useCallback(async () => {
    if (!isAuthenticated()) {
      setIncidents([]);
      setInvestigations({});
      setMonitors([]);
      setPolicies([]);
      setIntegrations([]);
      setSettings({});
      return;
    }

    setLoading(true);
    setLoadError("");
    try {
      const [me, incidentPage, integrationList, monitorList, policyList, invList] =
        await Promise.all([
          authAPI.getMe(),
          incidentsAPI.list({ page: 1, page_size: 50 }),
          integrationsAPI.list(),
          monitorsAPI.list(),
          safetyPoliciesAPI.list(),
          investigationsAPI.list({ limit: 50 }),
        ]);
      setSettings(me.data);
      setIncidents(incidentPage.data.items || []);
      setIntegrations(integrationList.data.integrations || []);
      setMonitors(monitorList.data.monitors || []);
      setPolicies(policyList.data.policies || []);
      setInvestigations(toInvestigationMap(invList.data.investigations || []));
    } catch (error) {
      setLoadError(
        error.response?.data?.detail || "Could not load data from IncidentLens.",
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const onAuthChange = () => refresh();
    refresh();
    window.addEventListener("incidentlens:auth-changed", onAuthChange);
    return () => window.removeEventListener("incidentlens:auth-changed", onAuthChange);
  }, [refresh]);

  const updateIncidentStatus = useCallback(async (incidentId, status) => {
    await incidentsAPI.updateStatus(incidentId, status);
    setIncidents((current) =>
      current.map((incident) =>
        incident.id === incidentId ? { ...incident, status } : incident
      )
    );
    void refresh();
  }, [refresh]);

  const refreshIntegrations = useCallback(async () => {
    const response = await integrationsAPI.list();
    setIntegrations(response.data.integrations || []);
  }, []);

  const triggerInvestigation = useCallback(async (incidentId, workflow = "agentic") => {
    const response = await incidentsAPI.investigate(incidentId, { workflow });
    const investigationId = response.data.investigation_id;
    // The endpoint acknowledges a durable queue record. Don't make the UI wait
    // for unrelated settings, integrations, and incident-list reads to finish.
    void refresh();
    return investigationId;
  }, [refresh]);

  const submitInvestigationFeedback = useCallback(
    async (id, feedback) => {
      await investigationsAPI.submitFeedback(id, feedback);
      const response = await investigationsAPI.get(id);
      setInvestigations((current) => ({ ...current, [id]: response.data }));
    },
    [],
  );

  const syncMonitors = useCallback(async () => {
    await monitorsAPI.sync();
    await refresh();
  }, [refresh]);

  const saveIntegration = useCallback(async (key, { connected = true, config }) => {
    const response = await integrationsAPI.update(key, { enabled: connected, config });
    await refresh();
    return {
      ...response.data.integration,
      connect_error: response.data.connect_error,
    };
  }, [refresh]);

  const disconnectIntegration = useCallback(async (key) => {
    await integrationsAPI.disconnect(key);
    await refresh();
  }, [refresh]);

  const saveSettings = useCallback(async (updates) => {
    const response = await authAPI.updateSettings(updates);
    setSettings(response.data.project);
    void refresh();
    return response.data.project;
  }, [refresh]);

  const clearIncidentData = useCallback(async () => {
    await incidentsAPI.clear();
    await refresh();
  }, [refresh]);

  const deleteProject = useCallback(async () => {
    await authAPI.deleteProject();
  }, []);

  return (
    <DataContext.Provider
      value={{
        incidents,
        investigations,
        monitors,
        policies,
        integrations,
        settings,
        loading,
        loadError,
        refresh,
        refreshIntegrations,
        updateIncidentStatus,
        triggerInvestigation,
        submitInvestigationFeedback,
        syncMonitors,
        saveIntegration,
        disconnectIntegration,
        saveSettings,
        clearIncidentData,
        deleteProject,
      }}
    >
      {children}
    </DataContext.Provider>
  );
}

export function useAppData() {
  const context = useContext(DataContext);
  if (!context) {
    throw new Error("useAppData must be used inside AppDataProvider");
  }
  return context;
}

// Legacy aliases remain for existing component tests while application screens migrate.
export const MockStoreProvider = AppDataProvider;
export const useMockStore = useAppData;
