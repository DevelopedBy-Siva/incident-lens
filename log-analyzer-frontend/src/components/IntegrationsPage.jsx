import React, { useEffect, useState } from "react";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { integrationsAPI } from "../services/api";
import {
  Activity,
  CheckCircle2,
  Copy,
  Database,
  Eye,
  EyeOff,
  GitBranch,
  Loader2,
  Plug,
  Sparkles,
  X,
} from "lucide-react";

const INTEGRATION_ICONS = {
  grafana_mcp: Activity,
  supabase_mcp: Database,
  github_mcp: GitBranch,
  langsmith: Sparkles,
};

const GRAFANA_INVESTIGATION_CAPABILITIES = [
  {
    key: "logs",
    label: "Log search",
    description: "Search application logs and error events.",
    tools: ["query_loki_logs"],
  },
  {
    key: "metrics",
    label: "Metrics",
    description: "Query service performance and health metrics.",
    tools: ["query_prometheus"],
  },
  {
    key: "trace_search",
    label: "Trace search",
    description: "Find relevant distributed traces.",
    tools: ["search_tempo_traces"],
  },
  {
    key: "trace_details",
    label: "Trace details",
    description: "Inspect spans and service dependencies.",
    tools: ["get_tempo_trace"],
  },
  {
    key: "alerts",
    label: "Alert details",
    description: "Inspect alert conditions and rules.",
    tools: ["alerting_rules_read"],
  },
];

const SUPABASE_INVESTIGATION_CAPABILITIES = [
  {
    key: "schema",
    label: "Schema & table inspection",
    description: "Inspect authorized database tables and column definitions.",
    tools: ["list_tables", "inspect_schema"],
  },
  {
    key: "sql_diagnostics",
    label: "Read-only SQL diagnostics",
    description: "Run AST-validated read-only SELECT queries, connection stats, lock waits, and slow query checks.",
    tools: ["execute_sql", "execute_readonly_sql", "get_connection_stats", "get_lock_waits", "get_slow_queries"],
  },
  {
    key: "db_logs",
    label: "Database & project logs",
    description: "Retrieve read-only Supabase Postgres and API logs.",
    tools: ["get_logs", "query_logs"],
  },
  {
    key: "advisors",
    label: "Performance & security advisors",
    description: "Inspect Supabase performance and security advisory findings.",
    tools: ["get_advisors"],
  },
];

const GITHUB_INVESTIGATION_CAPABILITIES = [
  { key: "code_search", label: "Search application source", description: "Search only approved code directories and refs.", tools: ["search_code"] },
  { key: "code_read", label: "Read source excerpts", description: "Retrieve bounded excerpts from approved source files.", tools: ["get_file_contents"] },
  { key: "commit_history", label: "Commit history", description: "Read commit metadata for approved refs; messages are omitted.", tools: ["list_commits"] },
];

function capabilityOptionsFor(capabilities, tools = []) {
  const discovered = new Map(tools.map((tool) => [tool.name, tool]));
  return capabilities.map((capability) => ({
    ...capability,
    tools: capability.tools
      .map((name) => discovered.get(name))
      .filter((tool) => tool && !tool.platform_locked),
  })).filter((capability) => capability.tools.length > 0);
}

function grafanaCapabilityOptions(tools = []) {
  return capabilityOptionsFor(GRAFANA_INVESTIGATION_CAPABILITIES, tools);
}

function supabaseCapabilityOptions(tools = []) {
  return capabilityOptionsFor(SUPABASE_INVESTIGATION_CAPABILITIES, tools);
}

function githubCapabilityOptions(tools = []) {
  return capabilityOptionsFor(GITHUB_INVESTIGATION_CAPABILITIES, tools);
}

function integrationSignalLabels(item) {
  if (item?.key === "grafana_mcp") {
    const labels = new Map([
      ["logs", "Logs"], ["metrics", "Metrics"],
      ["trace_search", "Traces"], ["trace_details", "Traces"],
      ["alerts", "Alerts"],
    ]);
    return [...new Set(grafanaCapabilityOptions(item.config?.tools || []).map(({ key }) => labels.get(key)))];
  }
  if (item?.key === "supabase_mcp") {
    const labels = new Map([
      ["schema", "Schema"], ["sql_diagnostics", "SQL"],
      ["db_logs", "DB Logs"], ["advisors", "Advisors"],
    ]);
    return [...new Set(supabaseCapabilityOptions(item.config?.tools || []).map(({ key }) => labels.get(key)))];
  }
  if (item?.key === "github_mcp") {
    const labels = new Map([["code_search", "Code"], ["code_read", "Code"], ["commit_history", "History"]]);
    return [...new Set(githubCapabilityOptions(item.config?.tools || []).map(({ key }) => labels.get(key)).filter(Boolean))];
  }
  return [];
}

function integrationDescription(item) {
  if (item?.key === "supabase_mcp") return "Customer application database";
  return item?.description || "";
}

const INPUT_CLASS =
  "w-full rounded-lg border border-google-border bg-black px-3 py-2 text-sm text-white placeholder:text-google-muted focus:border-neutral-500 focus:outline-none";

function FieldLabel({ id, children, required = false }) {
  return (
    <label htmlFor={id} className="block text-xs font-medium text-google-muted mb-1">
      {children}
      {required && (
        <span aria-hidden="true" className="ml-1 text-red-400">
          *
        </span>
      )}
    </label>
  );
}

function SecretField({
  label,
  value,
  onChange,
  placeholder,
  id,
  required = false,
}) {
  const [visible, setVisible] = useState(false);
  const fieldId = id || label.toLowerCase().replace(/[^a-z0-9]+/g, "-");
  return (
    <div>
      <FieldLabel id={fieldId} required={required}>{label}</FieldLabel>
      <div className="relative">
        <input
          id={fieldId}
          type={visible ? "text" : "password"}
          value={value || ""}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          className={`${INPUT_CLASS} pr-9 font-mono`}
        />
        <button
          type="button"
          aria-label={visible ? `Hide ${label}` : `Show ${label}`}
          onClick={() => setVisible((v) => !v)}
          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-google-muted hover:text-google-text"
        >
          {visible ? <EyeOff size={14} /> : <Eye size={14} />}
        </button>
      </div>
    </div>
  );
}

function buildDraftConfig(item) {
  const cloned = JSON.parse(JSON.stringify(item?.config || {}));
  // MCP catalogs and discovery state are server-managed and never belong in the form.
  for (const field of [
    "tools",
    "tools_source",
    "tools_discovered_at",
    "tools_discovery_checked_at",
    "tools_discovery_error",
    "server_tool_names",
    "server_exposed_tools",
    "tracing_enabled",
    "evaluations_enabled",
  ]) {
    delete cloned[field];
  }
  if (item?.key === "github_mcp" && Array.isArray(cloned.repositories)) {
    cloned.repositories_text = cloned.repositories.join(", ");
  }
  if (item?.key === "supabase_mcp") {
    cloned.allowed_schemas_text = Array.isArray(cloned.allowed_schemas)
      ? cloned.allowed_schemas.join(", ")
      : (cloned.allowed_schemas || "public");
    cloned.allowed_tables_text = Array.isArray(cloned.allowed_tables)
      ? cloned.allowed_tables.join(", ")
      : (cloned.allowed_tables || "");
  }
  if (item?.key === "github_mcp") {
    cloned.authorized_refs_text = Array.isArray(cloned.authorized_refs) ? cloned.authorized_refs.join(", ") : (cloned.authorized_refs || cloned.authorized_ref || "");
    cloned.source_directories_text = Array.isArray(cloned.source_directories) ? cloned.source_directories.join(", ") : (cloned.source_directories || "");
  }
  delete cloned.webhook_secret;
  delete cloned.auth_headers;
  return cloned;
}

function IntegrationsPage() {
  const { integrations, saveIntegration, disconnectIntegration, refreshIntegrations, loading, loadError } = useAppData();
  const [activeKey, setActiveKey] = useState(null);
  const [draftConfig, setDraftConfig] = useState({});
  const [connectionMessage, setConnectionMessage] = useState("");
  const [copiedWebhook, setCopiedWebhook] = useState(false);
  const [refreshError, setRefreshError] = useState("");
  const [connecting, setConnecting] = useState(false);
  const [testingConnection, setTestingConnection] = useState(false);
  const [testConnectionMessage, setTestConnectionMessage] = useState("");
  const [connectionSuccess, setConnectionSuccess] = useState(false);
  const [webhookSecret, setWebhookSecret] = useState("");
  const [webhookSecretRevealed, setWebhookSecretRevealed] = useState(false);
  const [webhookSecretBusy, setWebhookSecretBusy] = useState(false);
  const [copiedWebhookSecret, setCopiedWebhookSecret] = useState(false);
  const [integrationsLoaded, setIntegrationsLoaded] = useState(integrations.length > 0);

  useEffect(() => {
    let active = true;
    const loadIntegrations = async () => {
      try {
        await refreshIntegrations();
        if (active) {
          setRefreshError("");
          setIntegrationsLoaded(true);
        }
      } catch (error) {
        if (active) {
          setRefreshError(error.response?.data?.detail || "Could not refresh integrations.");
          setIntegrationsLoaded(true);
        }
      }
    };
    loadIntegrations();
    const timer = window.setInterval(loadIntegrations, 300_000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [refreshIntegrations]);

  const activeIntegration =
    integrations.find((item) => item.key === activeKey) || null;
  const activeDiscoveredTools = Array.isArray(activeIntegration?.config?.tools)
    ? activeIntegration.config.tools
    : [];
  const activeGrafanaCapabilities = activeIntegration?.key === "grafana_mcp"
    ? grafanaCapabilityOptions(activeDiscoveredTools)
    : [];
  const activeSupabaseCapabilities = activeIntegration?.key === "supabase_mcp"
    ? supabaseCapabilityOptions(activeDiscoveredTools)
    : [];
  const activeGithubCapabilities = activeIntegration?.key === "github_mcp"
    ? githubCapabilityOptions(activeDiscoveredTools)
    : [];
  const hasWebhookSecret = Boolean(activeIntegration?.config?.webhook_secret);
  const canManageWebhookSecret = Boolean(
    hasWebhookSecret &&
    activeIntegration.config.webhook_secret !== "HIDDEN CREDENTIAL"
  );

  const openModal = (item) => {
    setActiveKey(item.key);
    setDraftConfig(buildDraftConfig(item));
    setConnectionMessage("");
    setCopiedWebhook(false);
    setConnecting(false);
    setTestingConnection(false);
    setTestConnectionMessage("");
    setConnectionSuccess(false);
    setWebhookSecret("");
    setWebhookSecretRevealed(false);
    setCopiedWebhookSecret(false);
  };

  const closeModal = () => {
    if (connecting || testingConnection) return;
    setActiveKey(null);
    setConnectionMessage("");
    setTestConnectionMessage("");
    setConnectionSuccess(false);
    setWebhookSecret("");
    setWebhookSecretRevealed(false);
  };

  const updateField = (field, value) => {
    setDraftConfig((prev) => ({ ...prev, [field]: value }));
    setConnectionMessage("");
    setTestConnectionMessage("");
    setConnectionSuccess(false);
  };

  const buildSubmissionConfig = (integrationKey) => {
    const finalConfig = { ...draftConfig };
    delete finalConfig.webhook_secret;
    if (integrationKey === "github_mcp") {
      finalConfig.authorized_refs = (finalConfig.authorized_refs_text || "").split(",").map((s) => s.trim()).filter(Boolean);
      finalConfig.authorized_ref = finalConfig.authorized_refs[0] || "";
      finalConfig.source_directories = (finalConfig.source_directories_text || "").split(",").map((s) => s.trim()).filter(Boolean);
      finalConfig.repositories = [`${finalConfig.repository_owner || ""}/${finalConfig.repository_name || ""}`];
      finalConfig.read_only = true;
      delete finalConfig.authorized_refs_text;
      delete finalConfig.source_directories_text;
    }
    if (integrationKey === "supabase_mcp") {
      finalConfig.allowed_schemas = (finalConfig.allowed_schemas_text || "public")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      finalConfig.allowed_tables = (finalConfig.allowed_tables_text || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      delete finalConfig.allowed_schemas_text;
      delete finalConfig.allowed_tables_text;
    }
    return finalConfig;
  };

  const handleTestSupabaseConnection = async () => {
    if (!activeIntegration || testingConnection || connecting) return;
    setTestingConnection(true);
    setConnectionMessage("");
    setTestConnectionMessage("");
    try {
      const response = await integrationsAPI.verify(activeIntegration.key, {
        enabled: true,
        config: buildSubmissionConfig(activeIntegration.key),
      });
      setTestConnectionMessage(response.data?.message || "Connection verified.");
    } catch (requestError) {
      setConnectionMessage(requestError.response?.data?.detail || "Connection test failed.");
    } finally {
      setTestingConnection(false);
    }
  };

  const handleSave = async (e) => {
    e.preventDefault();
    if (!activeIntegration || connecting || connectionSuccess) return;
    const finalConfig = buildSubmissionConfig(activeIntegration.key);
    setConnecting(true);
    setConnectionMessage("");
    try {
      const savedIntegration = await saveIntegration(activeIntegration.key, {
        connected: true,
        config: finalConfig,
      });
      const connectError =
        savedIntegration?.connect_error ||
        savedIntegration?.config?.tools_discovery_error;
      if (connectError || !savedIntegration?.connected) {
        setConnectionMessage(
          connectError || "The server did not confirm a connection.",
        );
        return;
      }
      setConnectionSuccess(true);
    } catch (requestError) {
      setConnectionMessage(requestError.response?.data?.detail || "Could not connect this integration.");
    } finally {
      setConnecting(false);
    }
  };

  const handleDisconnect = () => {
    if (!activeIntegration) return;
    disconnectIntegration(activeIntegration.key).then(closeModal).catch((requestError) => {
      setConnectionMessage(requestError.response?.data?.detail || "Could not disconnect this integration.");
    });
  };

  const copyWebhookUrl = () => {
    if (navigator.clipboard && draftConfig.webhook_url) {
      navigator.clipboard.writeText(draftConfig.webhook_url).catch(() => {});
    }
    setCopiedWebhook(true);
    setTimeout(() => setCopiedWebhook(false), 2000);
  };

  const revealWebhookSecret = async () => {
    if (webhookSecret) {
      setWebhookSecretRevealed((current) => !current);
      return;
    }
    setWebhookSecretBusy(true);
    try {
      const response = await integrationsAPI.getGrafanaWebhookSecret();
      setWebhookSecret(response.data.webhook_secret);
      setWebhookSecretRevealed(true);
    } catch (error) {
      setConnectionMessage(error.response?.data?.detail || "Could not reveal the webhook secret.");
    } finally {
      setWebhookSecretBusy(false);
    }
  };

  const copyWebhookSecret = async () => {
    setWebhookSecretBusy(true);
    try {
      const secret = webhookSecret || (await integrationsAPI.getGrafanaWebhookSecret()).data.webhook_secret;
      await navigator.clipboard.writeText(secret);
      setWebhookSecret(secret);
      setCopiedWebhookSecret(true);
      window.setTimeout(() => setCopiedWebhookSecret(false), 2000);
    } catch (error) {
      setConnectionMessage(error.response?.data?.detail || "Could not copy the webhook secret.");
    } finally {
      setWebhookSecretBusy(false);
    }
  };

  const regenerateWebhookSecret = async () => {
    const confirmed = window.confirm(
      "Regenerate the webhook secret? Existing Grafana webhook configurations must be updated with the new secret."
    );
    if (!confirmed) return;
    setWebhookSecretBusy(true);
    setConnectionMessage("");
    try {
      await integrationsAPI.rotateGrafanaWebhookSecret(true);
      setWebhookSecret("");
      setWebhookSecretRevealed(false);
      setCopiedWebhookSecret(false);
      setConnectionMessage("Webhook secret regenerated. Update the existing Grafana webhook configuration.");
    } catch (error) {
      setConnectionMessage(error.response?.data?.detail || "Could not regenerate the webhook secret.");
    } finally {
      setWebhookSecretBusy(false);
    }
  };

  const renderFields = (key) => {
    if (key === "grafana_mcp") {
      return (
        <>
          <div>
            <FieldLabel id="obs-provider-select" required>
              Observability Provider
            </FieldLabel>
            <select
              id="obs-provider-select"
              value={draftConfig.provider || "grafana"}
              onChange={(e) => updateField("provider", e.target.value)}
              className={INPUT_CLASS}
            >
              <option value="grafana">Grafana</option>
            </select>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <FieldLabel id="grafana-url" required>
                Grafana URL
              </FieldLabel>
              <input
                id="grafana-url"
                type="text"
                value={draftConfig.grafana_url || ""}
                onChange={(e) => updateField("grafana_url", e.target.value)}
                placeholder="https://org.grafana.net"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <FieldLabel id="grafana-loki-url">
                Grafana Loki URL
              </FieldLabel>
              <input
                id="grafana-loki-url"
                type="text"
                value={draftConfig.loki_url || ""}
                onChange={(e) => updateField("loki_url", e.target.value)}
                placeholder="https://logs.org.grafana.net"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <FieldLabel id="grafana-mcp-endpoint">
                Grafana MCP Endpoint
              </FieldLabel>
              <input
                id="grafana-mcp-endpoint"
                type="text"
                value={draftConfig.mcp_endpoint || ""}
                onChange={(e) => updateField("mcp_endpoint", e.target.value)}
                placeholder="https://mcp.company.internal/grafana"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <FieldLabel id="service-filter">
                Service Filter
              </FieldLabel>
              <input
                id="service-filter"
                type="text"
                value={draftConfig.service || ""}
                onChange={(e) => updateField("service", e.target.value)}
                placeholder=""
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
          <div>
            <FieldLabel id="grafana-service-scope">
              Authorized services
            </FieldLabel>
            <input
              id="grafana-service-scope"
              type="text"
              value={Array.isArray(draftConfig.service_scope) ? draftConfig.service_scope.join(", ") : (draftConfig.service_scope || "")}
              onChange={(e) => updateField("service_scope", e.target.value)}
              placeholder="checkout, payment, inventory"
              className={`${INPUT_CLASS} font-mono`}
            />
            <p className="mt-1 text-xs text-google-muted">
              Comma-separated service names the investigation may query. The affected service must be included.
            </p>
          </div>
          <SecretField
            label="Grafana API service account token (direct API)"
            id="grafana-service-account-token"
            value={draftConfig.auth_token}
            onChange={(val) => updateField("auth_token", val)}
            placeholder="glsa_..."
            required
          />
          <SecretField
            label="MCP transport bearer token (optional)"
            id="grafana-mcp-transport-token"
            value={draftConfig.mcp_auth_token}
            onChange={(val) => updateField("mcp_auth_token", val)}
            placeholder="Only required when the MCP endpoint is protected by a bearer-token proxy"
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {["loki", "prometheus", "tempo"].map((source) => {
              const field = `${source}_datasource_uid`;
              const discovered = (draftConfig.discovered_datasources || []).filter(
                (datasource) => String(datasource.type || "").toLowerCase() === source,
              );
              return (
                <div key={field}>
                  <FieldLabel id={`grafana-${field}`}>{source[0].toUpperCase() + source.slice(1)} datasource UID</FieldLabel>
                  {discovered.length > 0 ? (
                    <select
                      id={`grafana-${field}`}
                      value={draftConfig[field] || ""}
                      onChange={(e) => updateField(field, e.target.value)}
                      className={`${INPUT_CLASS} font-mono`}
                    >
                      <option value="">Choose discovered datasource</option>
                      {discovered.map((datasource) => (
                        <option key={datasource.uid} value={datasource.uid}>
                          {datasource.name || datasource.uid} ({datasource.uid})
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      id={`grafana-${field}`}
                      type="text"
                      value={draftConfig[field] || ""}
                      onChange={(e) => updateField(field, e.target.value)}
                      placeholder={source}
                      className={`${INPUT_CLASS} font-mono`}
                    />
                  )}
                </div>
              );
            })}
            <div>
              <FieldLabel id="grafana-alert-folder-uid">Alert folder UID</FieldLabel>
              <input
                id="grafana-alert-folder-uid"
                type="text"
                value={draftConfig.alert_folder_uid || ""}
                onChange={(e) => updateField("alert_folder_uid", e.target.value)}
                placeholder="Project alert folder UID"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
          <div className="rounded-xl border border-google-border bg-google-subtle p-3 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-google-muted">
                Alert Webhook URL
              </span>
              <button
                type="button"
                onClick={copyWebhookUrl}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-google-blue hover:underline"
              >
                <Copy size={11} />
                {copiedWebhook ? "Copied" : "Copy URL"}
              </button>
            </div>
            <code className="block rounded bg-black border border-google-border px-2.5 py-1.5 text-[11px] font-mono break-all text-neutral-300">
              {draftConfig.webhook_url}
            </code>
            <div>
              <FieldLabel id="grafana-webhook-secret">Webhook Secret</FieldLabel>
              <div className="flex gap-2">
                <input
                  id="grafana-webhook-secret"
                  type={webhookSecretRevealed ? "text" : "password"}
                  value={webhookSecretRevealed ? webhookSecret : (hasWebhookSecret ? "••••••" : "")}
                  placeholder={hasWebhookSecret ? "" : "Automatically generated on connection"}
                  readOnly
                  aria-readonly="true"
                  className={`${INPUT_CLASS} min-w-0 font-mono`}
                />
                <button
                  type="button"
                  aria-label={webhookSecretRevealed ? "Hide webhook secret" : "Reveal webhook secret"}
                  onClick={revealWebhookSecret}
                  disabled={webhookSecretBusy || !canManageWebhookSecret}
                  className="rounded-lg border border-google-border px-2.5 text-google-muted hover:bg-google-hover hover:text-white disabled:opacity-50"
                >
                  {webhookSecretRevealed ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
                <button
                  type="button"
                  aria-label="Copy webhook secret"
                  onClick={copyWebhookSecret}
                  disabled={webhookSecretBusy || !canManageWebhookSecret}
                  className="rounded-lg border border-google-border px-2.5 text-google-muted hover:bg-google-hover hover:text-white disabled:opacity-50"
                >
                  {copiedWebhookSecret ? <CheckCircle2 size={14} /> : <Copy size={14} />}
                </button>
              </div>
              <button
                type="button"
                onClick={regenerateWebhookSecret}
                disabled={webhookSecretBusy || !hasWebhookSecret || !canManageWebhookSecret}
                className="mt-2 text-xs font-medium text-google-blue hover:underline disabled:cursor-not-allowed disabled:opacity-50"
              >
                {webhookSecretBusy ? "Working…" : "Regenerate Secret"}
              </button>
            </div>
          </div>
        </>
      );
    }

    if (key === "supabase_mcp") {
      return (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <FieldLabel id="supabase-url">
                Customer Supabase URL
              </FieldLabel>
              <input
                id="supabase-url"
                type="text"
                value={draftConfig.supabase_url || ""}
                onChange={(e) => updateField("supabase_url", e.target.value)}
                placeholder="https://project.supabase.co"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <FieldLabel id="supabase-project-ref" required>
                Customer Project Ref
              </FieldLabel>
              <input
                id="supabase-project-ref"
                type="text"
                value={draftConfig.project_ref || ""}
                onChange={(e) => updateField("project_ref", e.target.value)}
                placeholder="project-ref"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
          <div>
            <FieldLabel id="supabase-mcp-endpoint" required>
              Supabase MCP Endpoint
            </FieldLabel>
            <input
              id="supabase-mcp-endpoint"
              type="text"
              value={draftConfig.endpoint || ""}
              onChange={(e) => updateField("endpoint", e.target.value)}
              placeholder="https://mcp.supabase.com/mcp?project_ref=PROJECT_REF&read_only=true&features=database,debugging"
              className={`${INPUT_CLASS} font-mono`}
            />
            <p className="mt-1 text-xs text-google-muted">
              Read-only mode and project scoping are enforced on the server.
            </p>
          </div>
          <SecretField
            id="supabase-auth-token"
            label="Authentication Token (Scoped PAT)"
            value={draftConfig.auth_token}
            onChange={(val) => updateField("auth_token", val)}
            placeholder="sbp_..."
            required
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <FieldLabel id="supabase-allowed-schemas">
                Authorized schemas
              </FieldLabel>
              <input
                id="supabase-allowed-schemas"
                type="text"
                value={draftConfig.allowed_schemas_text ?? "public"}
                onChange={(e) => updateField("allowed_schemas_text", e.target.value)}
                placeholder="public"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <FieldLabel id="supabase-allowed-tables">
                Authorized tables (optional)
              </FieldLabel>
              <input
                id="supabase-allowed-tables"
                type="text"
                value={draftConfig.allowed_tables_text || ""}
                onChange={(e) => updateField("allowed_tables_text", e.target.value)}
                placeholder="orders, payments, inventory"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
        </>
      );
    }

    if (key === "github_mcp") {
      return (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <FieldLabel id="github-owner" required>Authorized repository owner</FieldLabel>
              <input id="github-owner" type="text" value={draftConfig.repository_owner || ""} onChange={(e) => updateField("repository_owner", e.target.value)} placeholder="organization" className={`${INPUT_CLASS} font-mono`} />
            </div>
            <div>
              <FieldLabel id="github-repo" required>Authorized repository name</FieldLabel>
              <input id="github-repo" type="text" value={draftConfig.repository_name || ""} onChange={(e) => updateField("repository_name", e.target.value)} placeholder="application" className={`${INPUT_CLASS} font-mono`} />
            </div>
          </div>
          <div>
            <FieldLabel id="github-endpoint" required>Official GitHub MCP endpoint</FieldLabel>
              <input
                type="text"
                id="github-endpoint"
                value={draftConfig.server_url || ""}
                onChange={(e) => updateField("server_url", e.target.value)}
                placeholder="https://api.githubcopilot.com/mcp/x/repos/readonly"
                className={`${INPUT_CLASS} font-mono`}
              />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <FieldLabel id="github-refs" required>Authorized branches or refs</FieldLabel>
              <input
                type="text"
                id="github-refs"
                value={draftConfig.authorized_refs_text || ""}
                onChange={(e) => updateField("authorized_refs_text", e.target.value)}
                placeholder="main, release/2026.12"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <FieldLabel id="github-paths" required>Authorized source directories</FieldLabel>
              <input id="github-paths" type="text" value={draftConfig.source_directories_text || ""} onChange={(e) => updateField("source_directories_text", e.target.value)} placeholder="log-server/shopeasy" className={`${INPUT_CLASS} font-mono`} />
            </div>
          </div>
          <p className="text-xs text-google-muted">Read-only mode is enforced by the backend. Search, file reads, history, and changes are filtered to the repository, refs, and directories above.</p>
          <SecretField
            label="Scoped Authentication Token"
            value={draftConfig.auth_token}
            onChange={(val) => updateField("auth_token", val)}
            placeholder="ghp_..."
          />
        </>
      );
    }

    if (key === "langsmith") {
      return (
        <>
          <SecretField
            label="LangSmith API Key"
            value={draftConfig.api_key}
            onChange={(val) => updateField("api_key", val)}
            placeholder="lsv2_..."
          />
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Tracing Project
              </label>
              <input
                type="text"
                value={draftConfig.project || ""}
                onChange={(e) => updateField("project", e.target.value)}
                placeholder="incident-lens"
                className={INPUT_CLASS}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Workspace ID (optional)
              </label>
              <input
                type="text"
                value={draftConfig.workspace_id || ""}
                onChange={(e) => updateField("workspace_id", e.target.value)}
                placeholder="ws-..."
                className={INPUT_CLASS}
              />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-google-muted mb-1">
              LangSmith Endpoint
            </label>
            <input
              type="text"
              value={draftConfig.endpoint || "https://api.smith.langchain.com"}
              onChange={(e) => updateField("endpoint", e.target.value)}
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>
        </>
      );
    }

    // Fallback generic endpoint/token inputs so any integration key always renders editable boxes
    return (
      <>
        <div>
          <label className="block text-xs font-medium text-google-muted mb-1">
            Endpoint URL
          </label>
          <input
            type="text"
            value={draftConfig.endpoint || ""}
            onChange={(e) => updateField("endpoint", e.target.value)}
            placeholder="https://..."
            className={`${INPUT_CLASS} font-mono`}
          />
        </div>
        <SecretField
          label="Authentication Token"
          value={draftConfig.auth_token}
          onChange={(val) => updateField("auth_token", val)}
          placeholder="Token"
        />
      </>
    );
  };

  if ((loading || !integrationsLoaded) && integrations.length === 0) {
    return (
      <AppLayout>
        <div className="flex min-h-[60vh] flex-col items-center justify-center gap-3 text-sm text-google-muted" role="status">
          <Loader2 size={30} className="animate-spin text-google-muted" aria-hidden="true" />
          <span>Loading integrations…</span>
        </div>
      </AppLayout>
    );
  }

  return (
    <AppLayout>
      <main className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 pt-10 pb-16 space-y-6">
        <div>
          <h1 className="text-3xl sm:text-4xl font-semibold tracking-[-0.03em] text-google-text">
            Integrations
          </h1>
          <p className="text-sm text-google-muted mt-1.5">
            Connect and configure the services used by your incident workflow.
          </p>
        </div>

        {(loadError || refreshError) && <p role="alert" className="text-sm text-red-300">{refreshError || loadError}</p>}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {integrations.map((item) => {
            const Icon = INTEGRATION_ICONS[item.key] || Plug;
            const discoveredTools = Array.isArray(item.config?.tools)
              ? item.config.tools
              : [];
            const signalLabels = integrationSignalLabels(item);
            const supportedCount = item.key === "grafana_mcp"
              ? grafanaCapabilityOptions(discoveredTools).length
              : item.key === "supabase_mcp"
              ? supabaseCapabilityOptions(discoveredTools).length
              : item.key === "github_mcp"
              ? githubCapabilityOptions(discoveredTools).length
              : discoveredTools.filter((tool) => !tool.platform_locked && !tool.disabled_by_default).length;
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => openModal(item)}
                className="soft-card p-5 text-left transition-all hover:-translate-y-0.5 hover:shadow-google flex flex-col justify-between gap-4"
              >
                <div className="flex items-start gap-3">
                  <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-google-subtle border border-google-border text-google-text">
                    <Icon size={18} />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <h2 className="text-base font-semibold text-google-text">
                        {item.name}
                      </h2>
                      <span className="rounded-full border border-google-border bg-google-subtle px-2 py-0.5 text-[10px] font-medium text-google-muted">
                        {item.required ? "Required" : "Optional"}
                      </span>
                    </div>
                    <p className="text-xs text-google-muted mt-1">
                      {integrationDescription(item)}
                    </p>
                  </div>
                </div>

                {(item.key === "grafana_mcp" || item.key === "supabase_mcp" || item.key === "github_mcp") && item.connected && (
                  <div className="space-y-3">
                    <div className="flex flex-wrap gap-1.5">
                      {signalLabels.map((label) => (
                        <span key={label} className="rounded-full bg-google-chip px-2.5 py-1 text-[11px] font-medium text-google-text">
                          {label}
                        </span>
                      ))}
                    </div>
                    <p className="text-xs text-google-muted">
                      {discoveredTools.length} discovered tools · {supportedCount} supported investigation capabilities
                    </p>
                  </div>
                )}

                <div className="flex items-center justify-between pt-2 border-t border-google-border">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                      item.connected
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : "border-google-border bg-google-chip text-google-muted"
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        item.connected ? "bg-emerald-400" : "bg-google-muted"
                      }`}
                    />
                    {item.connected ? (item.key === "grafana_mcp" ? "Connection healthy" : "Connected") : "Not connected"}
                  </span>
                  <span className="text-xs font-medium text-white">
                    {item.connected ? "Configure" : "Connect"}
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </main>

      {/* Modal Pop-up for Selected Integration */}
      {activeIntegration && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={`Configure ${activeIntegration.name}`}
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
          onClick={(e) => {
            if (e.target === e.currentTarget) closeModal();
          }}
        >
          <div className="w-full max-w-xl rounded-2xl border border-google-border bg-google-surface shadow-2xl overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-google-border bg-black">
              <div>
                <h2 className="text-lg font-semibold text-white">
                  {activeIntegration.name}
                </h2>
                <p className="text-xs text-google-muted">
                  {integrationDescription(activeIntegration)}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close dialog"
                onClick={closeModal}
                className="rounded-lg p-1.5 text-google-muted hover:bg-google-hover hover:text-white"
              >
                <X size={18} />
              </button>
            </div>

            <form
              key={activeIntegration.key}
              onSubmit={handleSave}
              className="p-6 space-y-4 max-h-[78vh] overflow-y-auto"
            >
              {renderFields(activeIntegration.key)}

              {(activeIntegration.key === "grafana_mcp" || activeIntegration.key === "supabase_mcp" || activeIntegration.key === "github_mcp") && activeDiscoveredTools.length > 0 && (
                <fieldset className="rounded-xl border border-google-border bg-google-subtle p-4 space-y-4">
                  <legend className="px-2 text-sm font-semibold text-google-text">Authorized investigation capabilities</legend>
                  <p className="text-xs text-google-muted">Select the capabilities the investigation agent may use. Unsupported and restricted tools stay blocked by platform policy.</p>
                  <div className="space-y-4">
                    {(activeIntegration.key === "grafana_mcp" ? activeGrafanaCapabilities : activeIntegration.key === "supabase_mcp" ? activeSupabaseCapabilities : activeGithubCapabilities).map((capability) => {
                      const selected = Array.isArray(draftConfig.authorized_mcp_tools)
                        ? draftConfig.authorized_mcp_tools
                        : [];
                      const isChecked = capability.tools.some((tool) => selected.includes(tool.name));
                      const capabilityToolNames = capability.tools.map((tool) => tool.name);
                      return (
                        <label key={capability.key} className="flex items-start gap-3 text-sm text-google-text">
                          <input
                            type="checkbox"
                            checked={isChecked}
                            onChange={(event) => updateField(
                              "authorized_mcp_tools",
                              event.target.checked
                                ? [...new Set([...selected, ...capabilityToolNames])]
                                : selected.filter((name) => !capabilityToolNames.includes(name)),
                            )}
                            className="mt-0.5 h-4 w-4 accent-emerald-500"
                          />
                          <span>
                            <span className="block font-semibold">{capability.label}</span>
                            <span className="mt-0.5 block text-xs text-google-muted">{capability.description}</span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                  <div className="border-t border-google-border pt-3 text-xs text-google-muted">
                    <span className="inline-flex items-center gap-2">
                      <span aria-hidden="true">◈</span>
                      Unsupported and restricted tools are automatically blocked by platform policy.
                    </span>
                  </div>
                  <details className="group border-t border-google-border pt-3">
                    <summary className="cursor-pointer list-none text-xs font-medium text-google-muted hover:text-google-text">
                      <span className="mr-2 inline-block transition-transform group-open:rotate-90">›</span>
                      Advanced: Discovered tools ({activeDiscoveredTools.length})
                    </summary>
                    <ul className="mt-3 max-h-56 space-y-2 overflow-y-auto">
                      {activeDiscoveredTools.map((tool) => {
                        const locked = tool.platform_locked;
                        const authorized = (draftConfig.authorized_mcp_tools || []).includes(tool.name);
                        return (
                          <li key={tool.name} className="flex items-start justify-between gap-3 text-xs">
                            <span className="font-mono text-google-text">{tool.name}</span>
                            <span className={`shrink-0 ${locked ? "text-google-muted" : "text-emerald-400"}`}>
                              {locked ? "Blocked by platform policy" : (authorized ? "Authorized" : "Supported")}
                            </span>
                          </li>
                        );
                      })}
                    </ul>
                  </details>
                </fieldset>
              )}

              {activeIntegration.key !== "grafana_mcp" && activeIntegration.key !== "supabase_mcp" && activeIntegration.key !== "github_mcp" && activeDiscoveredTools.length > 0 && (
                <details className="rounded-xl border border-google-border p-3">
                  <summary className="cursor-pointer text-sm font-semibold text-google-text">
                    Authorized investigation tools ({activeDiscoveredTools.length})
                  </summary>
                  <div className="mt-3 space-y-2">
                    {activeDiscoveredTools.map((tool) => {
                      const selected = Array.isArray(draftConfig.authorized_mcp_tools)
                        ? draftConfig.authorized_mcp_tools
                        : [];
                      const locked = tool.platform_locked || tool.disabled_by_default;
                      return (
                        <label key={tool.name} className="flex items-start gap-2 text-xs text-google-text">
                          <input
                            type="checkbox"
                            checked={selected.includes(tool.name)}
                            disabled={locked}
                            onChange={(event) => updateField(
                              "authorized_mcp_tools",
                              event.target.checked
                                ? [...new Set([...selected, tool.name])]
                                : selected.filter((name) => name !== tool.name),
                            )}
                          />
                          <span>
                            <span className="font-mono">{tool.name}</span>
                            <span className="block text-[11px] text-google-muted">{tool.platform_locked ? "Blocked by platform policy" : tool.description}</span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </details>
              )}

              {connectionMessage && (
                <div role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300 flex items-center gap-2">
                  <span>{connectionMessage}</span>
                </div>
              )}
              {testConnectionMessage && (
                <div role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 size={14} />
                  <span>{testConnectionMessage}</span>
                </div>
              )}
              {connectionSuccess && (
                <div role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300 flex items-center gap-2">
                  <CheckCircle2 size={14} />
                  <span>Connected successfully.</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-google-border">
                <div className="flex items-center gap-2">
                  {activeIntegration.connected && !activeIntegration.required && (
                    <button
                      type="button"
                      onClick={handleDisconnect}
                      disabled={connecting || connectionSuccess}
                      className="rounded-lg border border-red-500/40 px-3 py-2 text-xs font-medium text-red-400 hover:bg-red-500/10"
                    >
                      Disconnect
                    </button>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  {activeIntegration.key === "supabase_mcp" && (
                    <button
                      type="button"
                      onClick={handleTestSupabaseConnection}
                      disabled={testingConnection || connecting}
                      className="rounded-lg border border-google-border px-3 py-2 text-xs font-medium text-google-text hover:bg-google-hover disabled:opacity-50"
                    >
                      {testingConnection ? "Testing…" : "Test connection"}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={closeModal}
                    disabled={connecting || testingConnection}
                    className="rounded-lg border border-google-border px-3 py-2 text-xs font-medium text-google-muted hover:bg-google-hover hover:text-white"
                  >
                    {connectionSuccess ? "Close" : "Cancel"}
                  </button>
                  <button
                    type="submit"
                    disabled={connecting || connectionSuccess}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-google-border bg-google-chip px-4 py-2 text-xs font-medium text-google-text hover:bg-google-hover"
                  >
                    {connecting ? <Loader2 size={14} className="animate-spin" /> : <Plug size={14} />}
                    <span>{connecting ? "Connecting…" : "Connect"}</span>
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </AppLayout>
  );
}

export default IntegrationsPage;
