import React, { useState } from "react";
import AppLayout from "./AppLayout";
import { useMockStore } from "../data/MockStoreContext";
import { OBSERVABILITY_PROVIDER_OPTIONS } from "../data/mockData";
import {
  Activity,
  CheckCircle2,
  Copy,
  Database,
  Eye,
  EyeOff,
  GitBranch,
  KeyRound,
  Plug,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";

const INTEGRATION_ICONS = {
  grafana_mcp: Activity,
  supabase_mcp: Database,
  github_mcp: GitBranch,
  langsmith: Sparkles,
};

const INPUT_CLASS =
  "w-full rounded-lg border border-google-border bg-black px-3 py-2 text-sm text-white placeholder:text-google-muted focus:border-neutral-500 focus:outline-none";

function SecretField({ label, value, onChange, placeholder }) {
  const [visible, setVisible] = useState(false);
  return (
    <div>
      <label className="block text-xs font-medium text-google-muted mb-1">
        {label}
      </label>
      <div className="relative">
        <input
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
  if (item?.key === "github_mcp" && Array.isArray(cloned.repositories)) {
    cloned.repositories_text = cloned.repositories.join(", ");
  }
  return cloned;
}

function IntegrationsPage() {
  const { integrations, saveIntegration, disconnectIntegration } = useMockStore();
  const [activeKey, setActiveKey] = useState(null);
  const [draftConfig, setDraftConfig] = useState({});
  const [verifyMessage, setVerifyMessage] = useState("");
  const [copiedWebhook, setCopiedWebhook] = useState(false);

  const activeIntegration =
    integrations.find((item) => item.key === activeKey) || null;

  const openModal = (item) => {
    setActiveKey(item.key);
    setDraftConfig(buildDraftConfig(item));
    setVerifyMessage("");
    setCopiedWebhook(false);
  };

  const closeModal = () => {
    setActiveKey(null);
    setVerifyMessage("");
  };

  const updateField = (field, value) => {
    setDraftConfig((prev) => ({ ...prev, [field]: value }));
    setVerifyMessage("");
  };

  const toggleMcpToolExposure = (toolName) => {
    setDraftConfig((prev) => ({
      ...prev,
      tools: (prev.tools || []).map((t) =>
        t.name === toolName && !t.platform_locked ? { ...t, exposed: !t.exposed } : t
      ),
    }));
    setVerifyMessage("");
  };

  const handleVerify = () => {
    if (!activeIntegration) return;
    if (activeIntegration.key === "langsmith") {
      setVerifyMessage(
        `LangSmith project '${draftConfig.project || "incident-lens"}' verified.`
      );
      return;
    }
    const exposedCount = (draftConfig.tools || []).filter((t) => t.exposed).length;
    setVerifyMessage(
      `${activeIntegration.name} verified (${exposedCount} tool${exposedCount === 1 ? "" : "s"} exposed).`
    );
  };

  const handleSave = (e) => {
    e.preventDefault();
    if (!activeIntegration) return;
    const finalConfig = { ...draftConfig };
    if (activeIntegration.key === "github_mcp") {
      finalConfig.repositories = (finalConfig.repositories_text || "")
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      delete finalConfig.repositories_text;
    }
    saveIntegration(activeIntegration.key, {
      connected: true,
      config: finalConfig,
    });
    closeModal();
  };

  const handleDisconnect = () => {
    if (!activeIntegration) return;
    disconnectIntegration(activeIntegration.key);
    closeModal();
  };

  const copyWebhookUrl = () => {
    if (navigator.clipboard && draftConfig.webhook_url) {
      navigator.clipboard.writeText(draftConfig.webhook_url).catch(() => {});
    }
    setCopiedWebhook(true);
    setTimeout(() => setCopiedWebhook(false), 2000);
  };

  const isMcpIntegration = (key) =>
    ["grafana_mcp", "supabase_mcp", "github_mcp"].includes(key);

  const renderFields = (key) => {
    if (key === "grafana_mcp") {
      return (
        <>
          <div>
            <label
              htmlFor="obs-provider-select"
              className="block text-xs font-medium text-google-muted mb-1"
            >
              Observability Provider
            </label>
            <select
              id="obs-provider-select"
              value={draftConfig.provider || "grafana"}
              onChange={(e) => updateField("provider", e.target.value)}
              className={INPUT_CLASS}
            >
              {OBSERVABILITY_PROVIDER_OPTIONS.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Grafana URL
              </label>
              <input
                type="text"
                value={draftConfig.grafana_url || ""}
                onChange={(e) => updateField("grafana_url", e.target.value)}
                placeholder="https://org.grafana.net"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Grafana Loki URL
              </label>
              <input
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
              <label className="block text-xs font-medium text-google-muted mb-1">
                Grafana MCP Endpoint
              </label>
              <input
                type="text"
                value={draftConfig.mcp_endpoint || ""}
                onChange={(e) => updateField("mcp_endpoint", e.target.value)}
                placeholder="https://mcp.company.internal/grafana"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Service Filter
              </label>
              <input
                type="text"
                value={draftConfig.service_filter || ""}
                onChange={(e) => updateField("service_filter", e.target.value)}
                placeholder="checkout-service"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
          <SecretField
            label="Service Account Token"
            value={draftConfig.auth_token}
            onChange={(val) => updateField("auth_token", val)}
            placeholder="glsa_..."
          />
          <div className="rounded-xl border border-google-border bg-google-subtle p-3 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-google-text">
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
            <SecretField
              label="Webhook Secret"
              value={draftConfig.webhook_secret}
              onChange={(val) => updateField("webhook_secret", val)}
              placeholder="whsec_..."
            />
          </div>
        </>
      );
    }

    if (key === "supabase_mcp") {
      return (
        <>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Supabase URL
              </label>
              <input
                type="text"
                value={draftConfig.supabase_url || ""}
                onChange={(e) => updateField("supabase_url", e.target.value)}
                placeholder="https://project.supabase.co"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Project Ref
              </label>
              <input
                type="text"
                value={draftConfig.project_ref || ""}
                onChange={(e) => updateField("project_ref", e.target.value)}
                placeholder="project-ref"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
          <div>
            <label className="block text-xs font-medium text-google-muted mb-1">
              Supabase MCP Endpoint
            </label>
            <input
              type="text"
              value={draftConfig.endpoint || ""}
              onChange={(e) => updateField("endpoint", e.target.value)}
              placeholder="https://mcp.company.internal/supabase"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>
          <SecretField
            label="Authentication Token"
            value={draftConfig.auth_token}
            onChange={(val) => updateField("auth_token", val)}
            placeholder="sbp_..."
          />
        </>
      );
    }

    if (key === "github_mcp") {
      return (
        <>
          <div>
            <label className="block text-xs font-medium text-google-muted mb-1">
              Repositories (comma-separated owner/repo)
            </label>
            <input
              type="text"
              value={draftConfig.repositories_text || ""}
              onChange={(e) => updateField("repositories_text", e.target.value)}
              placeholder="org/service-a, org/service-b"
              className={`${INPUT_CLASS} font-mono`}
            />
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                GitHub MCP Endpoint
              </label>
              <input
                type="text"
                value={draftConfig.server_url || ""}
                onChange={(e) => updateField("server_url", e.target.value)}
                placeholder="https://mcp.company.internal/github"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-google-muted mb-1">
                Base Branch
              </label>
              <input
                type="text"
                value={draftConfig.base_branch || "main"}
                onChange={(e) => updateField("base_branch", e.target.value)}
                placeholder="main"
                className={`${INPUT_CLASS} font-mono`}
              />
            </div>
          </div>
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
                Tracing &amp; Evaluation Project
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
          <div className="flex flex-wrap gap-4 pt-1">
            <label className="inline-flex items-center gap-2 text-xs text-google-text cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(draftConfig.tracing_enabled)}
                onChange={(e) => updateField("tracing_enabled", e.target.checked)}
                className="h-4 w-4 rounded border-google-border"
              />
              <span>Enable Agent Tracing</span>
            </label>
            <label className="inline-flex items-center gap-2 text-xs text-google-text cursor-pointer">
              <input
                type="checkbox"
                checked={Boolean(draftConfig.evaluations_enabled)}
                onChange={(e) =>
                  updateField("evaluations_enabled", e.target.checked)
                }
                className="h-4 w-4 rounded border-google-border"
              />
              <span>Enable Evaluation Datasets</span>
            </label>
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

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {integrations.map((item) => {
            const Icon = INTEGRATION_ICONS[item.key] || Plug;
            const tools = item.config?.tools;
            const exposedCount = Array.isArray(tools)
              ? tools.filter((t) => t.exposed).length
              : null;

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
                      {item.description}
                    </p>
                    {exposedCount !== null && (
                      <p className="text-[11px] font-mono text-google-muted mt-2">
                        {exposedCount}/{tools.length} tools exposed
                      </p>
                    )}
                  </div>
                </div>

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
                    {item.connected ? "Connected" : "Not connected"}
                  </span>
                  <span className="text-xs font-medium text-white">
                    Configure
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
                  {activeIntegration.description}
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

              {isMcpIntegration(activeIntegration.key) &&
                Array.isArray(draftConfig.tools) && (
                  <div className="space-y-2">
                    <div className="text-xs font-medium text-white">
                      Exposed MCP Tools
                    </div>
                    <div className="space-y-2 rounded-xl border border-google-border bg-black p-3">
                      {draftConfig.tools.map((tool) => (
                        <div
                          key={tool.name}
                          className="flex items-center justify-between gap-3 rounded-lg bg-google-surface border border-google-border px-3 py-2"
                        >
                          <div className="min-w-0">
                            <div className="font-mono text-xs font-semibold text-white">
                              {tool.name}
                            </div>
                            <div className="text-[11px] text-google-muted">
                              {tool.description}
                            </div>
                          </div>
                          <button
                            type="button"
                            disabled={Boolean(tool.platform_locked)}
                            onClick={() => toggleMcpToolExposure(tool.name)}
                            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-1 text-[11px] font-medium shrink-0 ${
                              tool.platform_locked
                                ? "border-red-500/30 bg-red-500/15 text-red-400 cursor-not-allowed opacity-85"
                                : tool.exposed
                                ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-400"
                                : "border-google-border bg-google-chip text-google-muted"
                            }`}
                          >
                            {tool.platform_locked ? (
                              <>
                                <KeyRound size={11} />
                                <span>Blocked</span>
                              </>
                            ) : (
                              <>
                                {tool.exposed ? <Eye size={11} /> : <EyeOff size={11} />}
                                <span>{tool.exposed ? "Exposed" : "Hidden"}</span>
                              </>
                            )}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

              {verifyMessage && (
                <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-400 flex items-center gap-2">
                  <CheckCircle2 size={14} />
                  <span>{verifyMessage}</span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-google-border">
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleVerify}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-google-border px-3 py-2 text-xs font-medium text-white hover:bg-google-hover"
                  >
                    <ShieldCheck size={14} />
                    <span>Verify</span>
                  </button>
                  {activeIntegration.connected && !activeIntegration.required && (
                    <button
                      type="button"
                      onClick={handleDisconnect}
                      className="rounded-lg border border-red-500/40 px-3 py-2 text-xs font-medium text-red-400 hover:bg-red-500/10"
                    >
                      Disconnect
                    </button>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={closeModal}
                    className="rounded-lg border border-google-border px-3 py-2 text-xs font-medium text-google-muted hover:bg-google-hover hover:text-white"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 rounded-lg bg-white px-4 py-2 text-xs font-medium text-black hover:bg-neutral-200"
                  >
                    <KeyRound size={13} />
                    <span>Save</span>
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
