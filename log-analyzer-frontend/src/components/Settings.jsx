import React, { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { authAPI, logout } from "../services/api";
import {
  Save,
  CheckCircle,
  ChevronDown,
  ChevronUp,
  Cpu,
  Database,
  Eye,
  EyeOff,
  Loader2,
  Plug,
  Shield,
  Trash2,
} from "lucide-react";

const LLM_PROVIDERS = [
  { id: "groq", label: "Groq", defaultModel: "openai/gpt-oss-120b" },
  { id: "gemini", label: "Google Gemini", defaultModel: "gemini-4-hydrogen" },
  { id: "nvidia", label: "NVIDIA", defaultModel: "nvidia/nemotron-3.5-lightning-30b-a3b" },
];

function providerDefaultModel(providerId) {
  return (
    LLM_PROVIDERS.find((p) => p.id === providerId)?.defaultModel ||
    "openai/gpt-oss-120b"
  );
}

function getRequestErrorMessage(error, fallback) {
  const detail = error?.response?.data?.detail;
  if (typeof detail === "string" && detail.trim()) return detail;
  const issues = Array.isArray(detail)
    ? detail
    : detail && typeof detail === "object"
    ? [detail]
    : null;
  if (issues) {
    const messages = issues
      .map((issue) => {
        if (typeof issue === "string") return issue;
        if (!issue || typeof issue !== "object") return "";
        const message = typeof issue.msg === "string" ? issue.msg : "";
        const location = Array.isArray(issue.loc)
          ? issue.loc.filter((part) => part !== "body").join(".")
          : "";
        if (message && location) return `${location}: ${message}`;
        return message || "";
      })
      .filter(Boolean);
    if (messages.length) return messages.join("; ");
  }
  return fallback;
}

function SectionHeader({ title, description, open, onToggle }) {
  return (
    <button
      type="button"
      onClick={onToggle}
      className="w-full flex items-center justify-between pt-4 pb-5 pr-2 text-left"
    >
      <div>
        <span className="text-sm font-medium text-google-text">{title}</span>
        {description && (
          <p className="text-xs text-google-muted mt-0.5">{description}</p>
        )}
      </div>
      {open ? (
        <ChevronUp size={16} className="text-google-muted" />
      ) : (
        <ChevronDown size={16} className="text-google-muted" />
      )}
    </button>
  );
}

function Settings() {
  const navigate = useNavigate();
  const { settings, policies, investigations, saveSettings, clearIncidentData, deleteProject, loadError } = useAppData();
  const [form, setForm] = useState({
    user_email: "",
    max_daily_investigations: "20",
    max_total_tokens: "30000",
    llm_provider: "groq",
    llm_model: "",
    llm_api_key: "",
    input_cost_per_1m_usd: "",
    output_cost_per_1m_usd: "",
    password: "",
  });
  const [openSections, setOpenSections] = useState({
    limits: false,
    notifications: false,
    llm: false,
    safety: false,
    security: false,
    billing: false,
  });
  const [saved, setSaved] = useState(false);
  const [saving, setSaving] = useState(false);
  const [testingLlm, setTestingLlm] = useState(false);
  const [llmTestResult, setLlmTestResult] = useState(null);
  const [draftModelsByProvider, setDraftModelsByProvider] = useState({});
  const [draftKeysByProvider, setDraftKeysByProvider] = useState({});
  const [draftPricingByProvider, setDraftPricingByProvider] = useState({});
  const [showLlmKey, setShowLlmKey] = useState(false);
  const [maintenanceMessage, setMaintenanceMessage] = useState("");
  const [requestError, setRequestError] = useState("");

  useEffect(() => {
    const activeProvider = settings.llm_provider || "groq";
    const providersInfo = settings.llm_providers || {};
    const initialModels = {};
    const initialPricing = {};
    for (const prov of LLM_PROVIDERS) {
      initialModels[prov.id] =
        providersInfo[prov.id]?.model ||
        (prov.id === activeProvider ? settings.llm_model : "") ||
        prov.defaultModel;
      initialPricing[prov.id] = {
        input_cost_per_1m_usd:
          providersInfo[prov.id]?.input_cost_per_1m_usd == null
            ? ""
            : String(providersInfo[prov.id].input_cost_per_1m_usd),
        output_cost_per_1m_usd:
          providersInfo[prov.id]?.output_cost_per_1m_usd == null
            ? ""
            : String(providersInfo[prov.id].output_cost_per_1m_usd),
      };
    }
    setDraftModelsByProvider(initialModels);
    setDraftKeysByProvider({});
    setDraftPricingByProvider(initialPricing);
    setForm((current) => ({
      ...current,
      user_email: settings.user_email || "",
      max_daily_investigations: String(settings.max_daily_investigations ?? 20),
      max_total_tokens: String(settings.max_total_tokens ?? 30000),
      llm_provider: activeProvider,
      llm_model: initialModels[activeProvider] || providerDefaultModel(activeProvider),
      llm_api_key: "",
      input_cost_per_1m_usd: initialPricing[activeProvider]?.input_cost_per_1m_usd || "",
      output_cost_per_1m_usd: initialPricing[activeProvider]?.output_cost_per_1m_usd || "",
    }));
  }, [settings]);

  const monthlyUsage = useMemo(() => {
    const invList = Object.values(investigations || {});
    const cost = invList.reduce(
      (sum, investigation) => sum + Number(investigation?.metrics?.estimated_cost_usd || 0),
      0
    );
    const hasUnavailableCost = invList.some(
      (investigation) => investigation?.metrics?.estimated_cost_usd == null
    );
    return {
      count: invList.length,
      cost: hasUnavailableCost ? "Unavailable" : `$${cost.toFixed(2)}`,
    };
  }, [investigations]);

  const handleChange = (e) => {
    const { name, value } = e.target;
    if (name === "llm_provider") {
      const nextProvider = value;
      const savedProviderModel = settings.llm_providers?.[nextProvider]?.model;
      const nextModel =
        draftModelsByProvider[nextProvider] ||
        savedProviderModel ||
        providerDefaultModel(nextProvider);
      const nextKey = draftKeysByProvider[nextProvider] || "";
      const nextPricing = draftPricingByProvider[nextProvider] || {};
      setForm((prev) => ({
        ...prev,
        llm_provider: nextProvider,
        llm_model: nextModel,
        llm_api_key: nextKey,
        input_cost_per_1m_usd: nextPricing.input_cost_per_1m_usd || "",
        output_cost_per_1m_usd: nextPricing.output_cost_per_1m_usd || "",
      }));
      setLlmTestResult(null);
      setSaved(false);
      return;
    }
    if (name === "llm_model") {
      setDraftModelsByProvider((prev) => ({
        ...prev,
        [form.llm_provider]: value,
      }));
    } else if (name === "llm_api_key") {
      setDraftKeysByProvider((prev) => ({
        ...prev,
        [form.llm_provider]: value,
      }));
    } else if (name === "input_cost_per_1m_usd" || name === "output_cost_per_1m_usd") {
      setDraftPricingByProvider((prev) => ({
        ...prev,
        [form.llm_provider]: {
          ...(prev[form.llm_provider] || {}),
          [name]: value,
        },
      }));
    }
    setForm((prev) => ({ ...prev, [name]: value }));
    if (name === "llm_model" || name === "llm_api_key") {
      setLlmTestResult(null);
    }
    setSaved(false);
  };

  const selectedProviderMeta = settings.llm_providers?.[form.llm_provider];
  const isSelectedKeyConfigured = Boolean(
    selectedProviderMeta
      ? selectedProviderMeta.api_key_configured
      : settings.llm_provider === form.llm_provider && settings.llm_api_key_configured
  );

  const handleTestLlmConnection = async () => {
    if (testingLlm) return;
    setTestingLlm(true);
    setLlmTestResult(null);
    setRequestError("");
    try {
      const response = await authAPI.testLlmConnection({
        llm_provider: form.llm_provider,
        llm_model: (form.llm_model || "").trim() || providerDefaultModel(form.llm_provider),
        llm_api_key: form.llm_api_key || undefined,
      });
      setLlmTestResult({
        ok: true,
        message:
          response.data?.message ||
          `Connected to ${form.llm_provider} (${form.llm_model}).`,
        latency_ms: response.data?.latency_ms,
      });
    } catch (error) {
      setLlmTestResult({
        ok: false,
        message: getRequestErrorMessage(
          error,
          "Connection test failed. Verify your provider, model, and API key."
        ),
      });
    } finally {
      setTestingLlm(false);
    }
  };

  const toggleSection = (key) => {
    setOpenSections((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (saving) return;
    setRequestError("");
    setSaving(true);
    try {
      const updates = {
        user_email: form.user_email,
        max_daily_investigations: Number(form.max_daily_investigations),
        max_total_tokens: Number(form.max_total_tokens),
        llm_provider: form.llm_provider,
        llm_model: form.llm_model,
        llm_api_key: form.llm_api_key || undefined,
        input_cost_per_1m_usd:
          form.input_cost_per_1m_usd === "" ? null : Number(form.input_cost_per_1m_usd),
        output_cost_per_1m_usd:
          form.output_cost_per_1m_usd === "" ? null : Number(form.output_cost_per_1m_usd),
        password: form.password || undefined,
      };
      const updatedSettings = await saveSettings(updates);
      const savedProviderPricing = updatedSettings.llm_providers?.[form.llm_provider] || {};
      const inputCost = savedProviderPricing.input_cost_per_1m_usd ?? updates.input_cost_per_1m_usd;
      const outputCost = savedProviderPricing.output_cost_per_1m_usd ?? updates.output_cost_per_1m_usd;
      const savedPricing = {
        input_cost_per_1m_usd: inputCost == null ? "" : String(inputCost),
        output_cost_per_1m_usd: outputCost == null ? "" : String(outputCost),
      };
      setDraftPricingByProvider((current) => ({
        ...current,
        [form.llm_provider]: savedPricing,
      }));
      setForm((current) => ({ ...current, ...savedPricing, password: "" }));
      setSaved(true);
      setTimeout(() => setSaved(false), 3000);
    } catch (error) {
      setRequestError(getRequestErrorMessage(error, "Could not save settings."));
    } finally {
      setSaving(false);
    }
  };

  const handleClearIncidents = async () => {
    if (!window.confirm("Clear all incident and investigation data for this project?")) return;
    try {
      await clearIncidentData();
      setMaintenanceMessage("Incident data cleared.");
    } catch (error) {
      setRequestError(getRequestErrorMessage(error, "Could not clear incident data."));
    }
  };

  const handleDeleteProject = async () => {
    if (!window.confirm(`Permanently delete project ${settings.name || "this project"} and its data?`)) return;
    try {
      await deleteProject();
      logout();
      navigate("/login", { replace: true });
    } catch (error) {
      setRequestError(getRequestErrorMessage(error, "Could not delete the project."));
    }
  };

  return (
    <AppLayout>
      <div className="max-w-2xl mx-auto px-4 pt-10 pb-16 space-y-6">
        <div>
          <h1 className="text-3xl sm:text-4xl font-semibold tracking-[-0.03em] text-google-text">
            Settings
          </h1>
          <p className="text-sm text-google-muted mt-1.5">
            Project profile, notification email, safety policies, and security.
          </p>
        </div>

        {(loadError || requestError) && (
          <div role="alert" className="p-4 bg-red-500/10 border border-red-500/30 rounded-lg text-red-300 text-sm">
            {requestError || loadError}
          </div>
        )}

        {saved && (
          <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 rounded-lg flex items-center">
            <CheckCircle className="text-emerald-400 mr-3 shrink-0" size={16} />
            <p className="text-emerald-400 text-sm">Settings saved.</p>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="soft-card px-5">
            <SectionHeader
              title="Investigation limits"
              description="Set the daily investigation cap and the token budget for each agentic run."
              open={openSections.limits}
              onToggle={() => toggleSection("limits")}
            />
            {openSections.limits && (
              <div className="pb-5 space-y-3">
                <div>
                  <label
                    htmlFor="max-daily-investigations"
                    className="block text-xs text-google-muted mb-1"
                  >
                    Maximum daily investigations
                  </label>
                  <input
                    id="max-daily-investigations"
                    type="number"
                    name="max_daily_investigations"
                    min="1"
                    max="100"
                    step="1"
                    required
                    disabled={settings.is_test}
                    value={form.max_daily_investigations}
                    onChange={handleChange}
                    className="w-full sm:w-40 px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm disabled:opacity-60"
                  />
                  <p className="mt-1.5 text-[11px] text-google-muted">
                    Set a value from 1 to 100.
                    {settings.is_test ? " Test project settings are read-only." : ""}
                  </p>
                </div>
                <div>
                  <label
                    htmlFor="max-total-tokens"
                    className="block text-xs text-google-muted mb-1"
                  >
                    Agentic max total tokens per investigation
                  </label>
                  <input
                    id="max-total-tokens"
                    type="number"
                    name="max_total_tokens"
                    min="1000"
                    max="200000"
                    step="1000"
                    required
                    disabled={settings.is_test}
                    value={form.max_total_tokens}
                    onChange={handleChange}
                    className="w-full sm:w-48 px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm disabled:opacity-60"
                  />
                  <p className="mt-1.5 text-[11px] text-google-muted">
                    Set a value from 1,000 to 200,000 tokens.
                  </p>
                </div>
              </div>
            )}
          </div>

          <div className="soft-card px-5">
            <SectionHeader
              title="Notifications"
              description="Email address for incident notifications."
              open={openSections.notifications}
              onToggle={() => toggleSection("notifications")}
            />
            {openSections.notifications && (
              <div className="pb-5 space-y-4">
                <div>
                  <div className="text-xs text-google-muted mb-1">Project</div>
                  <div className="text-sm text-google-text">{settings.name || "Loading…"}</div>
                </div>
                <div>
                  <label className="block text-xs text-google-muted mb-1">
                    Email
                  </label>
                  <input
                    type="email"
                    name="user_email"
                    value={form.user_email}
                    onChange={handleChange}
                    className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm"
                  />
                </div>
              </div>
            )}
          </div>

          <div className="soft-card px-5">
            <SectionHeader
              title="LLM Provider"
              description="Model and API credentials for AI investigations."
              open={openSections.llm}
              onToggle={() => toggleSection("llm")}
            />
            {openSections.llm && (
              <div className="pb-5 space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="llm-provider"
                      className="block text-xs text-google-muted mb-1"
                    >
                      Provider
                    </label>
                    <select
                      id="llm-provider"
                      name="llm_provider"
                      value={form.llm_provider}
                      onChange={handleChange}
                      className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm"
                    >
                      {LLM_PROVIDERS.map((prov) => (
                        <option key={prov.id} value={prov.id}>
                          {prov.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label
                      htmlFor="llm-model"
                      className="block text-xs text-google-muted mb-1"
                    >
                      Model
                    </label>
                    <input
                      id="llm-model"
                      type="text"
                      name="llm_model"
                      value={form.llm_model}
                      onChange={handleChange}
                      placeholder={providerDefaultModel(form.llm_provider)}
                      className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm font-mono"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="input-cost-per-million"
                      className="block text-xs text-google-muted mb-1"
                    >
                      Input cost (USD per 1M tokens)
                    </label>
                    <input
                      id="input-cost-per-million"
                      type="number"
                      name="input_cost_per_1m_usd"
                      min="0"
                      max="100000"
                      step="any"
                      value={form.input_cost_per_1m_usd}
                      onChange={handleChange}
                      disabled={settings.is_test}
                      placeholder="No model rate available"
                      className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm disabled:opacity-60"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="output-cost-per-million"
                      className="block text-xs text-google-muted mb-1"
                    >
                      Output cost (USD per 1M tokens)
                    </label>
                    <input
                      id="output-cost-per-million"
                      type="number"
                      name="output_cost_per_1m_usd"
                      min="0"
                      max="100000"
                      step="any"
                      value={form.output_cost_per_1m_usd}
                      onChange={handleChange}
                      disabled={settings.is_test}
                      placeholder="No model rate available"
                      className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm disabled:opacity-60"
                    />
                  </div>
                </div>
                <p className="-mt-2 text-[11px] text-google-muted">
                  Used to estimate investigation cost. Enter both rates and click Save changes, or leave both blank to use the built-in model price when available.
                </p>
                <div>
                  <label
                    htmlFor="llm-api-key"
                    className="block text-xs text-google-muted mb-1"
                  >
                    API Key
                  </label>
                  <div className="relative">
                    <Cpu
                      size={14}
                      className="absolute left-3 top-1/2 -translate-y-1/2 text-google-muted"
                    />
                    <input
                      id="llm-api-key"
                      type={showLlmKey ? "text" : "password"}
                      name="llm_api_key"
                      value={form.llm_api_key}
                      onChange={handleChange}
                      autoComplete="off"
                      placeholder={
                        isSelectedKeyConfigured ? "Key is configured" : "Enter an API key"
                      }
                      className="w-full pl-9 pr-9 py-2 bg-black text-white border border-google-border rounded-lg text-sm font-mono"
                    />
                    <button
                      type="button"
                      aria-label={showLlmKey ? "Hide API Key" : "Show API Key"}
                      onClick={() => setShowLlmKey((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-google-muted hover:text-white"
                    >
                      {showLlmKey ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
                  <p className="mt-1.5 text-[11px] text-google-muted">
                    {isSelectedKeyConfigured
                      ? "Key is configured for this provider. Leave blank to keep the saved credential."
                      : "Enter credentials for the selected provider. Deterministic investigations work without LLM credentials."}
                  </p>
                </div>

                {requestError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300"
                  >
                    {requestError}
                  </div>
                )}

                {saved && (
                  <div
                    role="status"
                    className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
                  >
                    Settings saved.
                  </div>
                )}

                {llmTestResult && (
                  <div
                    role="status"
                    className={`rounded-lg border px-3 py-2 text-xs ${
                      llmTestResult.ok
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        : "border-red-500/30 bg-red-500/10 text-red-300"
                    }`}
                  >
                    {llmTestResult.message}
                  </div>
                )}

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={handleTestLlmConnection}
                    disabled={testingLlm || saving}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-google-border bg-black px-3 py-2 text-xs font-medium text-neutral-200 hover:bg-neutral-900 transition-colors disabled:cursor-wait disabled:opacity-70"
                  >
                    {testingLlm ? (
                      <Loader2 size={13} className="animate-spin" />
                    ) : (
                      <Plug size={13} />
                    )}
                    <span>{testingLlm ? "Testing connection…" : "Test connection"}</span>
                  </button>
                  <button
                    type="submit"
                    disabled={saving || testingLlm}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-neutral-700 bg-neutral-800 px-3 py-2 text-xs font-medium text-neutral-200 hover:bg-neutral-700 transition-colors disabled:cursor-wait disabled:opacity-70"
                  >
                    {saving ? <Loader2 size={13} className="animate-spin" /> : <Save size={13} />}
                    <span>{saving ? "Saving…" : "Save changes"}</span>
                  </button>
                </div>
              </div>
            )}
          </div>

          <div className="soft-card px-5">
            <SectionHeader
              title="Agent Safety Policies"
              description="Enforced operational guardrails for investigation agents."
              open={openSections.safety}
              onToggle={() => toggleSection("safety")}
            />
            {openSections.safety && (
              <div className="pb-5">
                <div className="rounded-xl border border-google-border bg-black divide-y divide-google-border overflow-hidden">
                  {policies.map((pol) => (
                    <div key={pol.id} className="px-4 py-3">
                      <div className="flex items-center justify-between gap-3">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <Shield size={14} className="text-emerald-400 shrink-0" />
                          <span className="text-sm font-medium text-white truncate">
                            {pol.title}
                          </span>
                        </div>
                        <span className="text-xs font-medium text-emerald-400 shrink-0">
                          Enforced
                        </span>
                      </div>
                      <p className="mt-1.5 pl-6 text-xs leading-relaxed text-google-muted">
                        {pol.prevents || pol.description}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="soft-card px-5">
            <SectionHeader
              title="Billing"
              description="AI investigation usage this month."
              open={openSections.billing}
              onToggle={() => toggleSection("billing")}
            />
            {openSections.billing && (
              <div className="pb-5">
                <div className="rounded-xl border border-google-border bg-black px-4 py-3 flex items-center justify-between gap-4">
                  <span className="text-sm text-google-muted">AI usage this month</span>
                  <span className="font-mono text-sm text-white">
                    {monthlyUsage.count} investigations · {monthlyUsage.cost}
                  </span>
                </div>
              </div>
            )}
          </div>

          <div className="soft-card px-5">
            <SectionHeader
              title="Security"
              description="Update workspace access password."
              open={openSections.security}
              onToggle={() => toggleSection("security")}
            />
            {openSections.security && (
              <div className="pb-5">
                <label className="block text-xs text-google-muted mb-1">
                  New Password (leave blank to keep current)
                </label>
                <input
                  type="password"
                  name="password"
                  value={form.password}
                  onChange={handleChange}
                  placeholder="••••••••"
                  className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm"
                />
              </div>
            )}
          </div>

          <button
            type="submit"
            disabled={saving}
            className="w-full py-3 rounded-lg text-sm font-medium text-neutral-200 flex items-center justify-center gap-2 bg-neutral-800 border border-neutral-700 hover:bg-neutral-700 transition-colors disabled:cursor-wait disabled:opacity-70"
          >
            {saving ? <Loader2 size={15} className="animate-spin" /> : <Save size={15} />}
            <span>{saving ? "Saving settings…" : "Save settings"}</span>
          </button>
        </form>

        <div className="soft-card px-5 py-5 border-google-red/30">
          <h2 className="text-sm font-medium text-google-text">Danger zone</h2>
          <p className="text-xs text-google-muted mt-1 mb-4">
            Clear incident history or permanently delete this project.
          </p>
          <div className="space-y-3">
            <button
              type="button"
              onClick={handleClearIncidents}
              className="w-full py-2.5 rounded-lg text-sm font-medium flex items-center justify-center gap-2 border border-red-500/40 text-red-400 hover:bg-red-500/10"
            >
              <Database size={15} />
              <span>Clear Incident Data</span>
            </button>
            <button
              type="button"
              onClick={handleDeleteProject}
              className="w-full py-2.5 rounded-lg border border-red-900/70 text-sm font-medium text-red-200 flex items-center justify-center gap-2 bg-red-950/70 hover:bg-red-900/70 transition-colors"
            >
              <Trash2 size={15} />
              <span>Delete Project</span>
            </button>
          </div>
          {maintenanceMessage && (
            <p className="mt-3 text-xs text-google-muted">{maintenanceMessage}</p>
          )}
        </div>
      </div>
    </AppLayout>
  );
}

export default Settings;
