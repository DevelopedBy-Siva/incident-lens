import React, { useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import AppLayout from "./AppLayout";
import { useAppData } from "../data/AppDataContext";
import { logout } from "../services/api";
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
  Shield,
  Trash2,
} from "lucide-react";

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
    llm_provider: "groq",
    llm_model: "",
    llm_api_key: "",
    password: "",
  });
  const [openSections, setOpenSections] = useState({
    notifications: false,
    llm: false,
    safety: false,
    security: false,
    billing: false,
  });
  const [saved, setSaved] = useState(false);
  const [saving, setSaving] = useState(false);
  const [showLlmKey, setShowLlmKey] = useState(false);
  const [maintenanceMessage, setMaintenanceMessage] = useState("");
  const [requestError, setRequestError] = useState("");

  useEffect(() => {
    setForm((current) => ({
      ...current,
      user_email: settings.user_email || "",
      llm_provider: settings.llm_provider || "groq",
      llm_model: settings.llm_model || "",
      llm_api_key: "",
    }));
  }, [settings]);

  const monthlyUsage = useMemo(() => {
    const invList = Object.values(investigations || {});
    const cost = invList.reduce(
      (sum, investigation) => sum + Number(investigation?.metrics?.estimated_cost_usd || 0),
      0
    );
    return { count: invList.length, cost: cost.toFixed(2) };
  }, [investigations]);

  const handleChange = (e) => {
    setForm((prev) => ({ ...prev, [e.target.name]: e.target.value }));
    setSaved(false);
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
      await saveSettings({
        user_email: form.user_email,
        llm_provider: form.llm_provider,
        llm_model: form.llm_model,
        llm_api_key: form.llm_api_key || undefined,
        password: form.password || undefined,
      });
      setForm((current) => ({ ...current, password: "" }));
      setSaved(true);
      setTimeout(() => setSaved(false), 3000);
    } catch (error) {
      setRequestError(error.response?.data?.detail || "Could not save settings.");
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
      setRequestError(error.response?.data?.detail || "Could not clear incident data.");
    }
  };

  const handleDeleteProject = async () => {
    if (!window.confirm(`Permanently delete project ${settings.name || "this project"} and its data?`)) return;
    try {
      await deleteProject();
      logout();
      navigate("/login", { replace: true });
    } catch (error) {
      setRequestError(error.response?.data?.detail || "Could not delete the project.");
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
              description="Model and API credentials for agentic investigations."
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
                      <option value={settings.llm_provider || "groq"}>{settings.llm_provider || "groq"}</option>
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
                      className="w-full px-3 py-2 bg-black text-white border border-google-border rounded-lg text-sm font-mono"
                    />
                  </div>
                </div>
                <div>
                  <label
                    htmlFor="llm-api-key"
                    className="block text-xs text-google-muted mb-1"
                  >
                    Groq API Key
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
                      placeholder={settings.llm_api_key_configured ? "Key is configured" : "Enter an API key"}
                      className="w-full pl-9 pr-9 py-2 bg-black text-white border border-google-border rounded-lg text-sm font-mono"
                    />
                    <button
                      type="button"
                      aria-label={showLlmKey ? "Hide Groq API Key" : "Show Groq API Key"}
                      onClick={() => setShowLlmKey((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-google-muted hover:text-white"
                    >
                      {showLlmKey ? <EyeOff size={14} /> : <Eye size={14} />}
                    </button>
                  </div>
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
                    {monthlyUsage.count} investigations · ${monthlyUsage.cost}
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
            <span>{saving ? "Saving Settings…" : "Save Settings"}</span>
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
