import axios from "axios";

export const API_BASE_URL =
  process.env.REACT_APP_API_URL || "http://localhost:8000";

const VISITOR_SESSION_KEY = "il_visitor_session";

const api = axios.create({
  baseURL: API_BASE_URL,
  headers: { "Content-Type": "application/json" },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  const visitorSession = localStorage.getItem(VISITOR_SESSION_KEY);
  if (visitorSession) config.headers["X-Visitor-Session"] = visitorSession;
  return config;
});

function persistVisitorSession(response) {
  const tok = response?.data?.session_token;
  if (tok && typeof tok === "string") {
    localStorage.setItem(VISITOR_SESSION_KEY, tok);
  }
  return response;
}

export const authAPI = {
  register: (data) => api.post("/api/auth/register", data),
  login: (data) => api.post("/api/auth/login", data),
  getMe: () => api.get("/api/auth/me"),
  updateSettings: (data) => api.put("/api/auth/settings", data),
  verifyDatadogSettings: (data) =>
    api.post("/api/auth/settings/datadog/verify", data),
  deleteProject: () => api.delete("/api/auth/project"),
  settingsStatus: () => api.get("/api/auth/settings/status"),
};

export const incidentsAPI = {
  list: (params) => api.get("/api/incidents", { params }),
  get: (id) => api.get(`/api/incidents/${id}`),
  clear: () => api.delete("/api/incidents"),
  close: (id) => api.post(`/api/incidents/${id}/close`),
  ignore: (id) => api.post(`/api/incidents/${id}/ignore`),
  updateStatus: (id, status) => api.post(`/api/incidents/${id}/status`, { status }),
  investigate: (id, payload = { workflow: "auto" }) =>
    api.post(`/api/incidents/${id}/investigate`, payload),
  analyze: (id) => api.post(`/api/incidents/${id}/analyze`),
  // Agent visibility — new
  getEvidence: (id) => api.get(`/api/incidents/${id}/evidence`),
  getActions: (id) => api.get(`/api/incidents/${id}/actions`),
  getInvestigation: (id) => api.get(`/api/incidents/${id}/investigation`),
};

export const integrationsAPI = {
  list: () => api.get("/api/integrations"),
  update: (key, data) => api.put(`/api/integrations/${key}`, data),
  verify: (key, data) => api.post(`/api/integrations/${key}/verify`, data),
  disconnect: (key) => api.delete(`/api/integrations/${key}`),
};

export const monitorsAPI = {
  list: (params) => api.get("/api/monitors", { params }),
  sync: (data = {}) => api.post("/api/monitors/sync", data),
  sendWebhook: (projectId, data, secret) =>
    api.post(`/api/webhooks/datadog/${projectId}`, data, {
      headers: secret ? { "X-Webhook-Secret": secret } : undefined,
    }),
};

export const rulesAPI = {
  list: () => api.get("/api/investigation-rules"),
  create: (data) => api.post("/api/investigation-rules", data),
  update: (id, data) => api.put(`/api/investigation-rules/${id}`, data),
  remove: (id) => api.delete(`/api/investigation-rules/${id}`),
};

export const safetyPoliciesAPI = {
  list: () => api.get("/api/safety-policies"),
  create: (data) => api.post("/api/safety-policies", data),
  update: (id, data) => api.put(`/api/safety-policies/${id}`, data),
  remove: (id) => api.delete(`/api/safety-policies/${id}`),
};

export const scenariosAPI = {
  list: () => api.get("/scenarios"),
};

export const logServerAPI = {
  status: () => api.get("/log-server/status"),
  startRun: (data) => api.post("/log-server/runs", data),
  getRun: (runId) => api.get(`/log-server/runs/${runId}`),
  advanceRun: (runId, steps = 1) =>
    api.post(`/log-server/runs/${runId}/advance`, null, { params: { steps } }),
  resetRun: (runId) => api.post(`/log-server/runs/${runId}/reset`),
};

export const investigationsAPI = {
  list: (params) => api.get("/investigations", { params }),
  create: (data) => api.post("/investigations", data).then(persistVisitorSession),
  get: (id) => api.get(`/investigations/${id}`),
  getSteps: (id) => api.get(`/investigations/${id}/steps`),
  retry: (id) => api.post(`/investigations/${id}/retry`).then(persistVisitorSession),
  submitFeedback: (id, data) => api.post(`/investigations/${id}/feedback`, data),
};

export const evaluationsAPI = {
  get: (params) => api.get("/evaluations", { params }),
};

export const isAuthenticated = () => !!localStorage.getItem("token");

export const logout = () => {
  localStorage.removeItem("token");
  localStorage.removeItem("project");
  window.location.href = "/login";
};

export default api;
