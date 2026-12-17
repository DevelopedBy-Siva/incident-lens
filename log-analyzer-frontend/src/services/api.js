import axios from "axios";

export const API_BASE_URL =
  process.env.REACT_APP_API_URL || "http://localhost:8000";

const VISITOR_SESSION_KEY = "il_visitor_session";

function clearAuth() {
  localStorage.removeItem("token");
  localStorage.removeItem("project");
}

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

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && isAuthenticated()) {
      clearAuth();
      if (window.location.pathname !== "/login") {
        window.location.replace("/login");
      }
    }
    return Promise.reject(error);
  },
);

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
  testLlmConnection: (data) => api.post("/api/auth/settings/llm/test", data),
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
  investigate: (id, payload = { workflow: "agentic" }) =>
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
  getGrafanaWebhookSecret: () => api.get("/api/integrations/grafana_mcp/webhook-secret"),
  rotateGrafanaWebhookSecret: (confirm) =>
    api.post("/api/integrations/grafana_mcp/webhook-secret/rotate", { confirm }),
  disconnect: (key) => api.delete(`/api/integrations/${key}`),
};

export const monitorsAPI = {
  list: (params) => api.get("/api/monitors", { params }),
  sync: (data = {}) => api.post("/api/monitors/sync", data),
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
  clearAuth();
  localStorage.removeItem(VISITOR_SESSION_KEY);
  window.dispatchEvent(new Event("incidentlens:auth-changed"));
};

export const notifyAuthenticated = () => {
  window.dispatchEvent(new Event("incidentlens:auth-changed"));
};

export default api;
