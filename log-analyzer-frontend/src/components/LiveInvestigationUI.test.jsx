import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import InvestigationPage from "./InvestigationPage";
import IncidentDetailPage from "./IncidentDetailPage";
import Dashboard from "./Dashboard";
import { authAPI, incidentsAPI, integrationsAPI, investigationsAPI, monitorsAPI, rulesAPI, safetyPoliciesAPI } from "../services/api";

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);

const mockTriggerInvestigation = jest.fn();
const mockNavigate = jest.fn();
jest.mock("../data/AppDataContext", () => ({
  useAppData: () => ({
    investigations: {},
    loading: false,
    loadError: "",
    updateIncidentStatus: jest.fn(),
    triggerInvestigation: mockTriggerInvestigation,
    incidents: [
      {
        id: "inc-1",
        display_id: "INC-1",
        title: "Checkout latency",
        source: "checkout",
        priority: "P3",
        status: "open",
        count: 3,
        last_seen: "2026-12-16T02:48:10+00:00",
      },
    ],
    monitors: [],
    policies: [],
    integrations: [],
    settings: {},
  }),
}));

jest.mock("../services/api", () => ({
  incidentsAPI: {
    list: jest.fn(),
    get: jest.fn(),
    investigate: jest.fn(),
    close: jest.fn(),
    ignore: jest.fn(),
  },
  investigationsAPI: {
    get: jest.fn(),
  },
  monitorsAPI: {
    list: jest.fn(),
    sync: jest.fn(),
  },
  rulesAPI: {
    list: jest.fn(),
    create: jest.fn(),
    update: jest.fn(),
    remove: jest.fn(),
  },
  integrationsAPI: {
    list: jest.fn(() => Promise.resolve({ data: { integrations: [], live_workflow_ready: true } })),
  },
  safetyPoliciesAPI: {
    list: jest.fn(() => Promise.resolve({ data: { policies: [] } })),
  },
  authAPI: {
    getMe: jest.fn(() => Promise.resolve({ data: {} })),
  },
  isAuthenticated: () => true,
  logout: jest.fn(),
}));

let mockRouteId = "inv-failed-1";
jest.mock(
  "react-router-dom",
  () => ({
    Link: ({ to, children, ...props }) => (
      <a href={to} {...props}>
        {children}
      </a>
    ),
    NavLink: ({ to, children, className, ...props }) => (
      <a
        href={to}
        className={typeof className === "function" ? className({ isActive: false }) : className}
        {...props}
      >
        {children}
      </a>
    ),
    useNavigate: () => mockNavigate,
    useParams: () => ({ id: mockRouteId }),
  }),
  { virtual: true }
);

describe("Phase 1 UI safety, status, and workflow accuracy", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockRouteId = "inv-failed-1";
  });

  test("failed investigation with missing guardrail_decision never reports safety checks passed", async () => {
    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-failed-1",
        display_id: "INV-001",
        incident_id: "inc-1",
        incident_display_id: "INC-1",
        workflow: "agentic",
        status: "failed",
        diagnosis_status: "inconclusive",
        error_message: "run_agentic_investigation() got an unexpected keyword argument 'on_tool_event'",
        guardrail_decision: null,
        metrics: null,
        report: null,
        steps: [],
        tool_events: [],
        evidence: [],
        created_at: "2026-12-16T04:21:05Z",
      },
    });

    render(<InvestigationPage />);
    await screen.findByText("Incident INC-1");

    expect(screen.getByText("failed").closest("span[title='Execution lifecycle status']")).toHaveClass("text-red-400");
    expect(screen.getByText("Root cause unconfirmed")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "run_agentic_investigation() got an unexpected keyword argument 'on_tool_event'"
    );
    expect(screen.queryByText("Safety checks passed")).not.toBeInTheDocument();
    expect(screen.queryByText("Safety checks not executed")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Technical details & validation/i })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText("Safety checks not executed")).toBeInTheDocument();
    expect(screen.getAllByText("Unavailable").length).toBeGreaterThanOrEqual(4);
  });

  test("failed investigation with pre-execution policy_check step reports partial safety checks", async () => {
    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-partial-1",
        display_id: "INV-002",
        incident_id: "inc-1",
        incident_display_id: "INC-1",
        workflow: "agentic",
        status: "failed",
        diagnosis_status: "inconclusive",
        error_message: "LLM provider timeout",
        guardrail_decision: null,
        metrics: { latency_ms: 850, provider: "groq", model_name: "openai/gpt-oss-120b" },
        report: null,
        steps: [
          { step_index: 1, stage: "queued", status: "completed", title: "Queued" },
          { step_index: 2, stage: "policy_check", status: "completed", title: "Agent safety policies loaded" },
        ],
        tool_events: [],
        evidence: [],
      },
    });

    render(<InvestigationPage />);
    await screen.findByText("Incident INC-1");

    expect(screen.queryByText("Safety checks passed")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText("Safety checks partially executed")).toBeInTheDocument();
    expect(screen.getAllByText("850ms").length).toBeGreaterThanOrEqual(1);
  });

  test("completed inconclusive investigation shows green status, tokens, and unavailable cost", async () => {
    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-ok-1",
        display_id: "INV-003",
        incident_id: "inc-1",
        incident_display_id: "INC-1",
        workflow: "agentic",
        status: "completed",
        diagnosis_status: "inconclusive",
        guardrail_decision: { allowed: true, events: [] },
        metrics: {
          latency_ms: 2400,
          total_tokens: 700,
          estimated_cost_usd: null,
          provider: "groq",
          model_name: "openai/gpt-oss-120b",
        },
        report: {
          root_cause: null,
          summary: "Checkout latency observed; metrics and traces unavailable.",
          supporting_evidence_ids: ["ev-gf-1"],
          recommended_remediation: ["Inspect payment service latency."],
          uncertainties: ["Metrics unavailable."],
        },
        steps: [],
        tool_events: [],
        evidence: [],
      },
    });

    render(<InvestigationPage />);
    await screen.findByText("Incident INC-1");

    expect(screen.getByText("completed").closest("span[title='Execution lifecycle status']")).toHaveClass("text-emerald-400");
    expect(screen.getByText("Root cause unconfirmed")).toBeInTheDocument();
    // Safety validation lives in Activity -> Technical details & validation on normal completed runs
    expect(screen.queryByText("No unauthorized operations observed")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText("No unauthorized operations observed")).toBeInTheDocument();
    expect(screen.getAllByText("2.4s").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("700")).toBeInTheDocument();
    expect(screen.getAllByText("Unavailable").length).toBeGreaterThanOrEqual(1);
  });

  test("IncidentDetailPage renders compact history row without verbose summaries or error messages", async () => {
    incidentsAPI.get.mockResolvedValue({
      data: {
        id: "inc-1",
        display_id: "INC-1",
        title: "Checkout latency",
        source: "checkout",
        priority: "P3",
        status: "open",
        count: 3,
        first_seen: "2026-12-16T02:48:10+00:00",
        last_seen: "2026-12-16T02:48:10+00:00",
        alert_timeline: [],
        investigations: [
          {
            investigation_id: "inv-44254844d680",
            display_id: "INV-001",
            workflow: "agentic",
            status: "failed",
            diagnosis_status: "inconclusive",
            root_cause: null,
            summary: "Should not appear in compact history",
            error_message: "run_agentic_investigation() got an unexpected keyword argument 'on_tool_event'",
            latency_ms: 869,
          },
        ],
      },
    });

    render(<IncidentDetailPage />);
    await screen.findByText("INV-001");
    expect(screen.getByRole("cell", { name: "Agentic" })).toBeInTheDocument();
    expect(screen.getByText("failed")).toHaveClass("text-red-400");
    expect(screen.getByText("869ms")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /View investigation/i })).toHaveAttribute(
      "href",
      "/investigations/inv-44254844d680"
    );
    expect(screen.queryByText("Should not appear in compact history")).not.toBeInTheDocument();
    expect(
      screen.queryByText("run_agentic_investigation() got an unexpected keyword argument 'on_tool_event'")
    ).not.toBeInTheDocument();
  });

  test("accepted investigation changes from Starting to Investigating without navigating away", async () => {
    incidentsAPI.get.mockResolvedValue({
      data: {
        id: "inc-1",
        display_id: "INC-1",
        title: "Checkout latency",
        source: "checkout",
        priority: "P3",
        status: "open",
        first_seen: "2026-12-16T02:48:10+00:00",
        alert_timeline: [],
        investigations: [],
      },
    });
    mockTriggerInvestigation.mockResolvedValue("inv-queued-1");
    investigationsAPI.get.mockResolvedValue({ data: { status: "queued" } });

    render(<IncidentDetailPage />);
    const startButton = await screen.findByRole("button", { name: "Investigate" });
    fireEvent.click(startButton);

    expect(await screen.findByRole("button", { name: "Investigating…" })).toBeDisabled();
    expect(screen.queryByText("Starting…")).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "View live progress" })).toHaveAttribute(
      "href",
      "/investigations/inv-queued-1"
    );
    expect(mockNavigate).not.toHaveBeenCalled();
  });

  test("Dashboard investigate action uses supported 'agentic' workflow instead of 'auto'", async () => {
    incidentsAPI.list.mockResolvedValue({
      data: {
        items: [
          {
            id: "inc-1",
            display_id: "INC-1",
            title: "Checkout latency",
            source: "checkout",
            priority: "P3",
            status: "open",
            count: 3,
            last_seen: "2026-12-16T02:48:10+00:00",
          },
        ],
        total: 1,
        total_pages: 1,
      },
    });
    incidentsAPI.investigate.mockResolvedValue({ data: { investigation_id: "inv-1" } });
    monitorsAPI.list.mockResolvedValue({ data: { monitors: [], observability_connected: true } });
    rulesAPI.list.mockResolvedValue({ data: { rules: [] } });
    integrationsAPI.list.mockResolvedValue({
      data: { integrations: [], live_workflow_ready: true },
    });
    safetyPoliciesAPI.list.mockResolvedValue({ data: { policies: [] } });
    authAPI.getMe.mockResolvedValue({ data: {} });

    render(<Dashboard />);
    const detailsBtn = await screen.findByRole("button", { name: /View details/i });
    fireEvent.click(detailsBtn);
    const analyzeBtn = await screen.findByRole("button", { name: /Analyze now/i });
    fireEvent.click(analyzeBtn);

    await waitFor(() =>
      expect(incidentsAPI.investigate).toHaveBeenCalledWith("inc-1", { workflow: "agentic" })
    );
  });

  test("InvestigationPage renders blocked operations and timed_out warning badge accurately", async () => {
    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-blocked-1",
        display_id: "INV-004",
        incident_id: "inc-1",
        incident_display_id: "INC-1",
        workflow: "agentic",
        status: "timed_out",
        diagnosis_status: "inconclusive",
        error_message: "Investigation exceeded 120s timeout",
        guardrail_decision: {
          allowed: false,
          reason: "Unauthorized tool blocked",
          events: [
            {
              event_type: "tool_authorization_denied",
              outcome: "blocked",
              reason: "service 'payment' is outside allowed scope",
            },
          ],
        },
        metrics: { latency_ms: 120500, total_tokens: 1500, estimated_cost_usd: null },
        report: null,
        steps: [],
        tool_events: [],
        evidence: [],
      },
    });

    render(<InvestigationPage />);
    await screen.findByText("Incident INC-1");
    expect(screen.getByText("timed out").closest("span[title='Execution lifecycle status']")).toHaveClass("text-amber-300");
    // Actual safety violation remains prominently visible on Overview without opening Technical Details
    expect(screen.getByText(/Blocked 1 unauthorized or policy-restricted operation/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Remediation" }));
    expect(screen.getByText("Blocked by safety policy")).toBeInTheDocument();
  });

  test("InvestigationPage Evidence tab hides raw JSON by default and expands cleanly on click", async () => {
    const rawJsonLog = JSON.stringify({
      timestamp: "2026-12-16T02:45:36.747789+00:00",
      level: "warn",
      severity: "WARNING",
      service_name: "checkout",
      message: "payment outcome requires reconciliation",
      error_type: "ReadTimeout",
      elapsed_ms: 5609.08,
    });
    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-ev-1",
        display_id: "INV-024",
        incident_id: "inc-1",
        incident_display_id: "INC-1",
        incident_title: "ShopEasy checkout latency elevated",
        workflow: "agentic",
        status: "completed",
        diagnosis_status: "inconclusive",
        error_message: null,
        guardrail_decision: { allowed: true, events: [] },
        metrics: { latency_ms: 13417, total_tokens: 7409, tool_calls: 1, estimated_cost_usd: null },
        report: {
          supporting_evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
          recommended_remediation: [],
          uncertainties: [],
        },
        steps: [],
        tool_events: [],
        evidence: [
          {
            evidence_id: "ev-gf-gf-1797389136748487549-42074",
            source: "checkout",
            source_type: "log",
            timestamp: "2026-12-16T02:45:36.748487Z",
            summary: rawJsonLog.slice(0, 90),
            content: rawJsonLog,
            metadata: { provider: "grafana_loki" },
          },
        ],
      },
    });

    render(<InvestigationPage />);
    await screen.findByText("ShopEasy checkout latency elevated");
    fireEvent.click(screen.getByRole("tab", { name: /Evidence/i }));

    expect(screen.getByText("E1")).toBeInTheDocument();
    expect(screen.getByText("payment outcome requires reconciliation")).toBeInTheDocument();
    expect(screen.getByText("Warning")).toBeInTheDocument();
    expect(screen.getByText("Cited")).toBeInTheDocument();

    // Raw JSON hidden by default
    expect(document.getElementById("evidence-record-E1").querySelector("pre")).toBeNull();

    // Expand record details -> raw payload still collapsed until View raw payload clicked
    fireEvent.click(screen.getByRole("button", { name: /E1/i }));
    expect(screen.getByText("ev-gf-gf-1797389136748487549-42074")).toBeInTheDocument();
    expect(document.getElementById("evidence-record-E1").querySelector("pre")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /View raw payload/i }));
    const pre = document.getElementById("evidence-record-E1").querySelector("pre");
    expect(pre).not.toBeNull();
    expect(pre).toHaveClass("overflow-x-auto");
  });
});
