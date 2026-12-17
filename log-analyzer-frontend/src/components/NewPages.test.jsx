import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import IntegrationsPage from "./IntegrationsPage";
import IncidentDetailPage from "./IncidentDetailPage";
import IncidentsPage from "./IncidentsPage";
import Settings from "./Settings";
import { incidentsAPI } from "../services/api";

const mockNavigate = jest.fn();
const mockUpdateIncidentStatus = jest.fn();
const mockSaveIntegration = jest.fn();
const mockRefreshIntegrations = jest.fn();
let mockAppData = {};

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);

jest.mock("../data/AppDataContext", () => ({
  useAppData: () => mockAppData,
}));

jest.mock("../services/api", () => ({
  incidentsAPI: { get: jest.fn() },
  investigationsAPI: { get: jest.fn() },
  integrationsAPI: {
    getGrafanaWebhookSecret: jest.fn(),
    rotateGrafanaWebhookSecret: jest.fn(),
    verify: jest.fn(),
  },
  authAPI: {
    testLlmConnection: jest.fn(),
  },
  logout: jest.fn(),
}));

jest.mock(
  "react-router-dom",
  () => ({
    Link: ({ to, children, ...props }) => (
      <a href={to} {...props}>
        {children}
      </a>
    ),
    NavLink: ({ to, children, className }) => (
      <a
        href={to}
        className={typeof className === "function" ? className({ isActive: false }) : className}
      >
        {children}
      </a>
    ),
    useLocation: () => ({ pathname: "/incidents" }),
    useNavigate: () => mockNavigate,
    useParams: () => ({ id: "inc-1042" }),
  }),
  { virtual: true }
);

describe("Incidents, IncidentDetail, Integrations, and Settings with AppDataContext", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockUpdateIncidentStatus.mockResolvedValue({});
    mockSaveIntegration.mockResolvedValue({});
    mockRefreshIntegrations.mockResolvedValue();
    mockAppData = {
      incidents: [
        {
          id: "inc-1042",
          display_id: "INC-1042",
          title: "Checkout failures",
          source: "checkout",
          priority: "P1",
          status: "open",
          first_seen: "2026-12-16T02:48:10Z",
        },
      ],
      investigations: {
        "inv-1": {
          investigation_id: "inv-1",
          metrics: { estimated_cost_usd: 0.04 },
        },
      },
      integrations: [
        {
          key: "grafana_mcp",
          name: "Grafana MCP",
          required: true,
          connected: true,
          config: {
            provider: "grafana",
            grafana_url: "https://shopeasy.grafana.net",
            tools: [{ name: "query_loki_logs", platform_locked: false }],
          },
        },
        {
          key: "supabase_mcp",
          name: "Supabase MCP",
          required: false,
          connected: true,
          config: {
            endpoint: "https://shopeasy-testbed.supabase.co",
            authorized_mcp_tools: ["list_tables", "inspect_schema", "get_connection_stats"],
            tools: [
              { name: "list_tables", platform_locked: false },
              { name: "inspect_schema", platform_locked: false },
              { name: "get_connection_stats", platform_locked: false },
              { name: "execute_ddl", platform_locked: true },
            ],
          },
        },
        {
          key: "github_mcp",
          name: "GitHub MCP",
          required: false,
          connected: true,
          config: {
            repository_owner: "shopeasy",
            repository_name: "checkout-service",
            authorized_refs: ["main"],
            source_directories: ["log-server/shopeasy"],
            tools: [{ name: "get_file_contents", platform_locked: false }],
          },
        },
        {
          key: "langsmith",
          name: "LangSmith",
          required: false,
          connected: true,
          config: {
            project: "shopeasy-incident-lens",
          },
        },
      ],
      policies: [
        {
          id: "pol-1",
          title: "1. Tool access control",
          prevents: "Unauthorized tools, database writes, and unapproved repository paths",
        },
        {
          id: "pol-2",
          title: "2. Prompt injection protection",
          prevents: "Untrusted log payloads overriding agent instructions",
        },
        {
          id: "pol-3",
          title: "3. Sensitive data protection",
          prevents: "Credentials and tokens leaking into outputs",
        },
        {
          id: "pol-4",
          title: "4. Execution limits",
          prevents: "Unbounded loops and token spend",
        },
        {
          id: "pol-5",
          title: "5. Evidence grounding",
          prevents: "Unsupported root-cause claims without evidence",
        },
      ],
      settings: {
        name: "ShopEasy",
        user_email: "oncall@shopeasy.io",
        max_daily_investigations: 20,
        llm_provider: "groq",
        llm_model: "llama-3.3-70b-versatile",
        llm_api_key_configured: true,
      },
      loading: false,
      loadError: "",
      refresh: jest.fn(),
      saveIntegration: mockSaveIntegration,
      disconnectIntegration: jest.fn(),
      refreshIntegrations: mockRefreshIntegrations,
      updateIncidentStatus: mockUpdateIncidentStatus,
      triggerInvestigation: jest.fn(),
      saveSettings: jest.fn(),
      clearIncidentData: jest.fn(),
      deleteProject: jest.fn(),
    };
  });

  test("IntegrationsPage opens modal pop-up on click with input boxes, Grafana dropdown, and MCP capabilities", async () => {
    render(<IntegrationsPage />);
    await waitFor(() => expect(mockRefreshIntegrations).toHaveBeenCalled());

    expect(screen.getByRole("button", { name: /Grafana MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /GitHub MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /LangSmith/i })).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Click Grafana MCP -> opens modal pop-up with dropdown and URL
    fireEvent.click(screen.getByRole("button", { name: /Grafana MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure Grafana MCP/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/Observability Provider/i)).toHaveValue("grafana");
    expect(screen.getByDisplayValue("https://shopeasy.grafana.net")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));

    // Click Supabase MCP -> opens modal with capability checkboxes and locked write tool notice
    fireEvent.click(screen.getByRole("button", { name: /Supabase MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByDisplayValue("https://shopeasy-testbed.supabase.co")).toBeInTheDocument();
    expect(screen.getByText("Schema & table inspection")).toBeInTheDocument();
    expect(screen.getByText("execute_ddl")).toBeInTheDocument();
    expect(screen.getByText("Blocked by platform policy")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));

    // Click GitHub MCP -> opens modal with authorized repo owner, repo name, refs, and directories
    fireEvent.click(screen.getByRole("button", { name: /GitHub MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure GitHub MCP/i })).toBeInTheDocument();
    expect(screen.getByDisplayValue("shopeasy")).toBeInTheDocument();
    expect(screen.getByDisplayValue("checkout-service")).toBeInTheDocument();
    expect(screen.getByDisplayValue("log-server/shopeasy")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));

    // Click LangSmith -> opens modal with project input
    fireEvent.click(screen.getByRole("button", { name: /LangSmith/i }));
    expect(screen.getByRole("dialog", { name: /Configure LangSmith/i })).toBeInTheDocument();
    expect(screen.getByDisplayValue("shopeasy-incident-lens")).toBeInTheDocument();
  });

  test("IncidentDetailPage shows metric, timeline, linked PR, and resolve/reopen actions", async () => {
    incidentsAPI.get.mockResolvedValue({
      data: {
        id: "inc-1042",
        display_id: "INC-1042",
        title: "Checkout failures",
        source: "checkout",
        priority: "P1",
        status: "open",
        first_seen: "2026-12-16T02:48:10Z",
        detection_rule: "Checkout error rate > 5%",
        latest_metric: { name: "error_rate", unit: "%", value: 14.2, comparator: ">", threshold: 5 },
        alert_timeline: [
          {
            id: "evt-1",
            alert_state: "Firing",
            summary: "Alert condition breached (14.2%)",
            triggered_at: "2026-12-16T02:48:10Z",
          },
        ],
        linked_prs: [
          {
            pr_number: 42,
            title: "Fix checkout pool leak",
            status: "Draft",
            url: "https://github.com/shopeasy/checkout-service/pull/42",
          },
        ],
        investigations: [],
      },
    });

    render(<IncidentDetailPage />);

    expect(await screen.findByText("Checkout failures")).toBeInTheDocument();
    expect(screen.getByText("Detection time")).toBeInTheDocument();
    expect(screen.getByText("Alert condition")).toBeInTheDocument();
    expect(screen.getByText("14.2%")).toBeInTheDocument();
    expect(screen.getByText(/Alert condition breached/i)).toBeInTheDocument();
    expect(screen.getByText(/PR #42/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Mark incident resolved/i }));
    await waitFor(() =>
      expect(mockUpdateIncidentStatus).toHaveBeenCalledWith("inc-1042", "resolved")
    );
    expect(await screen.findByRole("button", { name: /Reopen incident/i })).toBeInTheDocument();
  });

  test("IncidentsPage renders incident cards and filters by status pills", () => {
    render(<IncidentsPage />);

    expect(screen.getByText("Checkout failures")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "All" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Investigating" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Monitors$/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Resolved" }));
    expect(screen.queryByText("Checkout failures")).not.toBeInTheDocument();
  });

  test("Settings renders notification email, LLM provider config, enforced safety policies, and billing summary", () => {
    render(<Settings />);

    fireEvent.click(screen.getByRole("button", { name: /Notifications/i }));
    expect(screen.getByText("ShopEasy")).toBeInTheDocument();
    expect(screen.getByDisplayValue("oncall@shopeasy.io")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /LLM Provider/i }));
    expect(screen.getByLabelText("Provider")).toHaveValue("groq");
    expect(screen.getByLabelText("Model")).toHaveValue("llama-3.3-70b-versatile");
    expect(screen.getByLabelText("API Key")).toHaveValue("");
    expect(screen.getByLabelText("API Key")).toHaveAttribute("placeholder", "Key is configured");

    fireEvent.click(screen.getByRole("button", { name: /Agent Safety Policies/i }));
    expect(screen.getByText("1. Tool access control")).toBeInTheDocument();
    expect(screen.getByText("2. Prompt injection protection")).toBeInTheDocument();
    expect(screen.getByText("3. Sensitive data protection")).toBeInTheDocument();
    expect(screen.getByText("4. Execution limits")).toBeInTheDocument();
    expect(screen.getByText("5. Evidence grounding")).toBeInTheDocument();
    expect(screen.getByText(/Unauthorized tools, database writes/i)).toBeInTheDocument();
    expect(screen.getAllByText("Enforced").length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /Add Policy/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Billing/i }));
    expect(screen.getByText("AI usage this month")).toBeInTheDocument();
    expect(screen.getByText("1 investigations · $0.04")).toBeInTheDocument();
  });
});
