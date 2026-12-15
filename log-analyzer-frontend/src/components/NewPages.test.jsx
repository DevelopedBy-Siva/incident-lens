import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import IntegrationsPage from "./IntegrationsPage";
import IncidentDetailPage from "./IncidentDetailPage";
import IncidentsPage from "./IncidentsPage";
import Settings from "./Settings";
import { MockStoreProvider } from "../data/MockStoreContext";

const mockNavigate = jest.fn();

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
    useParams: () => ({ id: "INC-1042" }),
  }),
  { virtual: true }
);

describe("Incidents, IncidentDetail, Integrations, and Settings with hardcoded data", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("IntegrationsPage opens modal pop-up on click with input boxes, Grafana dropdown, and MCP exposure toggles", () => {
    render(
      <MockStoreProvider>
        <IntegrationsPage />
      </MockStoreProvider>
    );

    expect(screen.getByRole("button", { name: /Grafana MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /GitHub MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /LangSmith/i })).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();

    // Click Grafana MCP -> opens modal pop-up with input boxes
    fireEvent.click(screen.getByRole("button", { name: /Grafana MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure Grafana MCP/i })).toBeInTheDocument();
    const select = screen.getByLabelText("Observability Provider");
    expect(select).toHaveValue("grafana");
    expect(screen.getByDisplayValue("https://shopeasy.grafana.net")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));

    // Click Supabase MCP -> opens modal pop-up with input boxes and MCP tool toggles
    fireEvent.click(screen.getByRole("button", { name: /Supabase MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByDisplayValue("https://shopeasy-testbed.supabase.co")).toBeInTheDocument();
    expect(screen.getByText("get_connection_stats")).toBeInTheDocument();
    expect(screen.getByText("mutate_schema")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Blocked" })).toBeDisabled();
    const exposedButtons = screen.getAllByRole("button", { name: "Exposed" });
    fireEvent.click(exposedButtons[0]);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(screen.getByText("2/5 tools exposed")).toBeInTheDocument();

    // Click GitHub MCP -> opens modal pop-up with repositories & token inputs
    fireEvent.click(screen.getByRole("button", { name: /GitHub MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure GitHub MCP/i })).toBeInTheDocument();
    expect(
      screen.getByDisplayValue("shopeasy/checkout-service, shopeasy/payment-service, shopeasy/api-gateway")
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Close dialog" }));

    // Click LangSmith -> opens modal pop-up with project & workspace inputs
    fireEvent.click(screen.getByRole("button", { name: /LangSmith/i }));
    expect(screen.getByRole("dialog", { name: /Configure LangSmith/i })).toBeInTheDocument();
    expect(screen.getByDisplayValue("shopeasy-incident-lens")).toBeInTheDocument();
  });

  test("IncidentDetailPage shows error rate chart, timeline, investigations, PR, and resolve action", () => {
    render(
      <MockStoreProvider>
        <IncidentDetailPage />
      </MockStoreProvider>
    );

    expect(screen.getByText("Checkout failures")).toBeInTheDocument();
    expect(screen.getByText("Detected by")).toBeInTheDocument();
    expect(screen.getByText("Alert condition")).toBeInTheDocument();
    expect(screen.getByText("14.2%")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: /Incident error rate chart/i })).toBeInTheDocument();
    expect(screen.getByText(/Alert condition breached/i)).toBeInTheDocument();
    expect(screen.getByText(/PR #42/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Mark incident resolved/i }));
    expect(screen.getByRole("button", { name: /Reopen incident/i })).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Reinvestigate/i }));
    expect(mockNavigate).toHaveBeenCalled();
  });

  test("IncidentsPage shows summary metrics, pill filters, Grafana status, and AI usage", () => {
    render(
      <MockStoreProvider>
        <IncidentsPage />
      </MockStoreProvider>
    );

    expect(screen.getByText("Checkout failures")).toBeInTheDocument();
    expect(screen.getByText("Grafana connected")).toBeInTheDocument();
    expect(screen.getByText("AI usage this month")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Monitors$/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Resolved" }));
    expect(screen.queryByText("Checkout failures")).not.toBeInTheDocument();
  });

  test("Settings stays small with hardcoded ShopEasy values and enforced safety policies", () => {
    render(
      <MockStoreProvider>
        <Settings />
      </MockStoreProvider>
    );

    expect(screen.getByDisplayValue("ShopEasy")).toBeInTheDocument();
    expect(screen.getByDisplayValue("oncall@shopeasy.io")).toBeInTheDocument();
    expect(screen.getByLabelText("Provider")).toHaveValue("groq");
    expect(screen.getByLabelText("Model")).toHaveValue("llama-3.3-70b-versatile");
    expect(screen.getByLabelText("Groq API Key")).toHaveValue("gsk_shopeasy_demo_key");
    expect(screen.queryByText("Agent Preferences")).not.toBeInTheDocument();
    expect(screen.queryByText("Automatically create draft pull requests")).not.toBeInTheDocument();
    expect(screen.getByText("Agent Safety Policies")).toBeInTheDocument();
    expect(screen.getByText("1. Tool access control")).toBeInTheDocument();
    expect(screen.getByText("2. Prompt injection protection")).toBeInTheDocument();
    expect(screen.getByText("3. Sensitive data protection")).toBeInTheDocument();
    expect(screen.getByText("4. Execution limits")).toBeInTheDocument();
    expect(screen.getByText("5. Evidence grounding")).toBeInTheDocument();
    expect(screen.queryByText(/Unauthorized tools, database writes/i)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Details for 1\. Tool access control/i }));
    expect(screen.getByText(/Unauthorized tools, database writes/i)).toBeInTheDocument();
    expect(screen.getByText(/MCP allowlist, scoped credentials and argument validation/i)).toBeInTheDocument();
    expect(screen.getAllByText("Enforced").length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /Add Policy/i })).not.toBeInTheDocument();
  });
});
