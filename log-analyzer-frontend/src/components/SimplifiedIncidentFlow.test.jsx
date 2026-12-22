import React from "react";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import IncidentsPage from "./IncidentsPage";
import IncidentDetailPage from "./IncidentDetailPage";
import InvestigationPage from "./InvestigationPage";
import { incidentsAPI, investigationsAPI } from "../services/api";

const mockNavigate = jest.fn();
const mockTriggerInvestigation = jest.fn();
let mockContextData = {};

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);

jest.mock("../data/AppDataContext", () => ({
  useAppData: () => mockContextData,
}));

jest.mock("../services/api", () => ({
  incidentsAPI: { get: jest.fn() },
  investigationsAPI: { get: jest.fn(), retry: jest.fn() },
}));

jest.mock(
  "react-router-dom",
  () => ({
    Link: ({ to, children, ...props }) => (
      <a href={to} {...props}>
        {children}
      </a>
    ),
    useNavigate: () => mockNavigate,
    useParams: () => ({ id: "inc-1" }),
  }),
  { virtual: true }
);

describe("Simplified IncidentLens UI flow", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockContextData = {
      incidents: [
        {
          id: "inc-1",
          display_id: "INC-11703211",
          title: "ShopEasy checkout latency elevated",
          source: "checkout",
          priority: "P2",
          status: "open",
          first_seen: "2026-12-16T02:48:10Z",
        },
      ],
      investigations: {},
      loading: false,
      loadError: "",
      refresh: jest.fn(),
      updateIncidentStatus: jest.fn(),
      triggerInvestigation: mockTriggerInvestigation,
      settings: {},
    };
  });

  test("IncidentsPage shows incident IDs with essential fields and no dashboard stats cards", () => {
    render(<IncidentsPage />);

    expect(screen.getByText("ShopEasy checkout latency elevated")).toBeInTheDocument();
    const incidentRow = screen.getByRole("link", {
      name: "Open ShopEasy checkout latency elevated",
    });
    expect(incidentRow).toBeInTheDocument();
    expect(screen.getByText("checkout")).toBeInTheDocument();
    expect(within(incidentRow).getByText("High")).toBeInTheDocument();
    expect(screen.getByText("open")).toBeInTheDocument();

    expect(screen.getByText("INC-11703211")).toBeInTheDocument();
    expect(within(incidentRow).queryByText("Critical")).not.toBeInTheDocument();

    fireEvent.click(incidentRow);
    expect(mockNavigate).toHaveBeenCalledWith("/incidents/inc-1");
  });

  test("IncidentDetailPage caps recent investigations, formats workflow names, and runs prominent Investigate", async () => {
    mockTriggerInvestigation.mockResolvedValue("inv-new-99");
    incidentsAPI.get.mockResolvedValue({
      data: {
        id: "inc-1",
        display_id: "INC-11703211",
        title: "ShopEasy checkout latency elevated",
        source: "checkout",
        priority: "P3",
        status: "open",
        first_seen: "2026-12-16T02:48:10Z",
        detection_rule: "Checkout p95 exceeds 5.5 seconds",
        latest_metric: { name: "p95", unit: "seconds", value: 8.1, comparator: ">", threshold: 5.5 },
        alert_timeline: [],
        investigations: [
          { investigation_id: "inv-7", display_id: "INV-007", workflow: "agentic", status: "completed", latency_ms: 12000 },
          { investigation_id: "inv-6", display_id: "INV-006", workflow: "single_call_llm", status: "completed", latency_ms: 6200 },
          { investigation_id: "inv-5", display_id: "INV-005", workflow: "deterministic", status: "completed", latency_ms: 1800 },
          { investigation_id: "inv-4", display_id: "INV-004", workflow: "agentic", status: "failed", latency_ms: 900, error_message: "Hidden error" },
          { investigation_id: "inv-3", display_id: "INV-003", workflow: "agentic", status: "completed", latency_ms: 11000 },
          { investigation_id: "inv-2", display_id: "INV-002", workflow: "deterministic", status: "completed", latency_ms: 1400 },
          { investigation_id: "inv-1", display_id: "INV-001", workflow: "single_call_llm", status: "completed", latency_ms: 5100 },
        ],
      },
    });

    render(<IncidentDetailPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });

    // Recent 5 shown; older 2 collapsed until requested
    expect(screen.getByText("INV-007")).toBeInTheDocument();
    expect(screen.getByText("INV-003")).toBeInTheDocument();
    expect(screen.queryByText("INV-002")).not.toBeInTheDocument();
    expect(screen.queryByText("Hidden error")).not.toBeInTheDocument();

    // Human-readable workflow names in rows
    expect(screen.getAllByRole("cell", { name: "Agentic" }).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByRole("cell", { name: "Single-call LLM" }).length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByRole("cell", { name: "Deterministic" }).length).toBeGreaterThanOrEqual(1);

    fireEvent.click(screen.getByRole("button", { name: /Show older runs \(2\)/i }));
    expect(screen.getByText("INV-002")).toBeInTheDocument();
    expect(screen.getByText("INV-001")).toBeInTheDocument();

    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-new-99",
        status: "completed",
      },
    });

    // Agentic is the default workflow; the approach selector is hidden.
    expect(screen.queryByLabelText("Investigation approach")).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Investigate" }));
    await waitFor(() =>
      expect(mockTriggerInvestigation).toHaveBeenCalledWith("inc-1", "agentic")
    );
    const viewButton = await screen.findByRole("button", { name: /View results/i });
    fireEvent.click(viewButton);
    expect(mockNavigate).toHaveBeenCalledWith("/investigations/inv-new-99");
  });

  test("InvestigationPage keeps model, budgets, and token breakdowns inside collapsed Technical Details & Validation", async () => {
    investigationsAPI.get.mockResolvedValue({
      data: {
        investigation_id: "inv-secret-internal-id",
        display_id: "INV-024",
        incident_id: "inc-1",
        incident_display_id: "INC-1",
        incident_title: "Checkout latency elevated",
        incident_service: "checkout",
        workflow: "agentic",
        status: "completed",
        diagnosis_status: "inconclusive",
        execution_budgets: { max_model_calls: 8, max_tool_calls: 15 },
        metrics: {
          provider: "groq",
          model_name: "openai/gpt-oss-120b",
          latency_ms: 13400,
          total_tokens: 7400,
          input_tokens: 6100,
          output_tokens: 1300,
          model_calls: 2,
          tool_calls: 1,
        },
        guardrail_decision: { allowed: false, events: [], tags: ["low_confidence"] },
        report: {
          summary: "Available evidence is insufficient to establish the root cause.",
          supporting_evidence_ids: [],
          recommended_remediation: ["Inspect downstream latency metrics."],
          uncertainties: [],
        },
        steps: [],
        tool_events: [],
        evidence: [],
      },
    });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "Checkout latency elevated" });

    // Hidden on Overview and inside Activity -> Technical details & validation by default
    expect(screen.queryByText(/openai\/gpt-oss-120b/)).not.toBeInTheDocument();
    expect(screen.queryByText(/6100 in \/ 1300 out/)).not.toBeInTheDocument();
    expect(screen.queryByText("inv-secret-internal-id")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Technical details & validation/i })).not.toBeInTheDocument();

    // Revealed on switching to Activity and expanding Technical details & validation
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText(/groq \/ openai\/gpt-oss-120b/)).toBeInTheDocument();
    expect(screen.getByText(/6100 in \/ 1300 out/)).toBeInTheDocument();
    expect(screen.getByText("inv-secret-internal-id")).toBeInTheDocument();

    // Recommendations tab shows Additional diagnostic actions for unconfirmed root cause
    fireEvent.click(screen.getByRole("tab", { name: "Recommendations" }));
    expect(screen.getByText("Additional diagnostic actions")).toBeInTheDocument();
  });
});
