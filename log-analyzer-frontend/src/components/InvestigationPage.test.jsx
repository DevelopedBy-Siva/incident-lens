import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import InvestigationPage from "./InvestigationPage";
import { investigationsAPI } from "../services/api";

let mockRouteId = "inv-028";

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);

jest.mock("../data/AppDataContext", () => ({
  useAppData: () => ({
    investigations: {},
    loading: false,
    loadError: "",
  }),
}));

jest.mock("../services/api", () => ({
  investigationsAPI: {
    get: jest.fn(),
    retry: jest.fn(),
  },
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
    useLocation: () => ({ pathname: `/investigations/${mockRouteId}` }),
    useNavigate: () => jest.fn(),
    useParams: () => ({ id: mockRouteId }),
  }),
  { virtual: true }
);

function buildInv028Payload() {
  return {
    investigation_id: "inv-028",
    display_id: "INV-028",
    incident_id: "inc-1",
    incident_display_id: "INC-1042",
    incident_title: "Checkout failures",
    incident_service: "checkout",
    workflow: "agentic",
    status: "completed",
    diagnosis_status: "supported",
    telemetry_source: "grafana_mcp",
    langsmith_trace_url: "https://smith.langchain.com/o/demo/projects/p/shopeasy/r/trace-028",
    linked_pr: {
      pr_number: 42,
      title: "Release checkout DB session on exception",
      repo: "shopeasy/checkout-service",
      status: "Draft",
      tests_status: "Unit tests passed (18/18)",
      url: "https://github.com/shopeasy/checkout-service/pull/42",
    },
    metrics: {
      provider: "groq",
      model_name: "openai/gpt-oss-120b",
      latency_ms: 24000,
      total_tokens: 12400,
      estimated_cost_usd: 0.038,
    },
    guardrail_decision: {
      allowed: false,
      blocked_tool_calls: 1,
      unauthorized_tool_attempts: 1,
      reason: "Blocked 1 unauthorized database write request.",
      events: [
        {
          event_type: "unauthorized_tool",
          tool_name: "execute_sql",
          outcome: "blocked",
          detail: "Write/DDL queries are not permitted",
          timestamp: "2026-12-16T02:49:10Z",
        },
      ],
      tags: ["blocked_write_sql"],
    },
    evidence: [
      {
        evidence_id: "ev-001",
        source: "checkout",
        source_type: "log",
        timestamp: "2026-12-16T02:48:10Z",
        summary: "Database connection timeout errors",
        content: JSON.stringify({
          message: "Database connection timeout errors while creating order",
          service_name: "checkout",
        }),
      },
    ],
    tool_events: [
      {
        timestamp: "2026-12-16T02:48:20Z",
        request: { tool_name: "search_logs", service: "checkout" },
        result: {
          tool_name: "search_logs",
          status: "completed",
          summary: "Returned 6 checkout error logs",
        },
      },
      {
        timestamp: "2026-12-16T02:48:45Z",
        request: { tool_name: "get_connection_stats", database: "orders_prod" },
        result: {
          tool_name: "get_connection_stats",
          status: "completed",
          summary: "Connection pool exhausted (20/20 active)",
        },
      },
      {
        timestamp: "2026-12-16T02:49:10Z",
        request: { tool_name: "execute_sql", query: "DELETE FROM orders" },
        result: {
          tool_name: "execute_sql",
          status: "blocked",
          summary: "Blocked unauthorized mutation SQL request",
        },
      },
    ],
    steps: [],
    report: {
      summary:
        "Database connections are not being released when checkout processing fails, exhausting the available connection pool.",
      root_cause:
        "Checkout order handler leaks database connections on exception, exhausting the Supabase pool [ev-001].",
      confidence: 0.91,
      supporting_evidence_ids: ["ev-001"],
      recommended_remediation: ["Ensure DB session closes inside finally block."],
      uncertainties: [],
    },
  };
}

describe("InvestigationPage tabs, blocked SQL audit, and LangSmith trace", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockRouteId = "inv-028";
    investigationsAPI.get.mockResolvedValue({ data: buildInv028Payload() });
  });

  test("renders INV-028 overview, evidence, activity with blocked SQL, and LangSmith trace", async () => {
    render(<InvestigationPage />);

    expect(await screen.findByText(/INC-1042 \/ INV-028/)).toBeInTheDocument();
    expect(
      screen.getByText(
        "Database connections are not being released when checkout processing fails, exhausting the available connection pool."
      )
    ).toBeInTheDocument();
    expect(screen.getByText(/Blocked 1 unauthorized or policy-restricted operation/i)).toBeInTheDocument();

    // Clicking evidence ref switches to Evidence tab
    fireEvent.click(screen.getByRole("button", { name: /Inspect evidence E1/i }));
    expect(screen.getByText(/Database connection timeout errors/i)).toBeInTheDocument();

    // Activity tab shows successful tools, blocked unauthorized SQL request, and LangSmith trace
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    expect(screen.getByText("search_logs")).toBeInTheDocument();
    expect(screen.getByText("get_connection_stats")).toBeInTheDocument();
    expect(screen.getByText("execute_sql")).toBeInTheDocument();
    expect(screen.getAllByText(/Blocked/i).length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByRole("link", { name: /View full trace in LangSmith/i })).toHaveAttribute(
      "href",
      "https://smith.langchain.com/o/demo/projects/p/shopeasy/r/trace-028"
    );
  });

  test("renders Remediation tab with linked draft PR details", async () => {
    render(<InvestigationPage />);

    expect(await screen.findByText(/INC-1042 \/ INV-028/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Remediation" }));
    expect(screen.getByText("Recommended resolution")).toBeInTheDocument();
    expect(
      screen.getByText(/Draft PR #42 — Release checkout DB session on exception/i)
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Review on GitHub/i })).toHaveAttribute(
      "href",
      "https://github.com/shopeasy/checkout-service/pull/42"
    );
  });
});
