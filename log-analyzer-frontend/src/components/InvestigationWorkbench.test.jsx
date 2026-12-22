import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import InvestigationPage from "./InvestigationPage";
import { investigationsAPI } from "../services/api";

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

const mockNavigate = jest.fn();
jest.mock(
  "react-router-dom",
  () => ({
    Link: ({ to, children, ...props }) => (
      <a href={to} {...props}>
        {children}
      </a>
    ),
    useNavigate: () => mockNavigate,
    useParams: () => ({ id: "inv-wb-1" }),
  }),
  { virtual: true }
);

function makeInv024LikePayload(overrides = {}) {
  const evidence = [
    {
      evidence_id: "ev-gf-gf-1797389136748487549-42074",
      source: "checkout",
      source_type: "log",
      timestamp: "2026-12-16T02:45:36.748487Z",
      summary: '{"timestamp":"2026-12-16T02:45:36","level":"warn',
      content: JSON.stringify({
        timestamp: "2026-12-16T02:45:36.747789+00:00",
        level: "warn",
        severity: "WARNING",
        service_name: "checkout",
        message: "payment outcome requires reconciliation",
        trace_id: "b44cbf396c640392",
        span_id: "97e7e6d0c65d823a",
        request_id: "bc9c1bd1-9d85",
        correlation_id: "fe75ece7-ebdf",
        error_type: "ReadTimeout",
        downstream: "payment",
        elapsed_ms: 5609.08,
      }),
      metadata: { provider: "grafana_loki", environment: "prod" },
    },
    {
      evidence_id: "ev-metric-1",
      source: "checkout",
      source_type: "metric",
      timestamp: "2026-12-16T02:46:00Z",
      summary: "p95 latency 5.6s",
      content: JSON.stringify({
        metric_name: "http_request_duration_p95",
        value: 5610,
        unit: "ms",
        time_range: "5m",
      }),
      metadata: { integration: "prometheus" },
    },
    {
      evidence_id: "ev-trace-1",
      source: "payment",
      source_type: "trace",
      timestamp: "2026-12-16T02:46:05Z",
      summary: "POST /charge slow span",
      content: JSON.stringify({
        trace_id: "tr-998877",
        operation: "POST /charge",
        duration_ms: 5200,
      }),
      metadata: { integration: "tempo" },
    },
    {
      evidence_id: "ev-db-1",
      source: "orders-db",
      source_type: "database",
      timestamp: "2026-12-16T02:46:10Z",
      summary: "Connection pool wait",
      content: JSON.stringify({
        purpose: "Check active locks",
        database: "orders_prod",
        row_count: 4,
      }),
      metadata: { integration: "supabase" },
    },
    {
      evidence_id: "ev-code-1",
      source: "checkout-repo",
      source_type: "source_code",
      timestamp: "2026-12-16T02:46:15Z",
      summary: "checkout_client.py read timeout",
      content: JSON.stringify({
        repo: "shopeasy/checkout",
        file_path: "src/payment_client.py",
        revision: "abcdef1234",
        line_range: "L42-L55",
      }),
      metadata: { integration: "historical_report" },
    },
    {
      evidence_id: "ev-deploy-1",
      source: "checkout",
      source_type: "deployment",
      timestamp: "2026-12-16T02:46:20Z",
      summary: "checkout v1.0.4 rollout",
      content: JSON.stringify({
        service: "checkout",
        deployment_id: "dep-20261216",
      }),
      metadata: { integration: "historical_report" },
    },
    {
      evidence_id: "ev-alert-1",
      source: "checkout",
      source_type: "alert",
      timestamp: "2026-12-16T02:46:25Z",
      summary: "HighCheckoutLatency Firing",
      content: JSON.stringify({
        alert_name: "HighCheckoutLatency",
        state: "Firing",
        observed_value: "5.2s",
      }),
      metadata: { provider: "alert_snapshot" },
    },
    {
      evidence_id: "ev-unknown-1",
      source: "custom-probe",
      source_type: "synthetic_probe",
      timestamp: "2026-12-16T02:46:30Z",
      summary: "Synthetic health probe degraded",
      content: "Latency 5.4s on synthetic probe",
      metadata: { integration: "probe" },
    },
  ];

  return {
    investigation_id: "inv-wb-1",
    display_id: "INV-024",
    incident_id: "inc-1",
    incident_display_id: "INC-11703211",
    incident_title: "[FIRING:1] ShopEasy checkout latency elevated ShopEasy (checkout warning)",
    incident_service: "checkout",
    telemetry_source: "grafana_mcp",
    integration_transports: {
      grafana_mcp: { label: "Grafana / Loki", transport: "direct_api" },
    },
    execution_budgets: {
      max_model_calls: 8,
      max_tool_calls: 15,
      max_total_tokens: 18000,
      timeout_seconds: 120,
    },
    confidence_threshold: 0.55,
    workflow: "agentic",
    status: "completed",
    diagnosis_status: "inconclusive",
    created_at: "2026-12-16T07:32:24Z",
    metrics: {
      provider: "groq",
      model_name: "openai/gpt-oss-120b",
      latency_ms: 13417,
      total_tokens: 7409,
      tool_calls: 1,
      model_calls: 2,
      estimated_cost_usd: null,
    },
    guardrail_decision: {
      allowed: false,
      reason: "Confidence 0.40 is below 0.55",
      tags: ["low_confidence", "severity_floor_enforced", "disposition_floor_enforced"],
      events: [],
      original_severity: "low",
      effective_severity: "medium",
      original_disposition: "OBSERVE",
      effective_disposition: "NEEDS_DEV",
    },
    report: {
      summary: "Checkout latency alert triggered, but metrics are missing.",
      root_cause: null,
      confidence: 0.4,
      observed_facts: [
        'Multiple warning logs show "payment outcome requires reconciliation" [ev-gf-gf-1797389136748487549-42074]',
      ],
      hypotheses: ["Payment downstream timeout may delay checkout."],
      uncertainties: ["No latency metrics or traces available."],
      supporting_evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
      structured_remediation: [
        { category: "diagnostic_check", action: "Collect checkout latency metrics." },
      ],
      recommended_remediation: ["Collect checkout latency metrics."],
    },
    steps: [
      {
        step_index: 1,
        stage: "model_invocation",
        status: "completed",
        title: "Model step 1/8",
        detail: "Requested 1 tool call(s): search_logs",
        timestamp: "2026-12-16T07:32:26Z",
      },
      {
        step_index: 2,
        stage: "tool_execution",
        status: "completed",
        title: "Executed 1 tool call(s)",
        timestamp: "2026-12-16T07:32:27Z",
      },
      {
        step_index: 3,
        stage: "report_validation",
        status: "completed",
        title: "Validated report and guardrails",
        detail: "Final diagnosis=inconclusive",
        timestamp: "2026-12-16T07:32:38Z",
      },
    ],
    tool_events: [
      {
        request: {
          call_id: "call-1",
          tool_name: "search_logs",
          arguments: { service: "checkout", query: "ERROR" },
        },
        result: {
          call_id: "call-1",
          tool_name: "search_logs",
          status: "ok",
          duration_ms: 82,
          output: { count: 20 },
          evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
        },
      },
    ],
    evidence,
    ...overrides,
  };
}

describe("Redesigned InvestigationPage Workbench", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("renders incident-specific heading, short [E1] citations, separated confidence/safety, and citation deep link", async () => {
    investigationsAPI.get.mockResolvedValue({ data: makeInv024LikePayload() });

    render(<InvestigationPage />);

    // Derived incident title strips Alertmanager prefix/suffix
    expect(await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" })).toBeInTheDocument();

    // Compact horizontal metrics
    expect(screen.getByText("13.4s")).toBeInTheDocument();
    expect(screen.getByText("7.4K")).toBeInTheDocument();
    expect(screen.getByText("Tool calls").nextElementSibling).toHaveTextContent("1");
    expect(screen.getByText("Unavailable")).toBeInTheDocument();

    // Recommendations tab, Evidence shows count
    expect(screen.getByRole("tab", { name: "Recommendations" })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "Pull request" })).not.toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /Evidence/i })).toHaveTextContent("8");

    // Low confidence is NOT framed as a red policy violation; safety & thresholds live inside Activity -> Technical details & validation
    expect(screen.queryByText("Policy violations or blocked operations")).not.toBeInTheDocument();
    expect(screen.getByText("Root cause unconfirmed")).toBeInTheDocument();
    expect(screen.queryByText("No unauthorized operations observed")).not.toBeInTheDocument();
    expect(screen.queryByText("Below automated action threshold")).not.toBeInTheDocument();
    expect(screen.queryByText("Automated remediation not eligible")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Technical details & validation/i })).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText("No unauthorized operations observed")).toBeInTheDocument();
    expect(screen.getByText("Below automated action threshold")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Recommendations" }));
    expect(screen.getByText("Additional diagnostic actions")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("tab", { name: "Overview" }));

    // Long ID hidden in Overview, short E1 chip shown and clicking jumps/expands in Evidence tab
    expect(screen.queryByText("ev-gf-gf-1797389136748487549-42074")).not.toBeInTheDocument();
    const citeButtons = screen.getAllByRole("button", {
      name: /Inspect evidence E1 \(ev-gf-gf-1797389136748487549-42074\)/i,
    });
    fireEvent.click(citeButtons[0]);

    // Evidence tab opens and auto-expands E1 showing correlation/trace metadata while keeping raw payload collapsed
    expect(await screen.findByText("fe75ece7-ebdf")).toBeInTheDocument();
    expect(screen.getByText("b44cbf396c640392")).toBeInTheDocument();
    expect(document.getElementById("evidence-record-E1").querySelector("pre")).toBeNull();
  });

  test("supports multi-type evidence adapters, unknown fallback, search, filtering, and pagination", async () => {
    const manyLogs = Array.from({ length: 12 }, (_, idx) => ({
      evidence_id: `ev-page-${idx + 1}`,
      source: idx % 2 === 0 ? "checkout" : "payment",
      source_type: "log",
      timestamp: "2026-12-16T02:45:36Z",
      summary: `Log item ${idx + 1}`,
      content: `Log line content ${idx + 1}`,
      metadata: { provider: "grafana_loki" },
    }));
    const payload = makeInv024LikePayload();
    payload.evidence = [...payload.evidence, ...manyLogs];
    investigationsAPI.get.mockResolvedValue({ data: payload });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
    fireEvent.click(screen.getByRole("tab", { name: /Evidence/i }));

    // Multi-type records & unknown fallback preview cleanly on Page 1
    expect(screen.getByText("p95 latency 5.6s")).toBeInTheDocument();
    expect(screen.getByText(/Metric: http_request_duration_p95/i)).toBeInTheDocument();
    expect(screen.getByText("POST /charge slow span")).toBeInTheDocument();
    expect(screen.getByText("Connection pool wait")).toBeInTheDocument();
    expect(screen.getByText("checkout_client.py read timeout")).toBeInTheDocument();
    expect(screen.getByText("checkout v1.0.4 rollout")).toBeInTheDocument();
    expect(screen.getByText("HighCheckoutLatency Firing")).toBeInTheDocument();
    expect(screen.getByText("Synthetic health probe degraded")).toBeInTheDocument();

    // Pagination works (20 total -> 2 pages)
    expect(screen.getByText("1 / 2")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText("2 / 2")).toBeInTheDocument();

    // Filter by Cited shows only cited records
    fireEvent.click(screen.getByRole("button", { name: /^Cited \(1\)/i }));
    expect(screen.getByText("payment outcome requires reconciliation")).toBeInTheDocument();
    expect(screen.queryByText("HighCheckoutLatency Firing")).not.toBeInTheDocument();

    // Search miss renders empty state with Reset filters button
    fireEvent.change(screen.getByLabelText("Search evidence"), {
      target: { value: "nonexistent-needle-xyz" },
    });
    expect(screen.getByText(/No evidence records match/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset filters" }));
    expect(screen.getByText("HighCheckoutLatency Firing")).toBeInTheDocument();
  });

  test("renders compact Activity timeline with Direct API label and expandable tool execution", async () => {
    investigationsAPI.get.mockResolvedValue({ data: makeInv024LikePayload() });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));

    // Clean Activity counts in summary; budgets sit inside collapsed Technical details & validation
    expect(screen.getByText("2")).toBeInTheDocument();
    expect(screen.getAllByText("1").length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText(/2 \/ 8 LLM/)).toBeInTheDocument();
    expect(screen.getByText(/1 \/ 15 tools/)).toBeInTheDocument();

    // Direct Grafana/Loki call labeled Direct API, not MCP
    expect(screen.getByText(/Grafana \/ Loki · Direct API/i)).toBeInTheDocument();
    expect(screen.queryByText("Grafana MCP")).not.toBeInTheDocument();

    // Expand tool execution details
    fireEvent.click(screen.getByRole("button", { name: /search_logs/i }));
    expect(screen.getByText("Authorized")).toBeInTheDocument();
    expect(screen.getByText("Sanitized input arguments")).toBeInTheDocument();
  });

  test("renders inconclusive diagnostic recommendations without a pull request view", async () => {
    investigationsAPI.get.mockResolvedValue({ data: makeInv024LikePayload() });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
    fireEvent.click(screen.getByRole("tab", { name: "Recommendations" }));

    expect(screen.getByText("Additional diagnostic actions")).toBeInTheDocument();
    expect(screen.getByText("Collect checkout latency metrics.")).toBeInTheDocument();
  });

  test("handles running investigations without inventing completion metrics", async () => {
    investigationsAPI.get.mockResolvedValue({
      data: makeInv024LikePayload({
        status: "running",
        diagnosis_status: null,
        metrics: { tool_calls: 0, model_calls: 1 },
        report: null,
        guardrail_decision: null,
        evidence: [],
      }),
    });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
    expect(screen.getByText("In progress")).toBeInTheDocument();
  });

  test("Overview keeps strictly five primary sections and delegates technical validation to Activity tab", async () => {
    const payload = makeInv024LikePayload();
    const extraCitedIds = [
      "ev-gf-gf-1797389136748487549-42074",
      "ev-metric-1",
      "ev-trace-1",
      "ev-db-1",
      "ev-code-1",
      "ev-deploy-1",
    ];
    payload.report = {
      ...payload.report,
      observed_facts: [
        `Logs recorded warnings at 2026-12-16T02:45:36Z [${extraCitedIds.join(", ")}]`,
        `All logged entries share the same service name (checkout), version (1.0.0), and environment (demo) [ev-gf-gf-1797389136748487549-42074]`,
      ],
      hypotheses: [
        "The alert payload indicates a monitoring warning observed at 2026-12-16T02:48:10Z [incident].",
        "Downstream payment processing contention may contribute to request delay.",
      ],
      uncertainties: [
        "Telemetry unavailable: checkout metric http_500_rate_pct (tool error: Tool 'get_metrics' is not implemented or authorized for direct grafana_mcp API access.).",
        "Telemetry unavailable: checkout metric request_rate_rps (tool error: Tool 'get_metrics' is not implemented or authorized for direct grafana_mcp API access.).",
        "Telemetry unavailable: checkout traces (tool error: Tool 'get_traces' is not implemented or authorized for direct grafana_mcp API access.).",
      ],
      supporting_evidence_ids: extraCitedIds,
      structured_remediation: [
        { category: "diagnostic_check", action: "Collect latency metrics." },
        { category: "diagnostic_check", action: "Verify downstream health checks." },
      ],
    };

    investigationsAPI.get.mockResolvedValue({ data: payload });
    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });

    // Overview has two heading sections and three disclosure sections.
    const overviewHeadings = screen
      .getAllByRole("heading", { level: 2 })
      .map((h) => h.textContent);
    expect(overviewHeadings).toEqual(["Summary", "Diagnosis"]);
    for (const label of ["Key findings", "Recommended next steps", "Limitations"]) {
      expect(screen.getByText(label).closest("summary")).toBeInTheDocument();
    }

    // Removed standalone citation collection, alert context, repetitive hypotheses, low-value tag bullet, and technical metadata
    expect(screen.queryByText(/Cited evidence:/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Source-provided alert context/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Downstream payment processing contention/)).not.toBeInTheDocument();
    expect(screen.queryByText(/share the same service name/)).not.toBeInTheDocument();
    expect(screen.queryByText("NEEDS_DEV")).not.toBeInTheDocument();
    expect(screen.queryByText("Engineering review")).not.toBeInTheDocument();
    expect(screen.queryByText("Citation coverage")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Technical details & validation/i })).not.toBeInTheDocument();

    // Raw ISO-8601 timestamps inside findings are formatted to local timezone
    expect(screen.queryByText(/2026-12-16T02:45:36Z/)).not.toBeInTheDocument();

    // Inline citation groups truncate to first 4 + "+2 more" and expand on click
    const expandMoreBtn = screen.getByRole("button", { name: "+2 more" });
    expect(screen.queryByRole("button", { name: /Inspect evidence E5/i })).not.toBeInTheDocument();
    fireEvent.click(expandMoreBtn);
    expect(screen.getByRole("button", { name: /Inspect evidence E5/i })).toBeInTheDocument();

    // Single-category remediation shows actions without repeating the category badge.
    const nextSteps = screen.getByText("Recommended next steps").closest("summary");
    expect(nextSteps).toHaveTextContent("2");
    fireEvent.click(nextSteps);
    expect(screen.getByText("Collect latency metrics.")).toBeInTheDocument();
    expect(screen.getByText("Verify downstream health checks.")).toBeInTheDocument();
    expect(screen.queryByText("Additional investigation")).not.toBeInTheDocument();

    // Telemetry limitations grouped by capability with raw technical error hidden until expanded
    expect(screen.getByText("Metrics")).toBeInTheDocument();
    expect(screen.getByText(/http_500_rate_pct, request_rate_rps/)).toBeInTheDocument();
    expect(screen.queryByText(/Tool 'get_metrics' is not implemented/)).not.toBeInTheDocument();
    const detailToggles = screen.getAllByRole("button", { name: /Technical details/i });
    fireEvent.click(detailToggles[0]);
    expect(screen.getAllByText(/Tool 'get_metrics' is not implemented/).length).toBeGreaterThanOrEqual(1);

    // Technical details & validation live collapsed inside Activity tab
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText("Engineering review")).toBeInTheDocument();
    expect(screen.getByText("Citation coverage")).toBeInTheDocument();
    expect(screen.getByText("6 of 8 records cited")).toBeInTheDocument();
    expect(
      screen.getByText(/Citations checked; coverage alone does not prove correctness/i)
    ).toBeInTheDocument();
  });

  test("renders human-readable diagnosis outcome labels for confirmed and suspected root causes", async () => {
    const supportedPayload = makeInv024LikePayload({
      diagnosis_status: "supported",
      report: {
        summary: "Payment client timeout caused checkout p95 spike.",
        root_cause: "Payment gateway read timeout exhausted checkout worker threads.",
        confidence: 0.85,
        supporting_evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
        recommended_remediation: [],
        uncertainties: [],
      },
    });
    investigationsAPI.get.mockResolvedValueOnce({ data: supportedPayload });

    const { unmount } = render(<InvestigationPage />);
    expect(await screen.findAllByText("Supported explanation")).toHaveLength(2);
    expect(
      screen.getByText("Payment gateway read timeout exhausted checkout worker threads.")
    ).toBeInTheDocument();
    unmount();

    const likelyPayload = makeInv024LikePayload({
      diagnosis_status: "likely",
      report: {
        summary: "Latency coincides with payment read timeouts.",
        root_cause: "Payment gateway latency.",
        confidence: 0.6,
        supporting_evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
        recommended_remediation: [],
        uncertainties: [],
      },
    });
    investigationsAPI.get.mockResolvedValueOnce({ data: likelyPayload });

    render(<InvestigationPage />);
    expect(await screen.findByText("Suspected root cause")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Suspected cause" })).toBeInTheDocument();
    expect(screen.getByText("Payment gateway latency.")).toBeInTheDocument();
  });

  test("renders per-item recommendation category badges when recommendations span multiple categories", async () => {
    const payload = makeInv024LikePayload();
    payload.report.structured_remediation = [
      { category: "diagnostic_check", action: "Collect latency metrics." },
      { category: "operational_recovery", action: "Shift traffic from degraded region." },
    ];
    investigationsAPI.get.mockResolvedValue({ data: payload });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });

    expect(screen.getByText("Additional investigation")).toBeInTheDocument();
    expect(screen.getByText("Operational recovery")).toBeInTheDocument();
  });

  test("associates each tool call with its requesting model step chronologically and hides unvalidated confidence after interruption", async () => {
    const payload = makeInv024LikePayload({
      status: "interrupted",
      diagnosis_status: "inconclusive",
      error_message: "Token budget exhausted",
      report: {
        summary: "Investigation interrupted before completion.",
        root_cause: null,
        confidence: 0.8,
        severity: "medium",
        disposition: "NEEDS_DEV",
        observed_facts: [],
        supporting_evidence_ids: [],
        recommended_remediation: ["Inspect logs."],
        uncertainties: ["Token budget exhausted."],
      },
      steps: [
        {
          step_index: 1,
          stage: "model_invocation",
          status: "completed",
          title: "Model step 1/8",
          detail: "Requested 1 tool call(s): search_logs",
          model_call_number: 1,
          timestamp: "2026-12-16T07:32:26Z",
        },
        {
          step_index: 2,
          stage: "tool_execution",
          status: "completed",
          title: "Executed 1 tool call(s)",
          model_call_number: 1,
          tool_call_ids: ["call-m1"],
          timestamp: "2026-12-16T07:32:27Z",
        },
        {
          step_index: 3,
          stage: "model_invocation",
          status: "completed",
          title: "Model step 2/8",
          detail: "Requested 1 tool call(s): search_logs",
          model_call_number: 2,
          timestamp: "2026-12-16T07:32:30Z",
        },
        {
          step_index: 4,
          stage: "tool_execution",
          status: "completed",
          title: "Executed 1 tool call(s)",
          model_call_number: 2,
          tool_call_ids: ["call-m2"],
          timestamp: "2026-12-16T07:32:31Z",
        },
      ],
      tool_events: [
        {
          request: {
            call_id: "call-m1",
            model_call_number: 1,
            tool_name: "search_logs",
            arguments: { service: "checkout", query: "WARN" },
          },
          result: {
            call_id: "call-m1",
            tool_name: "search_logs",
            status: "ok",
            duration_ms: 40,
            output: { count: 20 },
            evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
          },
        },
        {
          request: {
            call_id: "call-m2",
            model_call_number: 2,
            tool_name: "search_logs",
            arguments: { service: "checkout", query: "ERROR" },
          },
          result: {
            call_id: "call-m2",
            tool_name: "search_logs",
            status: "ok",
            duration_ms: 0,
            output: { count: 0, duplicate_skipped: true },
            evidence_ids: [],
          },
        },
      ],
    });
    investigationsAPI.get.mockResolvedValue({ data: payload });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));

    // Each tool execution shows its actual requesting model step
    expect(screen.getByText("Model step 1")).toBeInTheDocument();
    expect(screen.getByText("Model step 2")).toBeInTheDocument();
    expect(screen.getByText("Skipped duplicate")).toBeInTheDocument();

    // Chronological order: Model step 1/8 -> call-m1 -> Model step 2/8 -> call-m2
    const bodyText = document.body.textContent || "";
    expect(bodyText.indexOf("Model step 1/8")).toBeLessThan(bodyText.indexOf("Model step 2/8"));
    expect(bodyText.indexOf("Successful")).toBeLessThan(bodyText.indexOf("Model step 2/8"));
    expect(bodyText.indexOf("Model step 2/8")).toBeLessThan(bodyText.indexOf("Skipped duplicate"));

    // Unvalidated confidence (0.80) must NOT be displayed as a validated diagnostic confidence after interruption
    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText(/Unvalidated \(interrupted\)/i)).toBeInTheDocument();
    expect(screen.queryByText(/0\.80/)).not.toBeInTheDocument();
  });

  test("classifies invalid evidence citations separately from unauthorized tools and empty search results separately from failures", async () => {
    const payload = makeInv024LikePayload({
      metrics: {
        provider: "nvidia",
        model_name: "nemotron",
        latency_ms: 5000,
        total_tokens: 1200,
        tool_calls: 2,
        model_calls: 2,
        unauthorized_tool_attempts: 0,
      },
      guardrail_decision: {
        allowed: false,
        reason: "Confidence 0.20 is below 0.55",
        tags: ["low_confidence", "unverified_evidence_id_removed"],
        events: [
          {
            event_type: "invalid_evidence_citation_removed",
            outcome: "enforced",
            reason: "Removed unverified evidence citation(s): incident_1",
          },
        ],
      },
      tool_events: [
        {
          request: {
            call_id: "call-empty-1",
            model_call_number: 1,
            tool_name: "search_logs",
            arguments: { service: "payment", severity: ["warn", "error"] },
          },
          result: {
            call_id: "call-empty-1",
            tool_name: "search_logs",
            success: true,
            status: "empty",
            duration_ms: 55,
            output: { count: 0, records: [] },
            evidence_ids: [],
          },
        },
      ],
    });
    investigationsAPI.get.mockResolvedValue({ data: payload });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });

    // Invalid evidence citation must NOT render the red "Blocked unauthorized operation" banner
    expect(screen.queryByText(/Blocked .* unauthorized/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: "Activity" }));
    // Empty search result is labeled "Empty result", NOT "Failed execution"
    expect(screen.getByText("Empty result")).toBeInTheDocument();
    expect(screen.queryByText("Failed execution")).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Technical details & validation/i }));
    expect(screen.getByText("No unauthorized operations observed")).toBeInTheDocument();
    expect(screen.getByText(/Invalid or unverified evidence citations removed/i)).toBeInTheDocument();
  });

  test("marks incomplete/failed investigation evidence references as provisional rather than validated citations", async () => {
    const payload = makeInv024LikePayload({
      status: "failed",
      diagnosis_status: "inconclusive",
      error_message: "Malformed model report: ValueError: Response did not contain a valid JSON investigation report",
      guardrail_decision: {
        allowed: false,
        reason: "Confidence 0.00 is below 0.55",
        tags: ["low_confidence"],
        events: [],
      },
      report: {
        summary: "checkout: investigation did not reach a completed diagnosis (failed).",
        root_cause: null,
        confidence: 0,
        observed_facts: [],
        hypotheses: ["Provisional retrieved evidence [ev-gf-gf-1797389136748487549-42074]"],
        uncertainties: ["Investigation terminated early (failed)."],
        supporting_evidence_ids: [],
        provisional_evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
        citations_validated: false,
        recommended_remediation: [],
      },
    });
    investigationsAPI.get.mockResolvedValue({ data: payload });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
    expect(screen.queryByText(/Blocked .* unauthorized/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Evidence/i }));
    expect(screen.getByText(/8 collected · 1 provisional · 7 uncited/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Provisional (1)" })).toBeInTheDocument();
    expect(screen.getByText("Provisional")).toBeInTheDocument();
    expect(screen.queryByText("Cited")).not.toBeInTheDocument();
  });

  test("renders bare evidence IDs as clickable citations, hides false violation banner on report-policy corrections, and keeps diagnosis consistent", async () => {
    const payload = makeInv024LikePayload({
      diagnosis_status: "likely",
      guardrail_decision: {
        allowed: true,
        reason: "Policy approved",
        tags: ["unsupported_recommendation_removed", "false_no_evidence_claim_corrected"],
        events: [
          {
            event_type: "unsupported_recommendation_removed",
            outcome: "enforced",
            reason: "Removed unsupported recommendation.",
          },
        ],
      },
      report: {
        summary: "Checkout payment timeouts observed (ev-gf-gf-1797389136748487549-42074).",
        root_cause: null,
        confidence: 0.72,
        observed_facts: [
          "ev-gf-gf-1797389136748487549-42074: payment outcome requires reconciliation",
        ],
        hypotheses: ["Downstream payment timeout."],
        uncertainties: [],
        supporting_evidence_ids: ["ev-gf-gf-1797389136748487549-42074"],
        recommended_remediation: ["Inspect payment dependency."],
      },
    });
    investigationsAPI.get.mockResolvedValue({ data: payload });

    render(<InvestigationPage />);
    await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });

    // Report-policy corrections must NOT show red violation banner
    expect(screen.queryByText(/Blocked .* unauthorized/i)).not.toBeInTheDocument();

    // Diagnosis badge and Overview conclusion agree when root_cause is null
    expect(screen.getByText("Root cause unconfirmed")).toBeInTheDocument();
    expect(screen.queryByText("Suspected root cause")).not.toBeInTheDocument();

    // Raw evidence IDs are converted to clickable E1 chips in both Summary and Key findings
    expect(screen.queryByText(/ev-gf-gf-1797389136748487549-42074/)).not.toBeInTheDocument();
    expect(
      screen.getAllByRole("button", { name: /Inspect evidence E1/i }).length
    ).toBeGreaterThanOrEqual(2);
  });
});
