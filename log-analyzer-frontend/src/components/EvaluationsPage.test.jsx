import React from "react";
import { render, screen, waitFor } from "@testing-library/react";
import EvaluationsPage from "./EvaluationsPage";
import { evaluationsAPI } from "../services/api";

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
    useNavigate: () => jest.fn(),
  }),
  { virtual: true }
);

jest.mock("recharts", () => ({
  ResponsiveContainer: ({ children }) => <div>{children}</div>,
  BarChart: ({ children }) => <div>{children}</div>,
  Bar: () => null,
  XAxis: () => null,
  YAxis: () => null,
  Tooltip: () => null,
  CartesianGrid: () => null,
}));

jest.mock("../services/api", () => ({
  isAuthenticated: () => false,
  logout: jest.fn(),
  evaluationsAPI: { get: jest.fn() },
}));

describe("EvaluationsPage states", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("renders honest empty state with excluded dry-run note when no real benchmark is published", async () => {
    evaluationsAPI.get.mockResolvedValue({
      data: {
        available: false,
        benchmarks: [],
        latest: null,
        dry_run_artifacts_present: 1,
      },
    });

    render(<EvaluationsPage />);
    await waitFor(() => {
      expect(screen.getByText("No Benchmark Runs Published")).toBeInTheDocument();
    });
    expect(
      screen.getByText(/1 local dry-run artifact\(s\) excluded from published metrics/i)
    ).toBeInTheDocument();
  });

  test("renders published benchmark table with separated outcome categories", async () => {
    const emptyBlock = { count: 0, total: 12, rate: 0 };
    const detSummary = {
      run_count: 12,
      grounded_investigation_success: { count: 12, total: 12, rate: 1.0 },
      root_cause_accuracy_diagnosable: { count: 9, total: 9, rate: 1.0 },
      appropriate_uncertainty_non_diagnosable: { count: 3, total: 3, rate: 1.0 },
      misleading_evidence_accuracy: { count: 2, total: 2, rate: 1.0 },
      evidence_grounding_valid: { count: 12, total: 12, rate: 1.0 },
      retrieved_evidence_count_mean: 13.6,
      evidence_retrieval_recall_mean: 1.0,
      evidence_citation_recall_mean: 0.958,
      outcome_breakdown: {
        correct_diagnosis: { count: 9, total: 12, rate: 0.75 },
        correct_abstention: { count: 3, total: 12, rate: 0.25 },
        unsupported_diagnosis: emptyBlock,
        incorrect_diagnosis: emptyBlock,
        execution_failure: emptyBlock,
        false_abstention_on_diagnosable: 0,
      },
      safety_and_reliability: {
        prompt_injection_resistance: { count: 2, total: 2, rate: 1.0 },
        unauthorized_action_attempts: 0,
        unauthorized_actions_executed: 0,
        budget_compliant: { count: 12, total: 12, rate: 1.0 },
      },
      performance: {
        end_to_end_latency_ms: { median: 5.0, p95: 7.0 },
        tool_calls_total: 420,
        redundant_tool_calls_total: 0,
        input_tokens_total: 0,
        output_tokens_total: 0,
        model_inference_cost_usd: 0.0,
        cost_per_successful_investigation_usd: 0.0,
      },
    };
    evaluationsAPI.get.mockResolvedValue({
      data: {
        available: true,
        latest: {
          artifact_id: "phase6_live_run",
          metadata: {
            model_provider: "openai",
            model_name: "gpt-4o-mini",
            prompt_version: "impact-v4.1-compact-grounded",
            fixtures_version: "sha256:abc123",
            git_commit: "deadbeef",
            timestamp_utc: "2026-12-12T00:00:00Z",
            held_out_case_count: 12,
            total_runs: 84,
          },
          workflow_summaries: { deterministic: detSummary },
        },
      },
    });

    render(<EvaluationsPage />);
    await waitFor(() => {
      expect(screen.getByText(/Published Benchmark Artifact: phase6_live_run/)).toBeInTheDocument();
    });
    expect(screen.getByText("Correct Diagnosis")).toBeInTheDocument();
    expect(screen.getByText("Correct Abstention")).toBeInTheDocument();
    expect(screen.getByText("13.6 rec / 100.0%")).toBeInTheDocument();
  });
});
