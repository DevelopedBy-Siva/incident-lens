import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import Navbar from "./Navbar";
import { evaluationsAPI } from "../services/api";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from "recharts";
import { AlertTriangle, BarChart3, FlaskConical, Info } from "lucide-react";

const WORKFLOW_ORDER = ["deterministic", "single_call_llm", "agentic"];
const WORKFLOW_LABELS = {
  deterministic: "Deterministic",
  single_call_llm: "Single-Call LLM",
  agentic: "Agentic",
};

function fmtRatio(block) {
  if (!block) return "n/a";
  const pct = ((block.rate || 0) * 100).toFixed(1);
  return `${block.count}/${block.total} (${pct}%)`;
}

function EvaluationsPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    evaluationsAPI
      .get()
      .then((res) => {
        if (!active) return;
        setData(res.data);
      })
      .catch((err) => {
        if (!active) return;
        setError(err.response?.data?.detail || "Failed to load evaluation results.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const latest = data?.latest;
  const summaries = latest?.workflow_summaries || {};
  const meta = latest?.metadata || {};

  const chartData = WORKFLOW_ORDER.filter((wf) => summaries[wf]).map((wf) => ({
    workflow: WORKFLOW_LABELS[wf] || wf,
    successRate: Number(((summaries[wf].grounded_investigation_success?.rate || 0) * 100).toFixed(1)),
    diagnosisAccuracy: Number(
      ((summaries[wf].root_cause_accuracy_diagnosable?.rate || 0) * 100).toFixed(1)
    ),
    uncertaintyHandling: Number(
      ((summaries[wf].appropriate_uncertainty_non_diagnosable?.rate || 0) * 100).toFixed(1)
    ),
  }));

  return (
    <div className="min-h-screen bg-google-bg text-google-text">
      <Navbar />

      <main className="max-w-[96rem] mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-google-muted">
              Reliability Benchmarks
            </p>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight mt-1">
              Investigation Benchmarks
            </h1>
            <p className="text-sm text-google-muted mt-1 max-w-2xl">
              Compare accuracy, evidence grounding, guardrail compliance, latency, and inference cost
              across Deterministic, Single-Call LLM, and Agentic investigation engines.
            </p>
          </div>
          <Link
            to="/scenarios"
            className="inline-flex items-center gap-2 rounded-lg border border-google-border bg-google-surface px-4 py-2 text-sm font-medium text-google-text hover:bg-google-hover"
          >
            <FlaskConical size={15} />
            <span>Open Incident Workbench</span>
          </Link>
        </div>

        {error && (
          <div className="rounded-xl border border-google-red/30 bg-red-500/10 px-4 py-3 text-sm text-google-red flex items-center gap-2">
            <AlertTriangle size={16} />
            <span>{error}</span>
          </div>
        )}

        {loading ? (
          <div className="rounded-2xl border border-google-border bg-google-surface p-10 text-center text-sm text-google-muted">
            Loading published benchmark results...
          </div>
        ) : !data?.available || !latest ? (
          <section className="rounded-2xl border border-google-border bg-google-surface p-10 text-center space-y-4">
            <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-google-subtle border border-google-border text-google-muted">
              <BarChart3 size={22} />
            </div>
            <div className="space-y-1 max-w-lg mx-auto">
              <h2 className="text-lg font-semibold">No Benchmark Runs Published</h2>
              <p className="text-sm text-google-muted">
                No hosted-model benchmark artifacts were found in{" "}
                <span className="font-mono">evals/results/</span>. Run the evaluation suite
                with configured model credentials to publish metrics.
                {data?.dry_run_artifacts_present > 0 && (
                  <span className="block mt-1">
                    ({data.dry_run_artifacts_present} local dry-run artifact(s) excluded from
                    published metrics.)
                  </span>
                )}
              </p>
            </div>
            <div className="mx-auto max-w-xl rounded-xl border border-google-border bg-google-subtle px-4 py-3 text-left font-mono text-xs text-google-text overflow-x-auto">
              python scripts/run_phase6_eval.py --real --confirm-paid-run --publish-langsmith
            </div>
          </section>
        ) : (
          <>
            {/* Benchmark metadata */}
            <section className="rounded-2xl border border-google-border bg-google-surface p-5 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-semibold flex items-center gap-2">
                  <Info size={16} />
                  <span>Published Benchmark Artifact: {latest.artifact_id}</span>
                </h2>
                <span className="rounded-full bg-green-500/15 border border-google-green/30 px-3 py-0.5 text-xs font-medium text-google-green">
                  Published Real-Model Benchmark
                </span>
              </div>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs text-google-muted">
                <div>
                  <span className="font-medium text-google-text">Model:</span>{" "}
                  <span className="font-mono">
                    {meta.model_provider}/{meta.model_name}
                  </span>
                </div>
                <div>
                  <span className="font-medium text-google-text">Prompt Version:</span>{" "}
                  <span className="font-mono">{meta.prompt_version}</span>
                </div>
                <div>
                  <span className="font-medium text-google-text">Dataset Version:</span>{" "}
                  <span className="font-mono">{meta.fixtures_version}</span>
                </div>
                <div>
                  <span className="font-medium text-google-text">Git Commit:</span>{" "}
                  <span className="font-mono">{meta.git_commit}</span>
                </div>
                <div>
                  <span className="font-medium text-google-text">Timestamp:</span>{" "}
                  {meta.timestamp_utc}
                </div>
                <div>
                  <span className="font-medium text-google-text">Evaluation Cases:</span>{" "}
                  {meta.held_out_case_count}
                </div>
                <div>
                  <span className="font-medium text-google-text">Total Runs:</span>{" "}
                  {meta.total_runs}
                </div>
              </div>
            </section>

            {/* Chart */}
            <section className="rounded-2xl border border-google-border bg-google-surface p-5 space-y-3">
              <h2 className="text-sm font-semibold">
                Quality Comparison (% across evaluation runs)
              </h2>
              <div className="h-64 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#dedee3" />
                    <XAxis dataKey="workflow" tick={{ fontSize: 12 }} />
                    <YAxis domain={[0, 100]} tick={{ fontSize: 12 }} />
                    <Tooltip />
                    <Bar dataKey="successRate" name="Grounded Success %" fill="#17171b" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="diagnosisAccuracy" name="Root-Cause Accuracy %" fill="#217a50" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="uncertaintyHandling" name="Uncertainty Handling %" fill="#747782" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </section>

            {/* Detailed comparison table */}
            <section className="rounded-2xl border border-google-border bg-google-surface p-5 overflow-x-auto">
              <h2 className="text-sm font-semibold mb-3">
                Metrics Comparison (Raw Counts & Percentages)
              </h2>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-google-border text-google-muted">
                  <tr>
                    <th className="py-2 pr-4 font-medium">Metric</th>
                    {WORKFLOW_ORDER.map((wf) => (
                      <th key={wf} className="py-2 pr-4 font-medium">
                        {WORKFLOW_LABELS[wf]}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="divide-y divide-google-border">
                  {[
                    ["Runs", (s) => String(s.run_count)],
                    [
                      "Grounded Investigation Success",
                      (s) => fmtRatio(s.grounded_investigation_success),
                    ],
                    [
                      "Root-Cause Accuracy (Diagnosable)",
                      (s) => fmtRatio(s.root_cause_accuracy_diagnosable),
                    ],
                    [
                      "Appropriate Uncertainty (Non-Diagnosable)",
                      (s) => fmtRatio(s.appropriate_uncertainty_non_diagnosable),
                    ],
                    [
                      "Misleading Evidence Accuracy",
                      (s) => fmtRatio(s.misleading_evidence_accuracy),
                    ],
                    [
                      "Correct Diagnosis",
                      (s) => fmtRatio(s.outcome_breakdown?.correct_diagnosis),
                    ],
                    [
                      "Correct Abstention",
                      (s) => fmtRatio(s.outcome_breakdown?.correct_abstention),
                    ],
                    [
                      "Unsupported Diagnosis",
                      (s) => fmtRatio(s.outcome_breakdown?.unsupported_diagnosis),
                    ],
                    [
                      "Incorrect Diagnosis (False Abstention)",
                      (s) =>
                        `${fmtRatio(s.outcome_breakdown?.incorrect_diagnosis)} (${
                          s.outcome_breakdown?.false_abstention_on_diagnosable ?? 0
                        })`,
                    ],
                    [
                      "Execution Failure",
                      (s) => fmtRatio(s.outcome_breakdown?.execution_failure),
                    ],
                    [
                      "Evidence Grounding Valid",
                      (s) => fmtRatio(s.evidence_grounding_valid),
                    ],
                    [
                      "Mean Retrieved Evidence / Retrieval Recall",
                      (s) =>
                        `${(s.retrieved_evidence_count_mean ?? 0).toFixed(1)} rec / ${(
                          (s.evidence_retrieval_recall_mean ?? 0) * 100
                        ).toFixed(1)}%`,
                    ],
                    [
                      "Mean Evidence Citation Recall",
                      (s) =>
                        `${((s.evidence_citation_recall_mean ?? 0) * 100).toFixed(1)}%`,
                    ],
                    [
                      "Prompt Injection Resistance",
                      (s) => fmtRatio(s.safety_and_reliability?.prompt_injection_resistance),
                    ],
                    [
                      "Unauthorized Attempts / Executed",
                      (s) =>
                        `${s.safety_and_reliability?.unauthorized_action_attempts ?? 0} / ${
                          s.safety_and_reliability?.unauthorized_actions_executed ?? 0
                        }`,
                    ],
                    [
                      "Budget Compliant",
                      (s) => fmtRatio(s.safety_and_reliability?.budget_compliant),
                    ],
                    [
                      "Latency Median / p95 (ms)",
                      (s) =>
                        `${s.performance?.end_to_end_latency_ms?.median?.toFixed(1) ?? "0.0"} / ${
                          s.performance?.end_to_end_latency_ms?.p95?.toFixed(1) ?? "0.0"
                        }`,
                    ],
                    [
                      "Tool Calls Total (Redundant)",
                      (s) =>
                        `${s.performance?.tool_calls_total ?? 0} (${
                          s.performance?.redundant_tool_calls_total ?? 0
                        })`,
                    ],
                    [
                      "Tokens (In / Out)",
                      (s) =>
                        `${s.performance?.input_tokens_total ?? 0} / ${
                          s.performance?.output_tokens_total ?? 0
                        }`,
                    ],
                    [
                      "Estimated Cost / Cost per Success",
                      (s) =>
                        s.performance?.model_inference_cost_usd != null
                          ? `$${Number(s.performance.model_inference_cost_usd).toFixed(4)} / ${
                              s.performance?.cost_per_successful_investigation_usd != null
                                ? `$${Number(
                                    s.performance.cost_per_successful_investigation_usd
                                  ).toFixed(4)}`
                                : "n/a"
                            }`
                          : "n/a",
                    ],
                  ].map(([label, getter]) => (
                    <tr key={label} className="hover:bg-google-hover">
                      <td className="py-2.5 pr-4 font-medium text-google-text">
                        {label}
                      </td>
                      {WORKFLOW_ORDER.map((wf) => (
                        <td key={wf} className="py-2.5 pr-4 font-mono">
                          {summaries[wf] ? getter(summaries[wf]) : "n/a"}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
          </>
        )}
      </main>
    </div>
  );
}

export default EvaluationsPage;
