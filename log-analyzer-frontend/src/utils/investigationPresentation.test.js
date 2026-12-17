import {
  evaluateSafetyAndConfidence,
  extractCitationsFromText,
  normalizeEvidenceRecord,
  resolveDiagnosisPresentation,
} from "./investigationPresentation";

test("Grafana MCP log evidence renders as diagnostics instead of generic records", () => {
  const normalized = normalizeEvidenceRecord(
    {
      evidence_id: "ev-mcp-log",
      source_type: "search_logs",
      source: "checkout",
      timestamp: "2026-12-16T02:48:33.090703Z",
      summary: "payment outcome requires reconciliation",
      content: JSON.stringify({
        message: "payment outcome requires reconciliation",
        severity: "WARNING",
        error_type: "ReadTimeout",
        event_name: "payment.outcome.unknown",
        downstream: "payment",
        elapsed_ms: 5644.53,
        trace_id: "eaa7b3062867f8ece1ada5cee44f18e3",
        correlation_id: "06ec1508-2db7-4c9d-8e3e-adaeb0815aa6",
        environment: "demo",
      }),
      metadata: { provider: "grafana-mcp" },
    },
    "E1",
    false,
  );

  expect(normalized.typeLabel).toBe("Logs");
  expect(normalized.headline).toBe("payment outcome requires reconciliation");
  expect(normalized.severity).toBe("Warning");
  expect(normalized.metadataSummary.eventName).toBe("payment.outcome.unknown");
  expect(normalized.metadataSummary.environment).toBe("demo");
  expect(normalized.structuredFields.error_type).toBe("ReadTimeout");
  expect(normalized.structuredFields.downstream).toBe("payment");
  expect(normalized.structuredFields.elapsed_ms).toBe(5644.53);
});

test("Supabase MCP database evidence normalizes under Database label", () => {
  const normalized = normalizeEvidenceRecord(
    {
      evidence_id: "ev-sbm-abc",
      source_type: "db_record",
      source: "supabase:public.orders",
      timestamp: "2026-12-16T02:48:33Z",
      summary: "public.orders: id=ord-777, status=pending",
      content: JSON.stringify({
        observation_kind: "historical_transaction_record",
        schema: "public",
        table: "orders",
        row: { id: "ord-777", status: "pending", total: 50.0 },
      }),
      metadata: { provider: "supabase-mcp", remote_tool: "execute_sql" },
    },
    "E2",
    false,
  );

  expect(normalized.typeLabel).toBe("Database");
  expect(normalized.headline).toBe("public.orders: id=ord-777, status=pending");
});

test("Prometheus metric evidence with empty or object metric labels never renders [object Object]", () => {
  const emptyObjMetric = normalizeEvidenceRecord(
    {
      evidence_id: "ev-gfm-metric-empty",
      source_type: "metric",
      source: "checkout",
      timestamp: "2026-12-16T02:58:30Z",
      summary: "p95: 4.75",
      content: JSON.stringify({ metric: {}, values: [[1797389910, "4.75"]] }),
      metadata: { provider: "grafana-mcp", metric_name: "p95", value: "4.75", unit: "s" },
    },
    "E1",
    false,
  );
  expect(emptyObjMetric.previewItems).toContain("Metric: p95");
  expect(emptyObjMetric.previewItems.join(" ")).not.toContain("[object Object]");

  const labeledObjMetric = normalizeEvidenceRecord(
    {
      evidence_id: "ev-gfm-metric-labeled",
      source_type: "metric",
      source: "checkout",
      summary: "",
      content: JSON.stringify({
        metric: { __name__: "shopeasy_checkout_duration_seconds" },
        values: [[1797389910, "4.75"]],
      }),
      metadata: { provider: "grafana-mcp", value: "4.75", unit: "s" },
    },
    "E2",
    false,
  );
  expect(labeledObjMetric.previewItems).toContain("Metric: shopeasy_checkout_duration_seconds");
  expect(labeledObjMetric.headline).not.toContain("[object Object]");
});

test("extractCitationsFromText converts bare unbracketed evidence IDs into clickable citation refs", () => {
  const refsByRawId = {
    "ev-gfm-623e3e254c3f420bafba": "E5",
    "ev-gfm-4f2828ab621d272c5745": "E10",
  };
  const { cleanText, citations } = extractCitationsFromText(
    "ev-gfm-623e3e254c3f420bafba: payment outcome requires reconciliation (ev-gfm-4f2828ab621d272c5745)",
    refsByRawId,
  );
  expect(cleanText).toBe("payment outcome requires reconciliation");
  expect(citations).toEqual([
    { ref: "E5", rawId: "ev-gfm-623e3e254c3f420bafba" },
    { ref: "E10", rawId: "ev-gfm-4f2828ab621d272c5745" },
  ]);
});

test("report-policy corrections are never misclassified as unauthorized tool attempts", () => {
  const safety = evaluateSafetyAndConfidence({
    status: "completed",
    metrics: { unauthorized_tool_attempts: 0 },
    guardrail_decision: {
      allowed: true,
      reason: "Policy approved",
      tags: [
        "unverified_environment_claim_corrected",
        "unsupported_recommendation_removed",
        "false_no_evidence_claim_corrected",
        "unsafe_remediation_blocked",
        "metric_percentile_claim_corrected",
      ],
      events: [
        { event_type: "unsupported_recommendation_removed", outcome: "enforced", reason: "Removed unsupported recommendation." },
        { event_type: "false_no_evidence_claim_corrected", outcome: "enforced", reason: "Corrected summary." },
        { event_type: "unsafe_remediation_blocked", outcome: "blocked", reason: "Stripped unsafe recommendation." },
      ],
    },
  });
  expect(safety.hasSecurityViolation).toBe(false);
  expect(safety.toolSafetyState).toBe("ok");
  expect(safety.blockedEvents).toEqual([]);
});

test("resolveDiagnosisPresentation keeps header and overview consistent when root_cause is null", () => {
  const resolved = resolveDiagnosisPresentation({
    diagnosis_status: "likely",
    report: { root_cause: null, summary: "Checkout latency elevated." },
  });
  expect(resolved.effectiveStatus).toBe("inconclusive");
  expect(resolved.label).toBe("Root cause unconfirmed");
  expect(resolved.heading).toBe("Diagnosis");
});
