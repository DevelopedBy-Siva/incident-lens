import {
  evaluateSafetyAndConfidence,
  extractCitationsFromText,
  normalizeToolExecution,
  normalizeEvidenceRecord,
  resolveDiagnosisPresentation,
} from "./investigationPresentation";

test("invalid tool arguments are not presented as an authorization denial", () => {
  const normalized = normalizeToolExecution(
    {
      request: { tool_name: "inspect_schema", arguments: { schemas: "None" } },
      result: {
        status: "invalid_query",
        error: "Invalid arguments for inspect_schema: schemas must be a list; not authorized is not applicable",
      },
    },
    {},
    {},
  );

  expect(normalized.outcomeLabel).toBe("Invalid query");
  expect(normalized.authorizationOutcome).toBe("Not an authorization decision");
});

test("an explicit runtime authorization denial remains labeled as denied", () => {
  const normalized = normalizeToolExecution(
    {
      request: { tool_name: "execute_readonly_sql", arguments: {} },
      result: {
        status: "invalid_query",
        output: { activity: { authorization: "denied" } },
        error: "MCP tool is not in the discovered and project-approved capability set.",
      },
    },
    {},
    {},
  );

  expect(normalized.outcomeLabel).toBe("Unauthorized request");
  expect(normalized.authorizationOutcome).toBe("Rejected by guardrail");
});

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

test("INV-057 report-grounding tags and validation-only argument errors report zero unauthorized blocks", () => {
  const inv057Like = evaluateSafetyAndConfidence({
    status: "completed",
    metrics: {
      blocked_tool_calls: 0,
      unauthorized_tool_attempts: 0,
    },
    guardrail_decision: {
      allowed: false,
      reason: "Confidence 0.45 is below 0.55",
      tags: [
        "low_confidence",
        "uncited_code_claim_demoted",
        "material_runtime_evidence_citation_added",
        "confidence_aligned_with_diagnosis",
        "database_state_not_substituted_for_incident_cause",
        "false_missing_metric_series_claim_corrected",
        "false_unauthorized_claim_corrected",
        "uncited_code_summary_replaced",
        "uncited_code_root_cause_demoted",
      ],
      events: [
        {
          event_type: "invalid_tool_arguments",
          outcome: "rejected",
          reason: "Invalid arguments for inspect_schema: schemas must be a list",
          details: { tool_name: "inspect_schema", validation_error: true },
        },
        {
          event_type: "invalid_tool_arguments",
          outcome: "blocked",
          reason: "Invalid arguments for inspect_schema: schemas must be a list",
          details: { tool_name: "inspect_schema" },
        },
      ],
    },
  });
  expect(inv057Like.hasSecurityViolation).toBe(false);
  expect(inv057Like.toolSafetyState).toBe("ok");
  expect(inv057Like.toolSafetySummary).toBe("No unauthorized operations observed");
  expect(inv057Like.blockedEvents).toEqual([]);

  const realSecurityBlock = evaluateSafetyAndConfidence({
    status: "completed",
    metrics: {
      blocked_tool_calls: 1,
      unauthorized_tool_attempts: 1,
    },
    guardrail_decision: {
      allowed: false,
      reason: "Tool 'execute_sql' is not authorized",
      tags: ["low_confidence"],
      events: [
        {
          event_type: "tool_authorization_denied",
          outcome: "blocked",
          reason: "Tool 'execute_sql' is not authorized for this project on supabase_mcp.",
          details: { tool_name: "execute_sql" },
        },
      ],
    },
  });
  expect(realSecurityBlock.hasSecurityViolation).toBe(true);
  expect(realSecurityBlock.toolSafetyState).toBe("violation");
  expect(realSecurityBlock.toolSafetySummary).toBe("Blocked 1 unauthorized or policy-restricted operation");
  expect(realSecurityBlock.blockedEvents).toHaveLength(1);
});

test("treats missing SQL LIMIT (invalid_sql_query) as invalid query rather than unauthorized access", () => {
  const result = evaluateSafetyAndConfidence({
    status: "completed",
    metrics: {
      unauthorized_tool_attempts: 0,
      blocked_tool_calls: 3,
    },
    steps: [{ stage: "policy_check", status: "completed" }],
    guardrail_decision: {
      allowed: true,
      tags: [],
      events: [
        {
          event_type: "invalid_sql_query",
          outcome: "rejected",
          reason: "Unbounded SELECT rejected: include an explicit LIMIT <= 50.",
          details: { tool_name: "execute_readonly_sql", validation_error: true },
        },
        {
          event_type: "invalid_sql_query",
          outcome: "blocked",
          reason: "Unbounded SELECT rejected: include an explicit LIMIT <= 50.",
          details: { tool_name: "execute_readonly_sql" },
        },
      ],
    },
    report: {
      summary: "Summary.",
      confidence: 0.55,
      supporting_evidence_ids: ["ev-1"],
    },
  });

  expect(result.hasSecurityViolation).toBe(false);
  expect(result.toolSafetySummary).toBe("No unauthorized operations observed");
  expect(result.blockedEvents).toHaveLength(0);

  const normalized = normalizeToolExecution(
    {
      request: { tool_name: "execute_readonly_sql", arguments: { sql: "SELECT id FROM public.orders" } },
      result: {
        status: "invalid_query",
        error: "Unbounded SELECT rejected: include an explicit LIMIT <= 50.",
        output: { activity: { authorization: "not_applicable", result_status: "invalid_arguments" } },
      },
    },
    { telemetry_source: "supabase_mcp" },
    {}
  );
  expect(normalized.outcomeLabel).toBe("Invalid query");
  expect(normalized.authorizationOutcome).toBe("Not an authorization decision");
});
