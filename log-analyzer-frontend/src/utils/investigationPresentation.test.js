import { normalizeEvidenceRecord } from "./investigationPresentation";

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
