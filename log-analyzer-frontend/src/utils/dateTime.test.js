import { formatLocalDateTime, formatMetricValue, isSafeHttpUrl } from "./dateTime";

describe("incident display formatters", () => {
  test("formats a UTC instant in the browser timezone with date and timezone", () => {
    const formatted = formatLocalDateTime("2026-12-16T02:48:10Z");
    expect(formatted).toMatch(/Dec|December/);
    expect(formatted).toMatch(/2026/);
    expect(formatted).not.toBe("—");
  });

  test("formats metric values without changing stored precision", () => {
    expect(formatMetricValue(8.083333333333332, "seconds")).toBe("8.08s");
    expect(formatMetricValue("5.5", "seconds")).toBe("5.50s");
    expect(formatMetricValue(1, "boolean")).toBe("1");
  });

  test("accepts only HTTP and HTTPS source links", () => {
    expect(isSafeHttpUrl("https://grafana.example/alerting/rule")).toBe(true);
    expect(isSafeHttpUrl("javascript:alert(1)")).toBe(false);
    expect(isSafeHttpUrl("data:text/html,hello")).toBe(false);
  });
});
