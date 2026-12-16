import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import IncidentDetailPage from "./IncidentDetailPage";
import { incidentsAPI } from "../services/api";

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);
jest.mock("../data/AppDataContext", () => ({
  useAppData: () => ({ updateIncidentStatus: jest.fn(), triggerInvestigation: jest.fn() }),
}));
jest.mock("../services/api", () => ({
  incidentsAPI: { get: jest.fn() },
}));
jest.mock("react-router-dom", () => ({
  Link: ({ to, children, ...props }) => <a href={to} {...props}>{children}</a>,
  useNavigate: () => jest.fn(),
  useParams: () => ({ id: "12345678" }),
}), { virtual: true });

const incident = {
  id: "12345678-0000-0000-0000-000000000000",
  display_id: "INC-12345678",
  title: "ShopEasy checkout latency elevated",
  monitor_name: "ShopEasy checkout latency elevated",
  source: "checkout",
  alert_provider: "grafana",
  alert_state: "Firing",
  status: "open",
  priority: "P2",
  first_seen: "2026-12-16T02:48:10+00:00",
  last_seen: "2026-12-16T02:50:00+00:00",
  detection_rule: "Checkout p95 exceeds 5.5 seconds",
  count: 2,
  latest_metric: { name: "Checkout p95", unit: "seconds", value: 8.083333333333332, comparator: ">", threshold: "5.5" },
  alert_timeline: [{
    id: "evt-1", alert_state: "Firing", received_at: "2026-12-16T02:50:00+00:00",
    summary: "Checkout p95 exceeds 5.5 seconds", observed_value: 8.083333333333332,
    metric_unit: "seconds", threshold: "5.5", comparator: ">",
    generator_url: "http://localhost:3001/alerting/grafana/rule/view?orgId=1",
    raw_alert: { values: { A: 8.083333333333332, C: 1 } }, raw_payload: { status: "firing" },
  }],
  investigations: [],
};

test("renders normalized alert details, browser-local timestamps, links, and expandable raw data", async () => {
  incidentsAPI.get.mockResolvedValue({ data: incident });
  render(<IncidentDetailPage />);

  await screen.findByRole("heading", { name: "ShopEasy checkout latency elevated" });
  expect(screen.getByText("Service: checkout · Provider: grafana")).toBeInTheDocument();
  expect(screen.getAllByText("Checkout p95 exceeds 5.5 seconds")).toHaveLength(2);
  expect(screen.getAllByText("8.08s")).toHaveLength(2);
  expect(screen.getAllByText("> 5.50s")).toHaveLength(2);
  expect(screen.getByText("Occurrences").nextSibling).toHaveTextContent("2");
  expect(screen.getAllByText(/2026|Dec 15|Dec 16/).length).toBeGreaterThan(0);
  const sourceLink = screen.getByRole("link", { name: /Source/i });
  expect(sourceLink).toHaveAttribute("href", "http://localhost:3001/alerting/grafana/rule/view?orgId=1");
  fireEvent.click(screen.getByText("Raw alert details"));
  await waitFor(() => expect(screen.getByText(/8\.083333333333332/)).toBeInTheDocument());
});

test("shows safe fallbacks when older incidents lack normalized alert metadata", async () => {
  incidentsAPI.get.mockResolvedValue({ data: {
    id: "legacy-id", display_id: "INC-LEGACY", title: "Legacy alert", source: "application",
    status: "open", priority: "P3", first_seen: "invalid", last_seen: null,
    count: 1, investigations: [], alert_timeline: [],
  } });
  render(<IncidentDetailPage />);
  await screen.findByRole("heading", { name: "Legacy alert" });
  expect(screen.getByText("Not provided by the alert source")).toBeInTheDocument();
  expect(screen.getAllByText("—")).toHaveLength(2);
  expect(screen.getByText("No alert timeline recorded.")).toBeInTheDocument();
});
