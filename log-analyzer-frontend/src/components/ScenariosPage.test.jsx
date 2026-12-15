import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import ScenariosPage from "./ScenariosPage";
import { investigationsAPI, logServerAPI, scenariosAPI } from "../services/api";

const mockNavigate = jest.fn();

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
    useNavigate: () => mockNavigate,
  }),
  { virtual: true }
);

jest.mock("../services/api", () => ({
  isAuthenticated: () => false,
  logout: jest.fn(),
  scenariosAPI: { list: jest.fn() },
  investigationsAPI: { list: jest.fn(), create: jest.fn() },
  logServerAPI: {
    status: jest.fn(),
    startRun: jest.fn(),
    resetRun: jest.fn(),
  },
}));

describe("ScenariosPage integration states", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    scenariosAPI.list.mockResolvedValue({
      data: {
        scenarios: [
          {
            scenario_id: "ecom-inc-01",
            title: "checkout-service elevated HTTP 500 error rate",
            description: "Automated alert: HTTP 5xx and latency SLO breach.",
            allowed_services: ["checkout-service", "postgresql"],
            incident: {
              source: "checkout-service",
              environment: "prod",
              count: 42,
              sample_lines: ["ERROR [checkout-service] POST /api/v1/checkout status=500"],
            },
          },
        ],
        workflows: ["deterministic", "single_call_llm", "agentic"],
        llm_configured: true,
      },
    });
    investigationsAPI.list.mockResolvedValue({ data: { investigations: [] } });
    logServerAPI.status.mockResolvedValue({
      data: { configured: true, reachable: true, scenarios_available: 32 },
    });
  });

  test("selects scenario, toggles log-server source, and launches investigation", async () => {
    logServerAPI.startRun.mockResolvedValue({
      data: {
        run_id: "run-demo-01",
        scenario_id: "ecom-inc-01",
        released_records: 21,
        total_records: 21,
      },
    });
    investigationsAPI.create.mockResolvedValue({
      data: { investigation_id: "inv-new-99" },
    });

    render(<ScenariosPage />);
    await waitFor(() => {
      expect(screen.getByText("Active Incident Queue (1)")).toBeInTheDocument();
    });
    expect(screen.getByText("Stream Online")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Telemetry Stream/i }));
    fireEvent.click(screen.getByRole("button", { name: /Stage Stream/i }));
    await waitFor(() => {
      expect(screen.getByText(/Stream run-demo-01/)).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole("button", { name: /Run Investigation/i }));
    await waitFor(() => {
      expect(investigationsAPI.create).toHaveBeenCalledWith({
        scenario_id: "ecom-inc-01",
        workflow: "deterministic",
        telemetry_source: "log_server",
        log_server_run_id: "run-demo-01",
      });
    });
    expect(mockNavigate).toHaveBeenCalledWith("/investigations/inv-new-99");
  });
});
