import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import ScenariosPage from "./ScenariosPage";
import { investigationsAPI, scenariosAPI } from "../services/api";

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
  });

  test("launches a frozen fixture investigation without a live replay control", async () => {
    investigationsAPI.create.mockResolvedValue({
      data: { investigation_id: "inv-new-99" },
    });

    render(<ScenariosPage />);
    await waitFor(() => {
      expect(screen.getByText("Active Incident Queue (1)")).toBeInTheDocument();
    });
    expect(screen.getByText(/Frozen telemetry fixtures/)).toBeInTheDocument();
    expect(screen.queryByText(/Telemetry Stream/)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Run Investigation/i }));
    await waitFor(() => {
      expect(investigationsAPI.create).toHaveBeenCalledWith({
        scenario_id: "ecom-inc-01",
        workflow: "deterministic",
      });
    });
    expect(mockNavigate).toHaveBeenCalledWith("/investigations/inv-new-99");
  });
});
