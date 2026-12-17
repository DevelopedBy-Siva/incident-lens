import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import App from "./App";
import {
  authAPI,
  incidentsAPI,
  integrationsAPI,
  investigationsAPI,
  monitorsAPI,
  safetyPoliciesAPI,
} from "./services/api";

let mockPathname = "/incidents";
let mockAuthenticated = false;

jest.mock("./services/api", () => ({
  isAuthenticated: jest.fn(),
  logout: jest.fn(),
  authAPI: {
    getMe: jest.fn(),
    updateSettings: jest.fn(),
  },
  incidentsAPI: {
    list: jest.fn(),
  },
  integrationsAPI: {
    list: jest.fn(),
  },
  monitorsAPI: {
    list: jest.fn(),
  },
  safetyPoliciesAPI: {
    list: jest.fn(),
  },
  investigationsAPI: {
    list: jest.fn(),
  },
}));

const { isAuthenticated } = require("./services/api");

jest.mock(
  "react-router-dom",
  () => {
    const React = require("react");
    return {
      BrowserRouter: ({ children }) => <>{children}</>,
      Routes: ({ children }) => {
        const arr = React.Children.toArray(children);
        const exact = arr.find((c) => c.props.path === mockPathname);
        return exact ? exact.props.element : arr[0]?.props?.element || null;
      },
      Route: () => null,
      Navigate: ({ to }) => <div>Redirected to {to}</div>,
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
      useLocation: () => ({ pathname: mockPathname }),
      useNavigate: () => jest.fn(),
      useParams: () => ({ id: "INC-1042" }),
    };
  },
  { virtual: true }
);

describe("App shell and 3-route header navigation", () => {
  beforeEach(() => {
    mockAuthenticated = false;
    mockPathname = "/incidents";
    isAuthenticated.mockImplementation(() => mockAuthenticated);
    authAPI.getMe.mockResolvedValue({
      data: {
        name: "ShopEasy",
        user_email: "oncall@shopeasy.io",
        max_daily_investigations: 20,
        llm_provider: "groq",
        llm_model: "openai/gpt-oss-120b",
        llm_api_key_configured: true,
      },
    });
    incidentsAPI.list.mockResolvedValue({
      data: {
        items: [
          {
            id: "inc-1042",
            display_id: "INC-1042",
            title: "Checkout failures",
            source: "checkout",
            priority: "P1",
            status: "open",
            first_seen: "2026-12-16T02:48:10Z",
          },
        ],
      },
    });
    integrationsAPI.list.mockResolvedValue({
      data: {
        integrations: [
          { key: "grafana_mcp", name: "Grafana MCP", required: true, connected: true, config: { tools: [] } },
          { key: "supabase_mcp", name: "Supabase MCP", required: false, connected: false, config: { tools: [] } },
          { key: "github_mcp", name: "GitHub MCP", required: false, connected: false, config: { tools: [] } },
          { key: "langsmith", name: "LangSmith", required: false, connected: false, config: {} },
        ],
      },
    });
    monitorsAPI.list.mockResolvedValue({ data: { monitors: [] } });
    safetyPoliciesAPI.list.mockResolvedValue({ data: { policies: [] } });
    investigationsAPI.list.mockResolvedValue({ data: { investigations: [] } });
  });

  test("serves the existing IncidentLens login and account creation pages", () => {
    mockPathname = "/login";
    const { unmount } = render(<App />);
    expect(screen.getByRole("heading", { name: "Login" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Create one here" })).toHaveAttribute("href", "/register");
    unmount();

    mockPathname = "/register";
    render(<App />);
    expect(screen.getByRole("heading", { name: "Create Project" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Login here" })).toHaveAttribute("href", "/login");
  });

  test("opens the IncidentLens sign-in page at the root URL and protects /incidents when logged out", () => {
    mockPathname = "/";
    const { unmount } = render(<App />);
    expect(screen.getByText("Redirected to /login")).toBeInTheDocument();
    unmount();

    mockPathname = "/incidents";
    render(<App />);
    expect(screen.getByText("Redirected to /login")).toBeInTheDocument();
  });

  test("renders top header bar with Log out button and 3-option navigation on /incidents", async () => {
    mockAuthenticated = true;
    mockPathname = "/incidents";
    render(<App />);
    expect(screen.getByRole("link", { name: /Incident\s*Lens/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Log out/i })).toBeInTheDocument();
    expect(screen.queryByText("ShopEasy")).not.toBeInTheDocument();
    const sidebar = screen.getByRole("navigation", { name: /Primary navigation/i });
    expect(sidebar.querySelectorAll("a")).toHaveLength(3);
    expect(screen.getByRole("link", { name: "Incidents" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Integrations" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Settings" })).toBeInTheDocument();
    expect(await screen.findByText("Checkout failures")).toBeInTheDocument();
  });

  test("renders Integrations route with the 4 required/optional integrations", async () => {
    mockAuthenticated = true;
    mockPathname = "/integrations";
    render(<App />);
    expect(await screen.findByRole("button", { name: /Grafana MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /GitHub MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /LangSmith/i })).toBeInTheDocument();
  });

  test("renders Settings route with loaded project settings", async () => {
    mockAuthenticated = true;
    mockPathname = "/settings";
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: /Notifications/i }));
    expect(await screen.findByDisplayValue("oncall@shopeasy.io")).toBeInTheDocument();
    expect(screen.queryByText(/Credentials belong in Integrations/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Discord/i)).not.toBeInTheDocument();
  });
});
