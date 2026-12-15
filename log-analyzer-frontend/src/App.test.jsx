import React from "react";
import { render, screen } from "@testing-library/react";
import App from "./App";

let mockPathname = "/incidents";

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

describe("App shell and 3-route left sidebar", () => {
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

  test("opens the IncidentLens sign-in page at the root URL", () => {
    mockPathname = "/";
    render(<App />);
    expect(screen.getByText("Redirected to /login")).toBeInTheDocument();
  });

  test("renders top header bar with Log out button and sticky 3-option sidebar on /incidents", () => {
    mockPathname = "/incidents";
    render(<App />);
    expect(screen.getByText("IncidentLens")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Log out/i })).toBeInTheDocument();
    expect(screen.queryByText("ShopEasy")).not.toBeInTheDocument();
    const sidebar = screen.getByRole("navigation");
    expect(sidebar.querySelectorAll("a")).toHaveLength(3);
    expect(screen.getByRole("link", { name: "Incidents" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Integrations" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Settings" })).toBeInTheDocument();
    expect(screen.getByText("Checkout failures")).toBeInTheDocument();
  });

  test("renders Integrations route with the 4 required/optional integrations", () => {
    mockPathname = "/integrations";
    render(<App />);
    expect(screen.getByRole("button", { name: /Grafana MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /GitHub MCP/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /LangSmith/i })).toBeInTheDocument();
  });

  test("renders Settings route with hardcoded ShopEasy settings", () => {
    mockPathname = "/settings";
    render(<App />);
    expect(screen.getByDisplayValue("oncall@shopeasy.io")).toBeInTheDocument();
    expect(screen.queryByText(/Credentials belong in Integrations/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Discord/i)).not.toBeInTheDocument();
  });
});
