import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import InvestigationPage from "./InvestigationPage";
import { MockStoreProvider } from "../data/MockStoreContext";

let mockRouteId = "INV-028";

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
    useLocation: () => ({ pathname: `/investigations/${mockRouteId}` }),
    useNavigate: () => jest.fn(),
    useParams: () => ({ id: mockRouteId }),
  }),
  { virtual: true }
);

describe("InvestigationPage hardcoded review state", () => {
  beforeEach(() => {
    mockRouteId = "INV-028";
  });

  test("renders INV-028 overview, evidence, activity with blocked SQL, and LangSmith trace", () => {
    render(
      <MockStoreProvider>
        <InvestigationPage />
      </MockStoreProvider>
    );

    expect(screen.getByText("Investigation INV-028")).toBeInTheDocument();
    expect(
      screen.getByText(
        "Database connections are not being released when checkout processing fails, exhausting the available connection pool."
      )
    ).toBeInTheDocument();
    expect(screen.getByText("Safety checks passed")).toBeInTheDocument();
    expect(screen.getByText("Draft pull request created")).toBeInTheDocument();
    expect(screen.getByText("View full trace in LangSmith")).toBeInTheDocument();
    expect(screen.getByText("24s")).toBeInTheDocument();
    expect(screen.getByText("12.4K")).toBeInTheDocument();
    expect(screen.getByText("$0.038")).toBeInTheDocument();

    // Clicking evidence ID switches to Evidence tab
    fireEvent.click(screen.getByRole("button", { name: "E001" }));
    expect(screen.getByText(/Supporting evidence/i)).toBeInTheDocument();
    expect(screen.getByText("Database connection timeout errors")).toBeInTheDocument();

    // Activity tab shows successful tools and blocked unauthorized SQL request
    fireEvent.click(screen.getByRole("button", { name: "Activity" }));
    expect(screen.getByText("search_logs")).toBeInTheDocument();
    expect(screen.getByText("get_connection_stats")).toBeInTheDocument();
    expect(screen.getByText("Unauthorized tool request")).toBeInTheDocument();
    expect(screen.getByText("execute_sql")).toBeInTheDocument();
    expect(screen.getByText("Blocked")).toBeInTheDocument();
  });

  test("allows submitting human feedback on Pull request tab", () => {
    render(
      <MockStoreProvider>
        <InvestigationPage />
      </MockStoreProvider>
    );

    fireEvent.click(screen.getByRole("button", { name: "Pull request" }));
    fireEvent.click(screen.getByRole("button", { name: "Correct" }));
    fireEvent.change(screen.getByPlaceholderText(/Record verified root cause/i), {
      target: { value: "Confirmed DB session leak in orders.py" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Feedback" }));

    expect(screen.getByText("Feedback saved")).toBeInTheDocument();
  });
});
