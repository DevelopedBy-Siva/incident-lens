import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import IntegrationsPage from "./IntegrationsPage";
import { integrationsAPI } from "../services/api";

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);

const mockRefreshIntegrations = jest.fn(() => Promise.resolve());
const mockSaveIntegration = jest.fn(() =>
  Promise.resolve({ key: "supabase_mcp", connected: true, config: {} })
);

jest.mock("../data/AppDataContext", () => ({
  useAppData: () => ({
    loading: false,
    loadError: "",
    refreshIntegrations: mockRefreshIntegrations,
    saveIntegration: mockSaveIntegration,
    disconnectIntegration: jest.fn(),
    integrations: [
      {
        key: "supabase_mcp",
        name: "Supabase MCP",
        description: "Customer application database",
        required: false,
        connected: true,
        status: "connected",
        config: {
          project_ref: "shopeasy-app",
          endpoint: "https://mcp.supabase.com/mcp?project_ref=shopeasy-app&read_only=true&features=database,debugging",
          auth_token: "••••••",
          allowed_schemas: ["public"],
          allowed_tables: ["orders", "payments"],
          authorized_mcp_tools: ["list_tables", "execute_sql"],
          tools: [
            { name: "list_tables", available: true, platform_locked: false, description: "List tables" },
            { name: "execute_sql", available: true, platform_locked: false, description: "Execute SQL" },
            { name: "apply_migration", available: false, platform_locked: true, description: "Migration" },
          ],
        },
      },
    ],
  }),
}));

jest.mock("../services/api", () => ({
  integrationsAPI: {
    verify: jest.fn(() =>
      Promise.resolve({
        data: { valid: true, message: "Connected to Supabase MCP (shopeasy-app) and discovered 2 tool(s)." },
      })
    ),
  },
}));

describe("Supabase MCP IntegrationsPage controls", () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  test("renders Supabase scoping fields, compact capabilities, and connection test", async () => {
    integrationsAPI.verify.mockResolvedValue({
      data: { valid: true, message: "Connected to Supabase MCP (shopeasy-app) and discovered 2 tool(s)." },
    });
    render(<IntegrationsPage />);

    expect(screen.getByText("Schema")).toBeInTheDocument();
    expect(screen.getByText("SQL")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Supabase MCP/i }));
    expect(screen.getByRole("dialog", { name: /Configure Supabase MCP/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/Customer Project Ref/i)).toHaveValue("shopeasy-app");
    expect(screen.getByLabelText(/Authorized schemas/i)).toHaveValue("public");
    expect(screen.getByLabelText(/Authorized tables/i)).toHaveValue("orders, payments");
    expect(screen.getByText("Schema & table inspection")).toBeInTheDocument();
    expect(screen.getByText("Read-only SQL diagnostics")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Test connection/i }));
    await waitFor(() => {
      expect(integrationsAPI.verify).toHaveBeenCalledWith(
        "supabase_mcp",
        expect.objectContaining({
          enabled: true,
          config: expect.objectContaining({
            project_ref: "shopeasy-app",
            allowed_schemas: ["public"],
            allowed_tables: ["orders", "payments"],
          }),
        })
      );
    });
    expect(await screen.findByText(/Connected to Supabase MCP/i)).toBeInTheDocument();
  });

  test("displays 4 selectable capabilities for live 7 discovered Supabase tools while keeping unsupported locked", async () => {
    const liveSevenTools = [
      { name: "list_tables", available: false, platform_locked: false, description: "List tables" },
      { name: "list_extensions", available: false, platform_locked: true, description: "Extensions" },
      { name: "list_migrations", available: false, platform_locked: true, description: "Migrations" },
      { name: "execute_sql", available: false, platform_locked: false, description: "Execute SQL" },
      { name: "query_logs", available: false, platform_locked: false, description: "Query logs" },
      { name: "get_issues", available: false, platform_locked: true, description: "Get issues" },
      { name: "get_advisors", available: false, platform_locked: false, description: "Get advisors" },
    ];
    jest.spyOn(require("../data/AppDataContext"), "useAppData").mockReturnValue({
      loading: false,
      loadError: "",
      refreshIntegrations: mockRefreshIntegrations,
      saveIntegration: mockSaveIntegration,
      disconnectIntegration: jest.fn(),
      integrations: [
        {
          key: "supabase_mcp",
          name: "Supabase MCP",
          description: "Customer application database",
          required: false,
          connected: true,
          status: "connected",
          config: {
            project_ref: "shopeasy-app",
            endpoint: "https://mcp.supabase.com/mcp?project_ref=shopeasy-app&read_only=true&features=database,debugging",
            auth_token: "••••••",
            allowed_schemas: ["public"],
            allowed_tables: ["inventory", "inventory_reservations", "orders", "payments"],
            authorized_mcp_tools: [],
            tools: liveSevenTools,
          },
        },
      ],
    });

    render(<IntegrationsPage />);
    fireEvent.click(screen.getByRole("button", { name: /Supabase MCP/i }));

    const schemaCb = screen.getByRole("checkbox", { name: /Schema & table inspection/i });
    const sqlCb = screen.getByRole("checkbox", { name: /Read-only SQL diagnostics/i });
    const logsCb = screen.getByRole("checkbox", { name: /Database & project logs/i });
    const advCb = screen.getByRole("checkbox", { name: /Performance & security advisors/i });
    expect(schemaCb).not.toBeChecked();
    expect(sqlCb).not.toBeChecked();
    expect(logsCb).not.toBeChecked();
    expect(advCb).not.toBeChecked();

    fireEvent.click(schemaCb);
    fireEvent.click(sqlCb);
    fireEvent.click(logsCb);
    fireEvent.click(advCb);
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));

    await waitFor(() => {
      expect(mockSaveIntegration).toHaveBeenCalledWith(
        "supabase_mcp",
        expect.objectContaining({
          connected: true,
          config: expect.objectContaining({
            allowed_schemas: ["public"],
            allowed_tables: ["inventory", "inventory_reservations", "orders", "payments"],
            authorized_mcp_tools: ["list_tables", "execute_sql", "query_logs", "get_advisors"],
          }),
        })
      );
    });
  });
});

describe("GitHub MCP source scope controls", () => {
  beforeEach(() => jest.clearAllMocks());

  test("saves one repository, refs, source directories, readonly mode, and approved discovered capabilities", async () => {
    jest.spyOn(require("../data/AppDataContext"), "useAppData").mockReturnValue({
      loading: false,
      loadError: "",
      refreshIntegrations: mockRefreshIntegrations,
      saveIntegration: mockSaveIntegration,
      disconnectIntegration: jest.fn(),
      integrations: [{
        key: "github_mcp", name: "GitHub MCP", description: "Code investigation", required: false, connected: false,
        config: {
          repository_owner: "acme", repository_name: "shop",
          server_url: "https://api.githubcopilot.com/mcp/x/repos/readonly",
          authorized_ref: "main", authorized_refs: ["main"], source_directories: ["app"],
          auth_token: "••••••", authorized_mcp_tools: [],
          tools: [
            { name: "search_code", available: false, platform_locked: false, description: "Search code" },
            { name: "get_file_contents", available: false, platform_locked: false, description: "Read files" },
            { name: "list_commits", available: false, platform_locked: false, description: "List commits" },
            { name: "push_files", available: false, platform_locked: true, description: "Write files" },
          ],
        },
      }],
    });
    render(<IntegrationsPage />);
    fireEvent.click(screen.getByRole("button", { name: /GitHub MCP/i }));
    expect(screen.getByLabelText(/Authorized repository owner/i)).toHaveValue("acme");
    expect(screen.getByLabelText(/Authorized repository name/i)).toHaveValue("shop");
    expect(screen.getByLabelText(/Authorized branches or refs/i)).toHaveValue("main");
    expect(screen.getByLabelText(/Authorized source directories/i)).toHaveValue("app");
    fireEvent.click(screen.getByRole("checkbox", { name: /Search application source/i }));
    fireEvent.click(screen.getByRole("checkbox", { name: /Read source excerpts/i }));
    fireEvent.click(screen.getByRole("button", { name: "Connect" }));
    await waitFor(() => expect(mockSaveIntegration).toHaveBeenCalledWith("github_mcp", expect.objectContaining({
      connected: true,
      config: expect.objectContaining({
        repository_owner: "acme", repository_name: "shop", authorized_ref: "main",
        authorized_refs: ["main"], source_directories: ["app"], read_only: true,
        authorized_mcp_tools: ["search_code", "get_file_contents"],
      }),
    })));
  });
});
