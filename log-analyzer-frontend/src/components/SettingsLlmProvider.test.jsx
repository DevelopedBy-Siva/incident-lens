import React from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import Settings from "./Settings";
import { authAPI } from "../services/api";

jest.mock("./AppLayout", () => ({ children }) => <div>{children}</div>);

const mockSaveSettings = jest.fn();
let mockContextValue = {};

jest.mock("../data/AppDataContext", () => ({
  useAppData: () => mockContextValue,
}));

jest.mock("../services/api", () => ({
  authAPI: {
    testLlmConnection: jest.fn(),
  },
  logout: jest.fn(),
}));

jest.mock(
  "react-router-dom",
  () => ({
    useNavigate: () => jest.fn(),
  }),
  { virtual: true }
);

describe("Settings multi-provider LLM UI", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockSaveSettings.mockResolvedValue({});
    mockContextValue = {
      settings: {
        name: "ShopEasy",
        user_email: "oncall@shopeasy.io",
        llm_provider: "groq",
        llm_model: "openai/gpt-oss-120b",
        llm_api_key_configured: true,
        llm_api_key: "••••••",
        llm_providers: {
          groq: {
            provider: "groq",
            label: "Groq",
            default_model: "openai/gpt-oss-120b",
            model: "openai/gpt-oss-120b",
            api_key_configured: true,
          },
          gemini: {
            provider: "gemini",
            label: "Google Gemini",
            default_model: "gemini-4-hydrogen",
            model: "gemini-4-hydrogen",
            api_key_configured: false,
          },
          nvidia: {
            provider: "nvidia",
            label: "NVIDIA",
            default_model: "nvidia/nemotron-3.5-lightning-30b-a3b",
            model: "nvidia/nemotron-3.5-lightning-30b-a3b",
            api_key_configured: false,
          },
        },
      },
      policies: [],
      investigations: {},
      saveSettings: mockSaveSettings,
      clearIncidentData: jest.fn(),
      deleteProject: jest.fn(),
      loadError: "",
    };
  });

  test("renders generic API Key field, switches providers safely, and tests unsaved credentials", async () => {
    authAPI.testLlmConnection.mockResolvedValue({
      data: {
        ok: true,
        message: "Connected to Google Gemini (gemini-4-hydrogen).",
        latency_ms: 85,
      },
    });

    render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: /LLM Provider/i }));

    // Generic API Key label only (no provider-specific label)
    expect(screen.getByLabelText("API Key")).toBeInTheDocument();
    expect(screen.queryByText(/Groq API Key|Gemini API Key/i)).not.toBeInTheDocument();

    // Never pre-populate stored secret
    const keyInput = screen.getByLabelText("API Key");
    expect(keyInput).toHaveValue("");
    expect(keyInput).toHaveAttribute("placeholder", "Key is configured");

    // Provider options & Groq default
    const providerSelect = screen.getByLabelText("Provider");
    expect(providerSelect).toHaveValue("groq");
    expect(screen.getByLabelText("Model")).toHaveValue("openai/gpt-oss-120b");

    // Switch to Google Gemini -> defaults model to gemini-4-hydrogen and resets configured placeholder
    fireEvent.change(providerSelect, { target: { name: "llm_provider", value: "gemini" } });
    expect(screen.getByLabelText("Model")).toHaveValue("gemini-4-hydrogen");
    expect(screen.getByLabelText("API Key")).toHaveAttribute("placeholder", "Enter an API key");
    expect(screen.getByLabelText("API Key")).toHaveValue("");

    // Enter unsaved Gemini key and test connection without saving
    fireEvent.change(screen.getByLabelText("API Key"), {
      target: { name: "llm_api_key", value: "AIza_unsaved_key_1234" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Test connection/i }));

    await waitFor(() => {
      expect(authAPI.testLlmConnection).toHaveBeenCalledWith({
        llm_provider: "gemini",
        llm_model: "gemini-4-hydrogen",
        llm_api_key: "AIza_unsaved_key_1234",
      });
    });
    expect(
      await screen.findByText("Connected to Google Gemini (gemini-4-hydrogen).")
    ).toBeInTheDocument();
    expect(mockSaveSettings).not.toHaveBeenCalled();

    // Switching back to Groq preserves Groq model and configured placeholder without leaking Gemini key
    fireEvent.change(providerSelect, { target: { name: "llm_provider", value: "groq" } });
    expect(screen.getByLabelText("Model")).toHaveValue("openai/gpt-oss-120b");
    expect(screen.getByLabelText("API Key")).toHaveValue("");
    expect(screen.getByLabelText("API Key")).toHaveAttribute("placeholder", "Key is configured");

    // Switch back to Gemini -> typed draft key stays only with Gemini, then Save changes persists
    fireEvent.change(providerSelect, { target: { name: "llm_provider", value: "gemini" } });
    expect(screen.getByLabelText("API Key")).toHaveValue("AIza_unsaved_key_1234");
    fireEvent.click(screen.getByRole("button", { name: /^Save changes$/i }));

    await waitFor(() => {
      expect(mockSaveSettings).toHaveBeenCalledWith({
        user_email: "oncall@shopeasy.io",
        max_daily_investigations: 20,
        max_total_tokens: 30000,
        llm_provider: "gemini",
        llm_model: "gemini-4-hydrogen",
        llm_api_key: "AIza_unsaved_key_1234",
        input_cost_per_1m_usd: null,
        output_cost_per_1m_usd: null,
        password: undefined,
      });
    });
  });

  test("renders sanitized connection test failure without saving", async () => {
    authAPI.testLlmConnection.mockRejectedValue({
      response: {
        data: {
          detail: "gemini authentication failed for model 'gemini-4-hydrogen'. Check your API key in Settings.",
        },
      },
    });

    render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: /LLM Provider/i }));
    fireEvent.change(screen.getByLabelText("Provider"), {
      target: { name: "llm_provider", value: "gemini" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Test connection/i }));

    expect(
      await screen.findByText(/gemini authentication failed for model 'gemini-4-hydrogen'/i)
    ).toBeInTheDocument();
    expect(mockSaveSettings).not.toHaveBeenCalled();
  });

  test("renders FastAPI validation errors as safe text", async () => {
    authAPI.testLlmConnection.mockRejectedValue({
      response: {
        data: {
          detail: {
            type: "value_error",
            loc: ["body", "llm_model"],
            msg: "Model name is invalid",
            input: "private-model-input",
            ctx: { error: "validation failed" },
            url: "https://errors.pydantic.dev/",
          },
        },
      },
    });

    render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: /LLM Provider/i }));
    fireEvent.click(screen.getByRole("button", { name: /Test connection/i }));

    expect(await screen.findByText("llm_model: Model name is invalid")).toBeInTheDocument();
    expect(screen.queryByText(/private-model-input|validation failed/)).not.toBeInTheDocument();
  });

  test("offers NVIDIA with an editable default model and isolated API key draft", () => {
    render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: /LLM Provider/i }));
    const providerSelect = screen.getByLabelText("Provider");
    fireEvent.change(providerSelect, { target: { name: "llm_provider", value: "nvidia" } });

    expect(screen.getByRole("option", { name: "NVIDIA" })).toBeInTheDocument();
    expect(screen.getByLabelText("Model")).toHaveValue("nvidia/nemotron-3.5-lightning-30b-a3b");
    expect(screen.getByLabelText("Model")).not.toHaveAttribute("readOnly");
    expect(screen.getByLabelText("API Key")).toHaveValue("");
    expect(screen.getByLabelText("API Key")).toHaveAttribute("placeholder", "Enter an API key");
    expect(screen.getByRole("button", { name: /Test connection/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Save changes$/i })).toBeInTheDocument();
  });

  test("shows estimated cost as unavailable when a provider has no verified pricing", () => {
    mockContextValue.investigations = {
      nvidiaRun: { metrics: { estimated_cost_usd: null } },
    };
    render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: /Billing/i }));
    expect(screen.getByText("1 investigations · Unavailable")).toBeInTheDocument();
  });

  test("saves custom per-provider token pricing and accepts high-precision decimals", async () => {
    mockSaveSettings.mockResolvedValue({
      ...mockContextValue.settings,
      llm_provider: "nvidia",
      llm_model: "nvidia/nemotron-3.5-super-vl-120b-a12b",
      llm_providers: {
        ...mockContextValue.settings.llm_providers,
        nvidia: {
          ...mockContextValue.settings.llm_providers.nvidia,
          model: "nvidia/nemotron-3.5-super-vl-120b-a12b",
          input_cost_per_1m_usd: 0.1234567,
          output_cost_per_1m_usd: 0.5,
        },
      },
    });
    render(<Settings />);
    fireEvent.click(screen.getByRole("button", { name: /LLM Provider/i }));
    fireEvent.change(screen.getByLabelText("Provider"), {
      target: { name: "llm_provider", value: "nvidia" },
    });
    const inputRate = screen.getByLabelText(/Input cost \(USD per 1M tokens\)/i);
    const outputRate = screen.getByLabelText(/Output cost \(USD per 1M tokens\)/i);
    expect(inputRate).toHaveAttribute("step", "any");
    expect(outputRate).toHaveAttribute("step", "any");

    fireEvent.change(inputRate, {
      target: { name: "input_cost_per_1m_usd", value: "0.1234567" },
    });
    fireEvent.change(outputRate, {
      target: { name: "output_cost_per_1m_usd", value: "0.5" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Save changes$/i }));

    await waitFor(() => {
      expect(mockSaveSettings).toHaveBeenCalledWith(
        expect.objectContaining({
          llm_provider: "nvidia",
          input_cost_per_1m_usd: 0.1234567,
          output_cost_per_1m_usd: 0.5,
        })
      );
    });
    expect(inputRate).toHaveValue(0.1234567);
    expect(outputRate).toHaveValue(0.5);
  });
});
