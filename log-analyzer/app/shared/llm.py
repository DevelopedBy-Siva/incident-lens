"""Shared multi-provider LLM configuration, adapters, and reliability helpers."""

from __future__ import annotations

import os
import random
import re
import time
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

from langchain.chat_models import init_chat_model
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import HumanMessage
from pydantic import BaseModel, SecretStr

from app.shared.gemini_interactions import (
    DEFAULT_GEMINI_MODEL,
    GeminiInteractionsChatModel,
)
from app.shared.langsmith import sanitize_sensitive_text

DEFAULT_LLM_PROVIDER = "groq"
DEFAULT_LLM_MODEL = "openai/gpt-oss-120b"
GROQ_OPENAI_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_NVIDIA_MODEL = "nvidia/nemotron-3.5-lightning-30b-a3b"
NVIDIA_OPENAI_BASE_URL = "https://integrate.api.nvidia.com/v1"
NVIDIA_MAX_OUTPUT_TOKENS = 16_384
DEFAULT_LLM_TIMEOUT_SECONDS = 30.0
DEFAULT_INVESTIGATION_LLM_TIMEOUT_SECONDS = 60.0
MIN_INVESTIGATION_CALL_TIMEOUT_SECONDS = 5.0
MIN_TIMEOUT_RETRY_REMAINING_SECONDS = 15.0
DEFAULT_LLM_TEMPERATURE = 0.0
DEFAULT_LLM_MAX_TOKENS = 2200

SUPPORTED_PROJECT_LLM_PROVIDERS: dict[str, dict[str, str]] = {
    "groq": {
        "label": "Groq",
        "default_model": DEFAULT_LLM_MODEL,
    },
    "gemini": {
        "label": "Google Gemini",
        "default_model": DEFAULT_GEMINI_MODEL,
    },
    "nvidia": {
        "label": "NVIDIA",
        "default_model": DEFAULT_NVIDIA_MODEL,
    },
}

_PROVIDER_ALIASES = {
    "groq": "groq",
    "gemini": "gemini",
    "google": "gemini",
    "google_gemini": "gemini",
    "google-gemini": "gemini",
    "google gemini": "gemini",
    "nvidia": "nvidia",
}

_PROVIDER_API_KEY_ENV_VARS: dict[str, tuple[str, ...]] = {
    "groq": ("GROQ_API_KEY",),
    "gemini": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
    "nvidia": ("NVIDIA_API_KEY",),
    "openai": ("OPENAI_API_KEY",),
    "anthropic": ("ANTHROPIC_API_KEY",),
    "google_genai": ("GOOGLE_API_KEY",),
    "google_vertexai": ("GOOGLE_APPLICATION_CREDENTIALS",),
}


def normalize_project_llm_provider(value: str | None) -> str:
    """Normalize project-selectable LLM provider names without silent cross-provider fallback."""
    cleaned = str(value or "").strip().lower()
    if not cleaned:
        return DEFAULT_LLM_PROVIDER
    normalized = _PROVIDER_ALIASES.get(cleaned)
    if normalized is None:
        raise ValueError("Supported LLM providers are 'groq', 'gemini', and 'nvidia'.")
    return normalized


def default_model_for_provider(provider: str | None) -> str:
    """Return the default model ID configured for a supported provider."""
    normalized = _PROVIDER_ALIASES.get(str(provider or "").strip().lower(), DEFAULT_LLM_PROVIDER)
    return SUPPORTED_PROJECT_LLM_PROVIDERS[normalized]["default_model"]


def extract_project_llm_providers(cfg: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Return isolated per-provider {model, api_key} entries from ProjectIntegration.config_json."""
    raw = dict(cfg or {})
    legacy_raw_provider = str(raw.get("provider") or DEFAULT_LLM_PROVIDER).strip().lower()
    legacy_provider = _PROVIDER_ALIASES.get(legacy_raw_provider, DEFAULT_LLM_PROVIDER)
    legacy_model = str(raw.get("model") or "").strip()
    legacy_key = str(raw.get("api_key") or "").strip()

    stored_providers = raw.get("providers") if isinstance(raw.get("providers"), dict) else {}
    result: dict[str, dict[str, Any]] = {}
    for prov_id, meta in SUPPORTED_PROJECT_LLM_PROVIDERS.items():
        entry = stored_providers.get(prov_id) if isinstance(stored_providers.get(prov_id), dict) else {}
        model = str(entry.get("model") or "").strip()
        api_key = str(entry.get("api_key") or "").strip()
        if not model and prov_id == legacy_provider and legacy_model:
            model = legacy_model
        if not api_key and prov_id == legacy_provider and legacy_key and prov_id not in stored_providers:
            api_key = legacy_key
        prov_out: dict[str, Any] = {"model": model or meta["default_model"]}
        for price_key in ("input_cost_per_1m_usd", "output_cost_per_1m_usd"):
            try:
                price = float(entry[price_key])
            except (KeyError, TypeError, ValueError):
                continue
            if price >= 0:
                prov_out[price_key] = price
        if api_key:
            prov_out["api_key"] = api_key
        result[prov_id] = prov_out
    return result


@dataclass(frozen=True)
class LLMSettings:
    """Validated configuration for the shared hosted LLM model."""

    provider: str = DEFAULT_LLM_PROVIDER
    model: str = DEFAULT_LLM_MODEL
    timeout_seconds: float = DEFAULT_LLM_TIMEOUT_SECONDS
    temperature: float = DEFAULT_LLM_TEMPERATURE
    max_tokens: int = DEFAULT_LLM_MAX_TOKENS
    input_cost_per_1m_usd: float | None = None
    output_cost_per_1m_usd: float | None = None
    api_key: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        raw_provider = str(self.provider or "").strip().lower()
        provider = _PROVIDER_ALIASES.get(raw_provider, raw_provider)
        model = str(self.model or "").strip()
        if not provider:
            raise ValueError("LLM_PROVIDER cannot be empty")
        if not model:
            raise ValueError("LLM_MODEL cannot be empty")
        if self.timeout_seconds <= 0:
            raise ValueError("LLM_TIMEOUT_SECONDS must be positive")
        if not 0.0 <= self.temperature <= 2.0:
            raise ValueError("LLM_TEMPERATURE must be between 0.0 and 2.0")
        if self.max_tokens <= 0:
            raise ValueError("LLM_MAX_TOKENS must be positive")
        cleaned_key = (
            self.api_key.strip() if isinstance(self.api_key, str) and self.api_key.strip() else None
        )
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "model", model)
        object.__setattr__(self, "api_key", cleaned_key)


def env_llm_timeout_seconds() -> float | None:
    """Return explicit positive LLM_TIMEOUT_SECONDS environment override, if set."""
    raw = os.getenv("LLM_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return None
    try:
        parsed = float(raw)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def compute_investigation_call_timeout(
    settings: LLMSettings,
    *,
    remaining_seconds: float,
    finalize_without_tools: bool = False,
) -> float:
    """Compute a budget-aware per-call timeout bounded by remaining wall-clock budget."""
    env_override = env_llm_timeout_seconds()
    if env_override is not None:
        base_cap = env_override
    elif abs(float(settings.timeout_seconds) - DEFAULT_LLM_TIMEOUT_SECONDS) > 1e-6:
        base_cap = max(float(settings.timeout_seconds), 45.0) if finalize_without_tools else float(settings.timeout_seconds)
    else:
        base_cap = DEFAULT_INVESTIGATION_LLM_TIMEOUT_SECONDS

    rem = max(0.1, float(remaining_seconds))
    if rem > MIN_INVESTIGATION_CALL_TIMEOUT_SECONDS + 1.5:
        available = max(MIN_INVESTIGATION_CALL_TIMEOUT_SECONDS, rem - 1.5)
    else:
        available = rem
    return round(min(base_cap, available), 3)


def configured_llm_settings() -> LLMSettings:
    """Load hosted LLM configuration from environment variables (CLI/dev fallback only)."""
    raw_provider = os.getenv("LLM_PROVIDER", DEFAULT_LLM_PROVIDER).strip().lower()
    provider = _PROVIDER_ALIASES.get(raw_provider, raw_provider) or DEFAULT_LLM_PROVIDER
    default_model = (
        SUPPORTED_PROJECT_LLM_PROVIDERS[provider]["default_model"]
        if provider in SUPPORTED_PROJECT_LLM_PROVIDERS
        else DEFAULT_LLM_MODEL
    )
    return LLMSettings(
        provider=provider,
        model=os.getenv("LLM_MODEL", default_model),
        timeout_seconds=float(
            os.getenv("LLM_TIMEOUT_SECONDS", str(DEFAULT_LLM_TIMEOUT_SECONDS)).strip()
        ),
        temperature=float(
            os.getenv("LLM_TEMPERATURE", str(DEFAULT_LLM_TEMPERATURE)).strip()
        ),
        max_tokens=int(
            os.getenv("LLM_MAX_TOKENS", str(DEFAULT_LLM_MAX_TOKENS)).strip()
        ),
        api_key=os.getenv("LLM_API_KEY") or None,
    )


def provider_env_api_key(provider: str) -> str | None:
    """Return environment credential strictly for the requested provider, if set."""
    env_vars = _PROVIDER_API_KEY_ENV_VARS.get(str(provider or "").strip().lower(), ())
    for var_name in env_vars:
        val = os.getenv(var_name, "").strip()
        if val:
            return val
    return None


def has_llm_credentials(settings: LLMSettings | None = None) -> bool:
    """Return True if credentials appear configured for the selected provider."""
    resolved = settings or configured_llm_settings()
    if resolved.api_key:
        return True
    return bool(provider_env_api_key(resolved.provider))


def supports_structured_output(provider: str | None) -> bool:
    """Return True if the provider's native json_schema structured output is reliable."""
    normalized = _PROVIDER_ALIASES.get(str(provider or "").strip().lower(), str(provider or "").strip().lower())
    # NVIDIA NIM models frequently hit LengthFinishReasonError on OpenAI json_schema mode;
    # plain JSON prompting + schema validation is far more reliable there.
    return normalized != "nvidia"


def get_chat_model(
    settings: LLMSettings | None = None,
    *,
    temperature: float | None = None,
    timeout: float | None = None,
    max_tokens: int | None = None,
    max_retries: int | None = None,
    reasoning_budget: int | None = None,
) -> BaseChatModel:
    """Instantiate the shared LangChain chat model adapter for the selected provider."""
    resolved = settings or configured_llm_settings()
    resolved_temp = resolved.temperature if temperature is None else temperature
    resolved_timeout = resolved.timeout_seconds if timeout is None else timeout
    resolved_max_tokens = resolved.max_tokens if max_tokens is None else max_tokens

    if resolved.provider == "gemini":
        gemini_key = resolved.api_key or provider_env_api_key("gemini")
        if not gemini_key:
            raise ValueError(
                "Google Gemini API key is not configured. Configure it in Settings."
            )
        return GeminiInteractionsChatModel(
            model_name=resolved.model,
            api_key=SecretStr(gemini_key),
            temperature=resolved_temp,
            max_output_tokens=resolved_max_tokens,
            timeout_seconds=resolved_timeout,
            base_url=os.getenv("GEMINI_BASE_URL", "").strip() or None,
        )

    model_provider = resolved.provider
    if resolved.provider == "nvidia":
        model_provider = "openai"
        # NVIDIA's NIM API uses the OpenAI Chat Completions wire format. Keep its
        # model-specific reasoning options isolated from Groq and other providers.
        resolved_max_tokens = min(resolved_max_tokens, NVIDIA_MAX_OUTPUT_TOKENS)
    kwargs: dict[str, Any] = {
        "model": resolved.model,
        "model_provider": model_provider,
        "temperature": resolved_temp,
        "timeout": resolved_timeout,
        "max_tokens": resolved_max_tokens,
    }
    if resolved.provider == "groq":
        kwargs["model_provider"] = "openai"
        kwargs["base_url"] = os.getenv("GROQ_BASE_URL", GROQ_OPENAI_BASE_URL)
        groq_key = resolved.api_key or provider_env_api_key("groq")
        if groq_key:
            kwargs["api_key"] = groq_key
        if "gpt-oss" in resolved.model.lower():
            # Keep reasoning concise so structured JSON outputs fit under Groq TPM/token caps.
            kwargs["model_kwargs"] = {"reasoning_effort": "low"}
    elif resolved.provider == "nvidia":
        nvidia_key = resolved.api_key or provider_env_api_key("nvidia")
        if not nvidia_key:
            raise ValueError("NVIDIA API key is not configured. Configure it in Settings.")
        kwargs["api_key"] = nvidia_key
        kwargs["base_url"] = NVIDIA_OPENAI_BASE_URL
        resolved_reasoning_budget = (
            max(0, int(reasoning_budget))
            if reasoning_budget is not None
            else (min(1_024, max(0, resolved_max_tokens // 4)) if resolved_max_tokens > 256 else 0)
        )
        kwargs["extra_body"] = {
            "chat_template_kwargs": {"enable_thinking": resolved_reasoning_budget > 0},
            "reasoning_budget": resolved_reasoning_budget,
        }
    elif resolved.api_key:
        kwargs["api_key"] = resolved.api_key
    if max_retries is not None:
        kwargs["max_retries"] = max_retries
    return init_chat_model(**kwargs)


def get_structured_chat_model(
    schema: type[BaseModel],
    settings: LLMSettings | None = None,
    **kwargs: Any,
) -> Any:
    """Return a chat model runnable bound to a strict Pydantic output schema."""
    return get_chat_model(settings, **kwargs).with_structured_output(schema)


def bind_tools(model: BaseChatModel, tools: list[Any]) -> Any:
    """Bind investigation tools to a LangChain chat model."""
    return model.bind_tools(tools)


def _normalize_total_tokens(
    *,
    inp: int,
    out: int,
    reasoning: int,
    cached: int,
    raw_total: int,
) -> int:
    """Compute total tokens without double-counting reasoning or cached subsets."""
    base = inp + out
    if raw_total <= 0:
        return base
    if inp == 0 and out == 0:
        return raw_total
    # Providers report cached inside input_tokens and reasoning inside output_tokens.
    # Guard against double-counting if a provider's total_tokens adds them again.
    if cached > 0 and raw_total == base + cached:
        return base
    if reasoning > 0 and reasoning <= out and raw_total == base + reasoning:
        return base
    if cached > 0 and reasoning > 0 and reasoning <= out and raw_total == base + cached + reasoning:
        return base
    return raw_total


def extract_token_usage(raw_message: Any) -> dict[str, int]:
    """Normalize input, output, reasoning, cached, and total tokens across providers."""
    usage = getattr(raw_message, "usage_metadata", None)
    if isinstance(usage, dict):
        inp = max(0, int(usage.get("input_tokens") or 0))
        out = max(0, int(usage.get("output_tokens") or 0))
        in_details = usage.get("input_token_details") or {}
        out_details = usage.get("output_token_details") or {}
        cached = max(0, int(in_details.get("cache_read") or 0)) if isinstance(in_details, dict) else 0
        reasoning = max(0, int(out_details.get("reasoning") or 0)) if isinstance(out_details, dict) else 0
        raw_total = max(0, int(usage.get("total_tokens") or 0))
        total = _normalize_total_tokens(
            inp=inp,
            out=out,
            reasoning=reasoning,
            cached=cached,
            raw_total=raw_total,
        )
        return {
            "input_tokens": inp,
            "output_tokens": out,
            "reasoning_tokens": reasoning,
            "cached_tokens": cached,
            "total_tokens": total,
        }

    response_meta = getattr(raw_message, "response_metadata", None)
    if isinstance(response_meta, dict):
        token_usage = response_meta.get("token_usage") or response_meta.get("usage") or {}
        if isinstance(token_usage, dict):
            inp = max(
                0,
                int(
                    token_usage.get("prompt_tokens")
                    or token_usage.get("input_tokens")
                    or token_usage.get("total_input_tokens")
                    or 0
                ),
            )
            out = max(
                0,
                int(
                    token_usage.get("completion_tokens")
                    or token_usage.get("output_tokens")
                    or token_usage.get("total_output_tokens")
                    or 0
                ),
            )
            reasoning = max(
                0,
                int(
                    token_usage.get("total_thought_tokens")
                    or (token_usage.get("completion_tokens_details") or {}).get("reasoning_tokens")
                    or 0
                ),
            )
            cached = max(
                0,
                int(
                    token_usage.get("total_cached_tokens")
                    or (token_usage.get("prompt_tokens_details") or {}).get("cached_tokens")
                    or 0
                ),
            )
            raw_total = max(0, int(token_usage.get("total_tokens") or 0))
            total = _normalize_total_tokens(
                inp=inp,
                out=out,
                reasoning=reasoning,
                cached=cached,
                raw_total=raw_total,
            )
            return {
                "input_tokens": inp,
                "output_tokens": out,
                "reasoning_tokens": reasoning,
                "cached_tokens": cached,
                "total_tokens": total,
            }
    return {
        "input_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "cached_tokens": 0,
        "total_tokens": 0,
    }


def _is_timeout_llm_error(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError):
        return True
    name_lower = type(exc).__name__.lower()
    err_lower = str(exc).lower()
    return (
        "timeout" in name_lower
        or "timed out" in name_lower
        or "timeout" in err_lower
        or "timed out" in err_lower
    )


def _is_retryable_llm_error(exc: Exception) -> bool:
    err_lower = str(exc).lower()
    if any(
        token in err_lower
        for token in (
            "rate limit",
            "429",
            "resource_exhausted",
            "too many requests",
            "quota",
            "500",
            "502",
            "503",
            "504",
            "service unavailable",
            "temporarily unavailable",
            "overloaded",
            "connection error",
        )
    ):
        return True
    status_code = getattr(exc, "status_code", None)
    return status_code in {429, 500, 502, 503, 504}


def invoke_with_backoff(
    runnable: Any,
    messages: list[Any],
    *,
    config: Any,
    timeout_seconds: float,
    started_at_monotonic: float,
    max_retries: int = 3,
    max_timeout_retries: int = 1,
    rebuild_runnable: Any | None = None,
) -> Any:
    """Invoke a runnable with bounded single-layer retries gated by remaining wall-clock budget."""
    active_runnable = runnable
    timeout_retries_used = 0
    for attempt in range(max_retries + 1):
        try:
            return active_runnable.invoke(messages, config=config)
        except Exception as exc:
            remaining = timeout_seconds - (perf_counter() - started_at_monotonic)
            if _is_timeout_llm_error(exc):
                if (
                    attempt >= max_retries
                    or timeout_retries_used >= max_timeout_retries
                    or remaining < MIN_TIMEOUT_RETRY_REMAINING_SECONDS
                ):
                    raise
                timeout_retries_used += 1
                wait_s = min(2.0, 0.75 + random.uniform(0.0, 0.5))
                if remaining - wait_s < MIN_TIMEOUT_RETRY_REMAINING_SECONDS - 2.0:
                    raise
                time.sleep(wait_s)
                if callable(rebuild_runnable):
                    next_rem = timeout_seconds - (perf_counter() - started_at_monotonic)
                    if next_rem <= 1.0:
                        raise
                    active_runnable = rebuild_runnable(max(1.0, next_rem - 1.5))
                continue
            if attempt >= max_retries or not _is_retryable_llm_error(exc):
                raise
            err_lower = str(exc).lower()
            match = re.search(
                r"(?:try again|retry)\s+(?:in|after)\s+([0-9]+(?:\.[0-9]+)?)s",
                err_lower,
            )
            if match:
                wait_s = float(match.group(1)) + 0.5
            else:
                wait_s = min(12.0, (1.25 * (2**attempt)) + random.uniform(0.0, 0.5))
            if 0.0 < wait_s <= min(62.0, max(0.0, remaining - 5.0)):
                time.sleep(wait_s)
                if callable(rebuild_runnable):
                    next_rem = timeout_seconds - (perf_counter() - started_at_monotonic)
                    if next_rem > 1.0:
                        active_runnable = rebuild_runnable(max(1.0, next_rem - 1.5))
                continue
            raise


# Keep the established helper name available to callers.
invoke_with_tpm_backoff = invoke_with_backoff


def is_structured_output_error(exc: Exception) -> bool:
    """Return True if a provider rejected or truncated structured JSON formatting."""
    err_lower = str(exc).lower()
    return any(
        marker in err_lower
        for marker in (
            "failed to validate json",
            "failed to generate json",
            "response_format",
            "max completion tokens",
            "json schema",
            "structured output",
        )
    )


def normalize_llm_error(
    exc: Exception,
    *,
    provider: str,
    model: str,
    extra_secrets: tuple[str, ...] = (),
) -> str:
    """Normalize provider/SDK exceptions into concise, secret-free error messages."""
    raw_msg = sanitize_sensitive_text(str(exc), extra_secrets=extra_secrets)
    lowered = raw_msg.lower()
    status_code = getattr(exc, "status_code", None)

    if (
        status_code in {401, 403}
        or "invalid api key" in lowered
        or "api_key_invalid" in lowered
        or "incorrect api key" in lowered
        or "authentication" in lowered
        or "permission denied" in lowered
        or "unauthorized" in lowered
    ):
        return f"{provider} authentication failed for model '{model}'. Check your API key in Settings."
    if (
        status_code == 404
        or ("model" in lowered and ("not found" in lowered or "does not exist" in lowered or "not supported" in lowered))
    ):
        return f"Model '{model}' is unavailable or unsupported for provider '{provider}': {raw_msg[:240]}"
    if status_code == 429 or "rate limit" in lowered or "resource_exhausted" in lowered or "429" in lowered:
        return f"{provider} rate limit exceeded for model '{model}': {raw_msg[:260]}"
    if "timeout" in lowered or "timed out" in lowered:
        return f"{type(exc).__name__}: {provider} request timed out for model '{model}'."
    return f"{type(exc).__name__}: {raw_msg[:300]}"


def test_llm_connection(
    settings: LLMSettings,
    *,
    extra_secrets: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Run a lightweight inference call to validate provider, model, and credentials."""
    started = perf_counter()
    model = get_chat_model(
        settings,
        timeout=min(15.0, settings.timeout_seconds),
        max_tokens=128,
        max_retries=0,
    )
    response = model.invoke([HumanMessage(content="Reply with OK.")])
    latency_ms = round((perf_counter() - started) * 1000.0, 2)
    usage = extract_token_usage(response)
    reply_text = str(getattr(response, "content", "") or "").strip()
    return {
        "ok": True,
        "provider": settings.provider,
        "model": settings.model,
        "latency_ms": latency_ms,
        "message": f"Connected to {SUPPORTED_PROJECT_LLM_PROVIDERS.get(settings.provider, {}).get('label', settings.provider)} ({settings.model}).",
        "sample_output": sanitize_sensitive_text(reply_text[:80], extra_secrets=extra_secrets),
        "usage": usage,
    }
