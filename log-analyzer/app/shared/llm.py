"""Shared LangChain hosted chat-model configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from langchain.chat_models import init_chat_model
from langchain_core.language_models.chat_models import BaseChatModel
from pydantic import BaseModel

DEFAULT_LLM_PROVIDER = "groq"
DEFAULT_LLM_MODEL = "openai/gpt-oss-120b"
GROQ_OPENAI_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_LLM_TIMEOUT_SECONDS = 30.0
DEFAULT_LLM_TEMPERATURE = 0.0
DEFAULT_LLM_MAX_TOKENS = 1200

_PROVIDER_API_KEY_ENV_VARS = {
    "groq": "GROQ_API_KEY",
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "google_genai": "GOOGLE_API_KEY",
    "google_vertexai": "GOOGLE_APPLICATION_CREDENTIALS",
}


@dataclass(frozen=True)
class LLMSettings:
    """Validated configuration for the shared hosted LangChain chat model."""

    provider: str = DEFAULT_LLM_PROVIDER
    model: str = DEFAULT_LLM_MODEL
    timeout_seconds: float = DEFAULT_LLM_TIMEOUT_SECONDS
    temperature: float = DEFAULT_LLM_TEMPERATURE
    max_tokens: int = DEFAULT_LLM_MAX_TOKENS
    api_key: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        provider = str(self.provider or "").strip().lower()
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
        cleaned_key = self.api_key.strip() if isinstance(self.api_key, str) and self.api_key.strip() else None
        object.__setattr__(self, "provider", provider)
        object.__setattr__(self, "model", model)
        object.__setattr__(self, "api_key", cleaned_key)


def configured_llm_settings() -> LLMSettings:
    """Load hosted LLM configuration from environment variables."""
    return LLMSettings(
        provider=os.getenv("LLM_PROVIDER", DEFAULT_LLM_PROVIDER),
        model=os.getenv("LLM_MODEL", DEFAULT_LLM_MODEL),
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


def has_llm_credentials(settings: LLMSettings | None = None) -> bool:
    """Return True if credentials appear configured for the selected provider."""
    resolved = settings or configured_llm_settings()
    if resolved.api_key:
        return True
    env_var = _PROVIDER_API_KEY_ENV_VARS.get(resolved.provider)
    return bool(env_var and os.getenv(env_var, "").strip())


def get_chat_model(
    settings: LLMSettings | None = None,
    *,
    temperature: float | None = None,
    timeout: float | None = None,
    max_tokens: int | None = None,
    max_retries: int | None = None,
) -> BaseChatModel:
    """Instantiate the shared LangChain hosted chat model."""
    resolved = settings or configured_llm_settings()
    model_provider = resolved.provider
    kwargs: dict[str, Any] = {
        "model": resolved.model,
        "model_provider": model_provider,
        "temperature": resolved.temperature if temperature is None else temperature,
        "timeout": resolved.timeout_seconds if timeout is None else timeout,
        "max_tokens": resolved.max_tokens if max_tokens is None else max_tokens,
    }
    if resolved.provider == "groq":
        kwargs["model_provider"] = "openai"
        kwargs["base_url"] = os.getenv("GROQ_BASE_URL", GROQ_OPENAI_BASE_URL)
        groq_key = resolved.api_key or os.getenv("GROQ_API_KEY", "").strip() or None
        if groq_key:
            kwargs["api_key"] = groq_key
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
