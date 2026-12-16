"""Configurable token pricing and deterministic model inference cost estimation."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelPricing:
    """USD cost per 1,000,000 input and output tokens."""

    input_per_1m_usd: float
    output_per_1m_usd: float


# Reference list prices (USD per 1M tokens) for common hosted models.
# Callers can override with exact contract rates via ModelPricing.
DEFAULT_MODEL_PRICING_USD_PER_1M: dict[str, ModelPricing] = {
    "llama-3.3-70b-versatile": ModelPricing(input_per_1m_usd=0.59, output_per_1m_usd=0.79),
    "llama-3.1-8b-instant": ModelPricing(input_per_1m_usd=0.05, output_per_1m_usd=0.08),
    "qwen-qwq-32b": ModelPricing(input_per_1m_usd=0.29, output_per_1m_usd=0.39),
    "mixtral-8x7b-32768": ModelPricing(input_per_1m_usd=0.24, output_per_1m_usd=0.24),
    "gpt-4o-mini": ModelPricing(input_per_1m_usd=0.15, output_per_1m_usd=0.60),
    "gpt-4o": ModelPricing(input_per_1m_usd=2.50, output_per_1m_usd=10.00),
    "gpt-4.1-nano": ModelPricing(input_per_1m_usd=0.10, output_per_1m_usd=0.40),
    "gpt-4.1-mini": ModelPricing(input_per_1m_usd=0.40, output_per_1m_usd=1.60),
    "gpt-4.1": ModelPricing(input_per_1m_usd=2.00, output_per_1m_usd=8.00),
    "claude-3-5-haiku-latest": ModelPricing(input_per_1m_usd=0.80, output_per_1m_usd=4.00),
    "claude-3-5-sonnet-latest": ModelPricing(input_per_1m_usd=3.00, output_per_1m_usd=15.00),
    "claude-3-7-sonnet-latest": ModelPricing(input_per_1m_usd=3.00, output_per_1m_usd=15.00),
    "gemini-2.5-flash": ModelPricing(input_per_1m_usd=0.30, output_per_1m_usd=2.50),
    "gemini-2.5-pro": ModelPricing(input_per_1m_usd=1.25, output_per_1m_usd=10.00),
    "gemini-4-hydrogen": ModelPricing(input_per_1m_usd=1.50, output_per_1m_usd=7.50),
}


def resolve_model_pricing(
    model_name: str | None,
    *,
    custom_pricing: ModelPricing | None = None,
) -> ModelPricing | None:
    """Look up pricing for a model name or return explicit override."""
    if custom_pricing is not None:
        return custom_pricing
    if not model_name:
        return None
    normalized = model_name.strip().lower()
    if normalized in {"deterministic", "rules", "none"}:
        return ModelPricing(input_per_1m_usd=0.0, output_per_1m_usd=0.0)
    if normalized in DEFAULT_MODEL_PRICING_USD_PER_1M:
        return DEFAULT_MODEL_PRICING_USD_PER_1M[normalized]
    for prefix, pricing in DEFAULT_MODEL_PRICING_USD_PER_1M.items():
        if normalized.startswith(prefix):
            return pricing
    return None


def estimate_model_cost_usd(
    model_name: str | None,
    input_tokens: int,
    output_tokens: int,
    *,
    custom_pricing: ModelPricing | None = None,
) -> float | None:
    """Compute USD inference cost from observed token counts, or None if unpriced."""
    if (model_name or "").strip().lower() in {"deterministic", "rules"}:
        return 0.0
    pricing = resolve_model_pricing(model_name, custom_pricing=custom_pricing)
    if pricing is None:
        return None
    cost = (
        (max(0, input_tokens) / 1_000_000.0) * pricing.input_per_1m_usd
        + (max(0, output_tokens) / 1_000_000.0) * pricing.output_per_1m_usd
    )
    return round(cost, 8)
