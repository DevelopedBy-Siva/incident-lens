#!/usr/bin/env python3
"""Run the comparative offline evaluation (30 scenarios x 3 modes = 90 runs)."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
    load_dotenv(ROOT.parent / ".env")
except Exception:
    pass

from app.evaluation.comparative_runner import COMPARATIVE_WORKFLOWS, run_comparative_evaluation
from app.serving.agentic_investigator import MAX_TOTAL_TOKENS
from app.shared.llm import LLMSettings, configured_llm_settings, provider_env_api_key


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "IncidentLens comparative evaluation across deterministic, "
            "single_call, and agentic modes on the selected fixture cohort."
        )
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Run locally with mocked LLMs for zero-cost verification (default).",
    )
    mode_group.add_argument(
        "--real",
        action="store_true",
        help="Execute against the configured hosted LLM API (requires --confirm-paid-run).",
    )
    parser.add_argument(
        "--confirm-paid-run",
        action="store_true",
        help="Explicit authorization required before executing real paid LLM API calls.",
    )
    parser.add_argument(
        "--split",
        choices=["all", "dev", "held_out", "new_evaluation"],
        default="all",
        help="Scenario cohort to evaluate (all includes 18 dev, 12 held_out, and 70 new cases).",
    )
    parser.add_argument(
        "--workflows",
        nargs="+",
        choices=["deterministic", "single_call", "single_call_llm", "agentic"],
        default=list(COMPARATIVE_WORKFLOWS),
        help="Workflow modes to evaluate.",
    )
    parser.add_argument(
        "--repetitions",
        type=int,
        default=1,
        help="Repetitions per scenario per selected workflow (default: 1).",
    )
    parser.add_argument(
        "--provider",
        default=None,
        help="LLM provider override (e.g. nvidia, groq, gemini).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="LLM model ID override (e.g. nvidia/nemotron-3.5-super-vl-120b-a12b).",
    )
    parser.add_argument(
        "--llm-timeout-seconds",
        type=float,
        default=60.0,
        help="Per-call LLM timeout in seconds (default: 60.0).",
    )
    parser.add_argument(
        "--max-total-tokens",
        type=int,
        default=MAX_TOTAL_TOKENS,
        help="Agentic total token budget per run (default: 30000).",
    )
    parser.add_argument(
        "--pace-seconds",
        type=float,
        default=None,
        help="Sleep seconds between LLM-backed runs (default: 0.0 dry-run, 2.0 real).",
    )
    parser.add_argument(
        "--resume",
        action="store_true",
        help="Resume from existing --output-jsonl checkpoint, skipping recorded runs.",
    )
    parser.add_argument(
        "--retry-upstream-errors",
        action="store_true",
        help="With --resume, re-run checkpointed entries whose execution_status != completed.",
    )
    parser.add_argument(
        "--output-jsonl",
        type=Path,
        default=None,
        help="Destination JSONL path for incremental per-run checkpoints.",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=None,
        help="Destination Markdown summary report path.",
    )
    parser.add_argument(
        "--output-csv",
        type=Path,
        default=None,
        help="Destination CSV summary path.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    dry_run = not args.real
    base_settings = configured_llm_settings()
    provider = (args.provider or base_settings.provider).strip().lower()
    model = args.model or base_settings.model
    if args.llm_timeout_seconds > 0:
        os.environ["LLM_TIMEOUT_SECONDS"] = str(args.llm_timeout_seconds)

    resolved_api_key = (
        provider_env_api_key(provider)
        if args.provider and provider != base_settings.provider
        else base_settings.api_key
    )
    settings = LLMSettings(
        provider=provider,
        model=model,
        timeout_seconds=args.llm_timeout_seconds,
        temperature=base_settings.temperature,
        max_tokens=base_settings.max_tokens,
        api_key=resolved_api_key,
    )
    pace_seconds = (
        args.pace_seconds
        if args.pace_seconds is not None
        else (0.0 if dry_run else 2.0)
    )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    default_dir = ROOT / "evals" / "results"
    output_jsonl = args.output_jsonl or (default_dir / f"comparative_{stamp}.jsonl")
    output_md = args.output_md or (default_dir / f"comparative_{stamp}.md")
    output_csv = args.output_csv or (default_dir / f"comparative_{stamp}.csv")

    payload = run_comparative_evaluation(
        split=args.split,
        workflows=tuple(args.workflows),
        repetitions=args.repetitions,
        dry_run=dry_run,
        confirm_paid_run=args.confirm_paid_run,
        settings=settings,
        max_total_tokens=args.max_total_tokens,
        pace_seconds=pace_seconds,
        resume=args.resume,
        retry_upstream_errors=args.retry_upstream_errors,
        output_jsonl_path=output_jsonl,
        output_md_path=output_md,
        output_csv_path=output_csv,
    )

    print(payload["comparison_report_markdown"])
    print(f"\nSaved JSONL checkpoint: {output_jsonl}")
    print(f"Saved Markdown summary: {output_md}")
    print(f"Saved CSV summary: {output_csv}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
