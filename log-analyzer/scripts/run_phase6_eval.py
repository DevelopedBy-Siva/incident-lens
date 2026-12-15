#!/usr/bin/env python3
"""Run the Phase 6 held-out evaluation suite (local dry-run or explicit real-model run)."""

from __future__ import annotations

import argparse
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

from app.evaluation.dataset import DEFAULT_LANGSMITH_DATASET_NAME
from app.evaluation.pricing import ModelPricing
from app.evaluation.runner import WORKFLOW_REPETITIONS, run_phase6_evaluation


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "IncidentLens Phase 6 evaluation runner across deterministic (1x), "
            "single_call_llm (3x), and agentic (3x) workflows on the 12 held-out scenarios."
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
        "--publish-langsmith",
        action="store_true",
        help="Sync dataset and publish runs/evaluator scores to LangSmith.",
    )
    parser.add_argument(
        "--workflows",
        nargs="+",
        choices=list(WORKFLOW_REPETITIONS.keys()),
        default=list(WORKFLOW_REPETITIONS.keys()),
        help="Workflows to evaluate.",
    )
    parser.add_argument(
        "--dataset-name",
        default=DEFAULT_LANGSMITH_DATASET_NAME,
        help="LangSmith dataset name.",
    )
    parser.add_argument(
        "--experiment-prefix",
        default="phase6-held-out",
        help="Prefix for LangSmith experiment names.",
    )
    parser.add_argument(
        "--input-cost-per-1m",
        type=float,
        default=None,
        help="Optional override USD cost per 1M input tokens.",
    )
    parser.add_argument(
        "--output-cost-per-1m",
        type=float,
        default=None,
        help="Optional override USD cost per 1M output tokens.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=None,
        help="Destination path for machine-readable JSON results.",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=None,
        help="Destination path for Markdown comparison report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    dry_run = not args.real

    if (args.input_cost_per_1m is None) ^ (args.output_cost_per_1m is None):
        raise SystemExit("Provide both --input-cost-per-1m and --output-cost-per-1m together.")

    custom_pricing = (
        ModelPricing(
            input_per_1m_usd=args.input_cost_per_1m,
            output_per_1m_usd=args.output_cost_per_1m,
        )
        if args.input_cost_per_1m is not None and args.output_cost_per_1m is not None
        else None
    )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    default_dir = ROOT / "evals" / "results"
    output_json = args.output_json or (default_dir / f"phase6_{stamp}.json")
    output_md = args.output_md or (default_dir / f"phase6_{stamp}.md")

    payload = run_phase6_evaluation(
        workflows=tuple(args.workflows),
        dry_run=dry_run,
        confirm_paid_run=args.confirm_paid_run,
        publish_langsmith=args.publish_langsmith,
        dataset_name=args.dataset_name,
        experiment_prefix=args.experiment_prefix,
        custom_pricing=custom_pricing,
        output_json_path=output_json,
        output_md_path=output_md,
    )

    print(payload["comparison_report_markdown"])
    print(f"\nSaved JSON artifact: {output_json}")
    print(f"Saved Markdown report: {output_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
