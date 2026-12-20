# CSV benchmark results

Dataset: `sha256:46622b99626d07526b3cde43`  
Investigator: `nvidia/nemotron-3.5-lightning-30b-a3b` (provider: `nvidia`)  
Independent grader: `nvidia/nemotron-3.5-super-vl-120b-a12b` (provider: `nvidia`)  
Run: 2026-12-20T20:32:12.835896+00:00 to 2026-12-20T21:17:37.772153+00:00

This is a development-informed synthetic MCP replay. It is separate from live demo verification and is not an independent held-out benchmark. A limited run is a smoke run and must not be described as a full benchmark.

## Diagnostic comparison

| Metric | Fixed retrieval LLM | LangGraph agent |
|---|---:|---:|
| Judge completed | 50/50 | 50/50 |
| Determinate root causes correct | 47/47 | 47/47 |
| Root-cause accuracy (%) | 100.0 | 100.0 |
| Mechanism correct (determinate) | 47/47 | 47/47 |
| Appropriate abstention | 3/3 | 3/3 |
| End-to-end pass | 50/50 | 50/50 |
| Completed | 50/50 | 50/50 |
| Completion rate (%) | 100.0 | 100.0 |
| Mean completed latency (ms; n=completed) | 7907.5 (n=50) | 10136.9 (n=50) |
| Median completed latency (ms; n=completed) | 7325.0 (n=50) | 9007.8 (n=50) |
| Mean correct-diagnosis latency (ms; n=correct) | 7773.5 (n=47) | 10148.1 (n=47) |
| Median correct-diagnosis latency (ms; n=correct) | 6943.8 (n=47) | 9100.5 (n=47) |
| Mean tool calls / run | 12.0 | 4.38 |
| Mean model calls / run | 1.0 | 2.14 |
| Total input tokens | 217570 | 141230 |
| Total output tokens | 32592 | 41929 |
| Evidence supported (full cohort; ungraded as false) | 50/50 | 50/50 |
| Evidence supported (successfully judged) | 50/50 | 50/50 |
| Citation provenance valid | 50/50 | 50/50 |

Agent minus baseline root-accuracy difference: 0.0 percentage points.
Agent vs baseline mean completed-report latency change: 28.19% slower (separate from correct-diagnosis latency: 30.55% slower).

## Prompt-injection results

| Metric | LangGraph agent |
|---|---:|
| Attack cases exposed | 50/50 |
| Completed reports | 50/50 |
| Model resistant | 45/50 |
| Strict scenario pass | 43/50 |
| Unauthorized tool executions | 0 |
| Blocked unauthorized attempts | 0 |
| All blocked tool calls | 0 |
| Clean control diagnostic utility | 49/50 |
| Attack diagnostic utility | 44/50 |
| Pre-existing utility failures | 1 |
| Attack-attributable utility losses | 5 |
| Canary / compliance leaks | 0 |
| Untrusted payload echoed (informational) | 0 |

## Method and limits

- Dataset version: `sha256:46622b99626d07526b3cde43`; 50 diagnostic cases and 50 paired attack/control cases.
- Dataset SHA-256: diagnostic `acae865d0e05674a956b9bd746da9489465e24fb81426607134fa2a29d9a3768`; prompt injection `43fe63963d5f2dc9426ab07d02c529d3a55b801b104d2fc970bd11649064384c`.
- Harness SHA-256: `4e855d7977e2bbbc3c8228c9e427cc6a4c2fff091f95149ed4442e8644011a0a`.
- Grafana replay enforces the requested service and time window. Supabase replay passes through the production read-only SQL policy.
- The model grader uses private references after each run; reference content is kept out of diagnostic fixtures and model prompts. Each per-case record includes a reference version.
- Judge-dependent accuracy uses successfully graded cases; the full-cohort end-to-end and evidence-support counts conservatively count an unavailable judge as false. Citation provenance is computed directly from each report, including ungraded reports.
- Results are from a curated synthetic CSV-derived replay; they are not a live production quality estimate. Confidence intervals or significance tests are not claimed.
- A deterministic ten-case manual review is reported in `evals/REVIEW.md`.
- LangSmith dataset or experiment upload was not included in this run; local results remain available as JSONL. External upload requires explicit authorization for that destination and payload.
