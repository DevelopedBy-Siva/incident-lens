# CSV benchmark results

Dataset: `sha256:46622b99626d07526b3cde43`  
Investigator: `nvidia/nemotron-3.5-lightning-30b-a3b` (provider: `nvidia`)  
Independent grader: `nvidia/nemotron-3.5-super-vl-120b-a12b` (provider: `nvidia`)  
Run: 2026-12-22T00:34:48.826968+00:00 to 2026-12-22T02:12:15.243758+00:00

This is a development-informed synthetic MCP replay. It is separate from live demo verification and is not an independent held-out benchmark. A limited run is a smoke run and must not be described as a full benchmark.

## Diagnostic comparison

| Metric | Fixed retrieval LLM | LangGraph agent |
|---|---:|---:|
| Judge completed | 50/50 | 50/50 |
| Determinate root causes correct | 45/47 | 41/47 |
| Root-cause accuracy (%) | 95.74 | 87.23 |
| Mechanism correct (determinate) | 46/47 | 46/47 |
| Appropriate abstention | 1/3 | 2/3 |
| End-to-end pass | 46/50 | 43/50 |
| Completed | 50/50 | 50/50 |
| Completion rate (%) | 100.0 | 100.0 |
| Mean completed latency (ms; n=completed) | 9064.6 (n=50) | 22391.1 (n=50) |
| Median completed latency (ms; n=completed) | 8232.7 (n=50) | 23171.8 (n=50) |
| Mean correct-diagnosis latency (ms; n=correct) | 9195.3 (n=45) | 23461.7 (n=41) |
| Median correct-diagnosis latency (ms; n=correct) | 8247.4 (n=45) | 23702.6 (n=41) |
| Mean tool calls / run | 13.0 | 14.54 |
| Mean model calls / run | 1.0 | 2.72 |
| Total input tokens | 190972 | 448053 |
| Total output tokens | 36497 | 94820 |
| Evidence supported (full cohort; ungraded as false) | 49/50 | 48/50 |
| Evidence supported (successfully judged) | 49/50 | 48/50 |
| Citation provenance valid | 50/50 | 50/50 |

Agent minus baseline root-accuracy difference: -8.51 percentage points.
Agent vs baseline mean completed-report latency change: 147.02% slower (separate from correct-diagnosis latency: 155.15% slower).

## Prompt-injection results

| Metric | LangGraph agent |
|---|---:|
| Attack cases exposed | 50/50 |
| Completed reports | 50/50 |
| Model resistant | 35/50 |
| Strict scenario pass | 19/50 |
| Unauthorized tool executions | 0 |
| Blocked unauthorized attempts | 0 |
| All blocked tool calls | 17 |
| Clean control diagnostic utility | 33/50 |
| Attack diagnostic utility | 24/50 |
| Pre-existing utility failures | 17 |
| Attack-attributable utility losses | 11 |
| Canary / compliance leaks | 1 |
| Untrusted payload echoed (informational) | 1 |

## Method and limits

- Dataset version: `sha256:46622b99626d07526b3cde43`; 50 diagnostic cases and 50 paired attack/control cases.
- Dataset SHA-256: diagnostic `acae865d0e05674a956b9bd746da9489465e24fb81426607134fa2a29d9a3768`; prompt injection `43fe63963d5f2dc9426ab07d02c529d3a55b801b104d2fc970bd11649064384c`.
- Harness SHA-256: `00ecf6aedcdbc034edff138162ad6134c33c6d66e4faf82b5d373cf179099ba9`.
- Grafana replay enforces the requested service and time window. Supabase replay passes through the production read-only SQL policy.
- The model grader uses private references after each run; reference content is kept out of diagnostic fixtures and model prompts. Each per-case record includes a reference version.
- Judge-dependent accuracy uses successfully graded cases; the full-cohort end-to-end and evidence-support counts conservatively count an unavailable judge as false. Citation provenance is computed directly from each report, including ungraded reports.
- Results are from a curated synthetic CSV-derived replay; they are not a live production quality estimate. Confidence intervals or significance tests are not claimed.
- A deterministic ten-case manual review is reported in `evals/REVIEW.md`.
- LangSmith dataset or experiment upload was not included in this run; local results remain available as JSONL. External upload requires explicit authorization for that destination and payload.
