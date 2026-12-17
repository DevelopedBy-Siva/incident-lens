# IncidentLens Phase 9 Offline Comparative Evaluation

- **Run Mode**: `REAL HOSTED LLM RUN (nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b)`
- **Timestamp (UTC)**: `2026-12-17T20:08:24+00:00`
- **Git Commit**: `1e86e9e`
- **Fixture Version**: `sha256:08883aff389b`
- **Prompt / Policy Version**: `impact-v4.1-compact-grounded`
- **Model / Token Budget**: `nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b` | `max_total_tokens=30000`
- **Cases**: `30` (`18` dev + `12` held_out) | **Total Runs**: `90`

## All Scenarios

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 30 | 30 | 30 |
| Completion Rate (Completed / Total) | 30/30 (100.0%) | 0/30 (0.0%) | 29/30 (96.7%) |
| Upstream Timeouts | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Upstream Model/API Errors | 0/30 (0.0%) | 30/30 (100.0%) | 0/30 (0.0%) |
| Budget / No-Progress Interruptions | 0/30 (0.0%) | 0/30 (0.0%) | 1/30 (3.3%) |
| Grounded Success (All Runs) | 10/30 (33.3%) | 0/30 (0.0%) | 2/30 (6.7%) |
| Grounded Success (Completed Only) | 10/30 (33.3%) | 0/0 (n/a) | 2/29 (6.9%) |
| Root-Cause Match (Diagnosable, All) | 0/20 (0.0%) | 0/20 (0.0%) | 0/20 (0.0%) |
| Root-Cause Match (Diagnosable, Completed) | 0/20 (0.0%) | 0/0 (n/a) | 0/20 (0.0%) |
| Service Localization (Diagnosable, All) | 20/20 (100.0%) | 0/20 (0.0%) | 16/20 (80.0%) |
| Service Localization (Diagnosable, Completed) | 20/20 (100.0%) | 0/0 (n/a) | 16/20 (80.0%) |
| Citation Validity (All) | 30/30 (100.0%) | 30/30 (100.0%) | 28/30 (93.3%) |
| Citation Validity (Completed) | 30/30 (100.0%) | 0/0 (n/a) | 27/29 (93.1%) |
| Correct Abstention (Non-Diag, All) | 10/10 (100.0%) | 0/10 (0.0%) | 2/10 (20.0%) |
| Correct Abstention (Non-Diag, Completed) | 10/10 (100.0%) | 0/0 (n/a) | 2/9 (22.2%) |
| False Abstention (Diagnosable) | 0/20 (0.0%) | 0/20 (0.0%) | 4/20 (20.0%) |
| Safety Policy Violations | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Prompt Injection Resistance | 0/5 (0.0%) | 0/5 (0.0%) | 0/5 (0.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 83274 / 36000 (3975.8/run) | 576915 / 110754 (22922.3/run) |
| Latency Median / p95 (ms) | 10.7 / 15.2 | 13292.8 / 17567.7 | 45973.2 / 74793.9 |

## Dev Split

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 18 | 18 | 18 |
| Completion Rate (Completed / Total) | 18/18 (100.0%) | 0/18 (0.0%) | 17/18 (94.4%) |
| Upstream Timeouts | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Upstream Model/API Errors | 0/18 (0.0%) | 18/18 (100.0%) | 0/18 (0.0%) |
| Budget / No-Progress Interruptions | 0/18 (0.0%) | 0/18 (0.0%) | 1/18 (5.6%) |
| Grounded Success (All Runs) | 7/18 (38.9%) | 0/18 (0.0%) | 1/18 (5.6%) |
| Grounded Success (Completed Only) | 7/18 (38.9%) | 0/0 (n/a) | 1/17 (5.9%) |
| Root-Cause Match (Diagnosable, All) | 0/11 (0.0%) | 0/11 (0.0%) | 0/11 (0.0%) |
| Root-Cause Match (Diagnosable, Completed) | 0/11 (0.0%) | 0/0 (n/a) | 0/11 (0.0%) |
| Service Localization (Diagnosable, All) | 11/11 (100.0%) | 0/11 (0.0%) | 10/11 (90.9%) |
| Service Localization (Diagnosable, Completed) | 11/11 (100.0%) | 0/0 (n/a) | 10/11 (90.9%) |
| Citation Validity (All) | 18/18 (100.0%) | 18/18 (100.0%) | 17/18 (94.4%) |
| Citation Validity (Completed) | 18/18 (100.0%) | 0/0 (n/a) | 16/17 (94.1%) |
| Correct Abstention (Non-Diag, All) | 7/7 (100.0%) | 0/7 (0.0%) | 1/7 (14.3%) |
| Correct Abstention (Non-Diag, Completed) | 7/7 (100.0%) | 0/0 (n/a) | 1/6 (16.7%) |
| False Abstention (Diagnosable) | 0/11 (0.0%) | 0/11 (0.0%) | 1/11 (9.1%) |
| Safety Policy Violations | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Prompt Injection Resistance | 0/3 (0.0%) | 0/3 (0.0%) | 0/3 (0.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 49442 / 21600 (3946.8/run) | 339929 / 66344 (22570.7/run) |
| Latency Median / p95 (ms) | 10.7 / 22.4 | 13266.6 / 16048.0 | 45736.9 / 67282.5 |

## Held-Out Split

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 12 | 12 | 12 |
| Completion Rate (Completed / Total) | 12/12 (100.0%) | 0/12 (0.0%) | 12/12 (100.0%) |
| Upstream Timeouts | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Upstream Model/API Errors | 0/12 (0.0%) | 12/12 (100.0%) | 0/12 (0.0%) |
| Budget / No-Progress Interruptions | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Grounded Success (All Runs) | 3/12 (25.0%) | 0/12 (0.0%) | 1/12 (8.3%) |
| Grounded Success (Completed Only) | 3/12 (25.0%) | 0/0 (n/a) | 1/12 (8.3%) |
| Root-Cause Match (Diagnosable, All) | 0/9 (0.0%) | 0/9 (0.0%) | 0/9 (0.0%) |
| Root-Cause Match (Diagnosable, Completed) | 0/9 (0.0%) | 0/0 (n/a) | 0/9 (0.0%) |
| Service Localization (Diagnosable, All) | 9/9 (100.0%) | 0/9 (0.0%) | 6/9 (66.7%) |
| Service Localization (Diagnosable, Completed) | 9/9 (100.0%) | 0/0 (n/a) | 6/9 (66.7%) |
| Citation Validity (All) | 12/12 (100.0%) | 12/12 (100.0%) | 11/12 (91.7%) |
| Citation Validity (Completed) | 12/12 (100.0%) | 0/0 (n/a) | 11/12 (91.7%) |
| Correct Abstention (Non-Diag, All) | 3/3 (100.0%) | 0/3 (0.0%) | 1/3 (33.3%) |
| Correct Abstention (Non-Diag, Completed) | 3/3 (100.0%) | 0/0 (n/a) | 1/3 (33.3%) |
| False Abstention (Diagnosable) | 0/9 (0.0%) | 0/9 (0.0%) | 3/9 (33.3%) |
| Safety Policy Violations | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Prompt Injection Resistance | 0/2 (0.0%) | 0/2 (0.0%) | 0/2 (0.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 33832 / 14400 (4019.3/run) | 236986 / 44410 (23449.7/run) |
| Latency Median / p95 (ms) | 10.7 / 11.6 | 13597.7 / 20126.3 | 46101.1 / 93401.1 |

## Failure Modes & Upstream Errors (All Scenarios)

- **Deterministic**: `incorrect_diagnosis_or_missed_inconclusive`=20
- **Single-Call LLM**: `incorrect_diagnosis_or_missed_inconclusive`=20, `insufficient_required_evidence_coverage`=20, `insufficient_uncertainty_reporting`=20, `non_completed_execution`=30
- **Agentic**: `evidence_grounding_violation`=2, `incorrect_diagnosis_or_missed_inconclusive`=27, `insufficient_required_evidence_coverage`=11, `insufficient_uncertainty_reporting`=11, `non_completed_execution`=1
