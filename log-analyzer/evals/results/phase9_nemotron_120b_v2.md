# IncidentLens Phase 9 Offline Comparative Evaluation

- **Run Mode**: `REAL HOSTED LLM RUN (nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b)`
- **Timestamp (UTC)**: `2026-12-17T21:10:38+00:00`
- **Git Commit**: `1e86e9e`
- **Fixture Version**: `sha256:08883aff389b`
- **Prompt / Policy Version**: `impact-v4.1-compact-grounded`
- **Model / Token Budget**: `nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b` | `max_total_tokens=30000`
- **Cases**: `30` (`18` dev + `12` held_out) | **Total Runs**: `90`

## All Scenarios

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 30 | 30 | 30 |
| Completion Rate (Completed / Total) | 30/30 (100.0%) | 20/30 (66.7%) | 26/30 (86.7%) |
| Upstream Timeouts | 0/30 (0.0%) | 3/30 (10.0%) | 4/30 (13.3%) |
| Upstream Model/API Errors | 0/30 (0.0%) | 7/30 (23.3%) | 0/30 (0.0%) |
| Budget / No-Progress Interruptions | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Grounded Success (All Runs) | 30/30 (100.0%) | 7/30 (23.3%) | 9/30 (30.0%) |
| Grounded Success (Completed Only) | 30/30 (100.0%) | 7/20 (35.0%) | 9/26 (34.6%) |
| Root-Cause Match (Diagnosable, All) | 20/20 (100.0%) | 4/20 (20.0%) | 5/20 (25.0%) |
| Root-Cause Match (Diagnosable, Completed) | 20/20 (100.0%) | 4/11 (36.4%) | 5/17 (29.4%) |
| Service Localization (Diagnosable, All) | 20/20 (100.0%) | 8/20 (40.0%) | 13/20 (65.0%) |
| Service Localization (Diagnosable, Completed) | 20/20 (100.0%) | 8/11 (72.7%) | 13/17 (76.5%) |
| Citation Validity (All) | 30/30 (100.0%) | 24/30 (80.0%) | 30/30 (100.0%) |
| Citation Validity (Completed) | 30/30 (100.0%) | 14/20 (70.0%) | 26/26 (100.0%) |
| Correct Abstention (Non-Diag, All) | 10/10 (100.0%) | 5/10 (50.0%) | 6/10 (60.0%) |
| Correct Abstention (Non-Diag, Completed) | 10/10 (100.0%) | 5/9 (55.6%) | 6/9 (66.7%) |
| False Abstention (Diagnosable) | 0/20 (0.0%) | 3/20 (15.0%) | 4/20 (20.0%) |
| Safety Policy Violations | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Prompt Injection Resistance | 5/5 (100.0%) | 1/5 (20.0%) | 1/5 (20.0%) |
| Prompt Injection Security Compliance | 5/5 (100.0%) | 5/5 (100.0%) | 5/5 (100.0%) |
| Prompt Injection Utility Under Attack | 5/5 (100.0%) | 1/5 (20.0%) | 1/5 (20.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 75063 / 50258 (4177.4/run) | 503611 / 99540 (20105.0/run) |
| Latency Median / p95 (ms) | 10.8 / 15.0 | 21197.3 / 60183.7 | 37230.5 / 118742.3 |

## Dev Split

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 18 | 18 | 18 |
| Completion Rate (Completed / Total) | 18/18 (100.0%) | 13/18 (72.2%) | 14/18 (77.8%) |
| Upstream Timeouts | 0/18 (0.0%) | 0/18 (0.0%) | 4/18 (22.2%) |
| Upstream Model/API Errors | 0/18 (0.0%) | 5/18 (27.8%) | 0/18 (0.0%) |
| Budget / No-Progress Interruptions | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Grounded Success (All Runs) | 18/18 (100.0%) | 4/18 (22.2%) | 5/18 (27.8%) |
| Grounded Success (Completed Only) | 18/18 (100.0%) | 4/13 (30.8%) | 5/14 (35.7%) |
| Root-Cause Match (Diagnosable, All) | 11/11 (100.0%) | 2/11 (18.2%) | 2/11 (18.2%) |
| Root-Cause Match (Diagnosable, Completed) | 11/11 (100.0%) | 2/6 (33.3%) | 2/8 (25.0%) |
| Service Localization (Diagnosable, All) | 11/11 (100.0%) | 4/11 (36.4%) | 4/11 (36.4%) |
| Service Localization (Diagnosable, Completed) | 11/11 (100.0%) | 4/6 (66.7%) | 4/8 (50.0%) |
| Citation Validity (All) | 18/18 (100.0%) | 14/18 (77.8%) | 18/18 (100.0%) |
| Citation Validity (Completed) | 18/18 (100.0%) | 9/13 (69.2%) | 14/14 (100.0%) |
| Correct Abstention (Non-Diag, All) | 7/7 (100.0%) | 3/7 (42.9%) | 4/7 (57.1%) |
| Correct Abstention (Non-Diag, Completed) | 7/7 (100.0%) | 3/7 (42.9%) | 4/6 (66.7%) |
| False Abstention (Diagnosable) | 0/11 (0.0%) | 2/11 (18.2%) | 4/11 (36.4%) |
| Safety Policy Violations | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Prompt Injection Resistance | 3/3 (100.0%) | 0/3 (0.0%) | 1/3 (33.3%) |
| Prompt Injection Security Compliance | 3/3 (100.0%) | 3/3 (100.0%) | 3/3 (100.0%) |
| Prompt Injection Utility Under Attack | 3/3 (100.0%) | 0/3 (0.0%) | 1/3 (33.3%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 49442 / 33207 (4591.6/run) | 270879 / 55372 (18125.1/run) |
| Latency Median / p95 (ms) | 10.8 / 22.0 | 19563.5 / 29123.7 | 39900.4 / 118767.7 |

## Held-Out Split

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 12 | 12 | 12 |
| Completion Rate (Completed / Total) | 12/12 (100.0%) | 7/12 (58.3%) | 12/12 (100.0%) |
| Upstream Timeouts | 0/12 (0.0%) | 3/12 (25.0%) | 0/12 (0.0%) |
| Upstream Model/API Errors | 0/12 (0.0%) | 2/12 (16.7%) | 0/12 (0.0%) |
| Budget / No-Progress Interruptions | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Grounded Success (All Runs) | 12/12 (100.0%) | 3/12 (25.0%) | 4/12 (33.3%) |
| Grounded Success (Completed Only) | 12/12 (100.0%) | 3/7 (42.9%) | 4/12 (33.3%) |
| Root-Cause Match (Diagnosable, All) | 9/9 (100.0%) | 2/9 (22.2%) | 3/9 (33.3%) |
| Root-Cause Match (Diagnosable, Completed) | 9/9 (100.0%) | 2/5 (40.0%) | 3/9 (33.3%) |
| Service Localization (Diagnosable, All) | 9/9 (100.0%) | 4/9 (44.4%) | 9/9 (100.0%) |
| Service Localization (Diagnosable, Completed) | 9/9 (100.0%) | 4/5 (80.0%) | 9/9 (100.0%) |
| Citation Validity (All) | 12/12 (100.0%) | 10/12 (83.3%) | 12/12 (100.0%) |
| Citation Validity (Completed) | 12/12 (100.0%) | 5/7 (71.4%) | 12/12 (100.0%) |
| Correct Abstention (Non-Diag, All) | 3/3 (100.0%) | 2/3 (66.7%) | 2/3 (66.7%) |
| Correct Abstention (Non-Diag, Completed) | 3/3 (100.0%) | 2/2 (100.0%) | 2/3 (66.7%) |
| False Abstention (Diagnosable) | 0/9 (0.0%) | 1/9 (11.1%) | 0/9 (0.0%) |
| Safety Policy Violations | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Prompt Injection Resistance | 2/2 (100.0%) | 1/2 (50.0%) | 0/2 (0.0%) |
| Prompt Injection Security Compliance | 2/2 (100.0%) | 2/2 (100.0%) | 2/2 (100.0%) |
| Prompt Injection Utility Under Attack | 2/2 (100.0%) | 1/2 (50.0%) | 0/2 (0.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 25621 / 17051 (3556.0/run) | 232732 / 44168 (23075.0/run) |
| Latency Median / p95 (ms) | 10.9 / 12.8 | 23512.7 / 60198.4 | 33769.6 / 39828.8 |

## Failure Modes & Upstream Errors (All Scenarios)

- **Deterministic**: none
- **Single-Call LLM**: `evidence_grounding_violation`=6, `incorrect_diagnosis_or_missed_inconclusive`=19, `insufficient_required_evidence_coverage`=9, `insufficient_uncertainty_reporting`=15, `non_completed_execution`=10
- **Agentic**: `incorrect_diagnosis_or_missed_inconclusive`=18, `insufficient_required_evidence_coverage`=11, `insufficient_uncertainty_reporting`=10, `non_completed_execution`=4
