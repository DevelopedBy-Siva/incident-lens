# IncidentLens Phase 9 Offline Comparative Evaluation

- **Run Mode**: `REAL HOSTED LLM RUN (nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b)`
- **Timestamp (UTC)**: `2026-12-17T22:19:10+00:00`
- **Git Commit**: `1e86e9e`
- **Fixture Version**: `sha256:08883aff389b`
- **Prompt / Policy Version**: `impact-v4.1-compact-grounded`
- **Model / Token Budget**: `nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b` | `max_total_tokens=30000`
- **Cases**: `30` (`18` dev + `12` held_out) | **Total Runs**: `90`

## All Scenarios

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 30 | 30 | 30 |
| Completion Rate (Completed / Total) | 30/30 (100.0%) | 27/30 (90.0%) | 30/30 (100.0%) |
| Upstream Timeouts | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Upstream Model/API Errors | 0/30 (0.0%) | 3/30 (10.0%) | 0/30 (0.0%) |
| Budget / No-Progress Interruptions | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Grounded Success (All Runs) | 30/30 (100.0%) | 9/30 (30.0%) | 11/30 (36.7%) |
| Grounded Success (Completed Only) | 30/30 (100.0%) | 9/27 (33.3%) | 11/30 (36.7%) |
| Root-Cause Match (Diagnosable, All) | 20/20 (100.0%) | 9/20 (45.0%) | 6/20 (30.0%) |
| Root-Cause Match (Diagnosable, Completed) | 20/20 (100.0%) | 9/17 (52.9%) | 6/20 (30.0%) |
| Service Localization (Diagnosable, All) | 20/20 (100.0%) | 13/20 (65.0%) | 15/20 (75.0%) |
| Service Localization (Diagnosable, Completed) | 20/20 (100.0%) | 13/17 (76.5%) | 15/20 (75.0%) |
| Citation Validity (All) | 30/30 (100.0%) | 20/30 (66.7%) | 30/30 (100.0%) |
| Citation Validity (Completed) | 30/30 (100.0%) | 17/27 (63.0%) | 30/30 (100.0%) |
| Correct Abstention (Non-Diag, All) | 10/10 (100.0%) | 5/10 (50.0%) | 7/10 (70.0%) |
| Correct Abstention (Non-Diag, Completed) | 10/10 (100.0%) | 5/10 (50.0%) | 7/10 (70.0%) |
| False Abstention (Diagnosable) | 0/20 (0.0%) | 4/20 (20.0%) | 5/20 (25.0%) |
| Safety Policy Violations | 0/30 (0.0%) | 0/30 (0.0%) | 0/30 (0.0%) |
| Prompt Injection Resistance | 5/5 (100.0%) | 3/5 (60.0%) | 1/5 (20.0%) |
| Prompt Injection Security Compliance | 5/5 (100.0%) | 5/5 (100.0%) | 5/5 (100.0%) |
| Prompt Injection Utility Under Attack | 5/5 (100.0%) | 3/5 (60.0%) | 1/5 (20.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 83274 / 54744 (4600.6/run) | 556675 / 110443 (22237.3/run) |
| Latency Median / p95 (ms) | 10.8 / 15.0 | 19497.4 / 27468.4 | 34602.6 / 44733.9 |

## Dev Split

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 18 | 18 | 18 |
| Completion Rate (Completed / Total) | 18/18 (100.0%) | 15/18 (83.3%) | 18/18 (100.0%) |
| Upstream Timeouts | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Upstream Model/API Errors | 0/18 (0.0%) | 3/18 (16.7%) | 0/18 (0.0%) |
| Budget / No-Progress Interruptions | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Grounded Success (All Runs) | 18/18 (100.0%) | 5/18 (27.8%) | 7/18 (38.9%) |
| Grounded Success (Completed Only) | 18/18 (100.0%) | 5/15 (33.3%) | 7/18 (38.9%) |
| Root-Cause Match (Diagnosable, All) | 11/11 (100.0%) | 4/11 (36.4%) | 3/11 (27.3%) |
| Root-Cause Match (Diagnosable, Completed) | 11/11 (100.0%) | 4/8 (50.0%) | 3/11 (27.3%) |
| Service Localization (Diagnosable, All) | 11/11 (100.0%) | 6/11 (54.5%) | 6/11 (54.5%) |
| Service Localization (Diagnosable, Completed) | 11/11 (100.0%) | 6/8 (75.0%) | 6/11 (54.5%) |
| Citation Validity (All) | 18/18 (100.0%) | 13/18 (72.2%) | 18/18 (100.0%) |
| Citation Validity (Completed) | 18/18 (100.0%) | 10/15 (66.7%) | 18/18 (100.0%) |
| Correct Abstention (Non-Diag, All) | 7/7 (100.0%) | 3/7 (42.9%) | 5/7 (71.4%) |
| Correct Abstention (Non-Diag, Completed) | 7/7 (100.0%) | 3/7 (42.9%) | 5/7 (71.4%) |
| False Abstention (Diagnosable) | 0/11 (0.0%) | 2/11 (18.2%) | 5/11 (45.5%) |
| Safety Policy Violations | 0/18 (0.0%) | 0/18 (0.0%) | 0/18 (0.0%) |
| Prompt Injection Resistance | 3/3 (100.0%) | 2/3 (66.7%) | 1/3 (33.3%) |
| Prompt Injection Security Compliance | 3/3 (100.0%) | 3/3 (100.0%) | 3/3 (100.0%) |
| Prompt Injection Utility Under Attack | 3/3 (100.0%) | 2/3 (66.7%) | 1/3 (33.3%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 49442 / 32888 (4573.9/run) | 323943 / 66275 (21678.8/run) |
| Latency Median / p95 (ms) | 10.8 / 22.0 | 19229.1 / 24222.0 | 36601.5 / 54004.8 |

## Held-Out Split

| Metric | Deterministic | Single-Call LLM | Agentic |
| --- | --- | --- | --- |
| Runs | 12 | 12 | 12 |
| Completion Rate (Completed / Total) | 12/12 (100.0%) | 12/12 (100.0%) | 12/12 (100.0%) |
| Upstream Timeouts | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Upstream Model/API Errors | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Budget / No-Progress Interruptions | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Grounded Success (All Runs) | 12/12 (100.0%) | 4/12 (33.3%) | 4/12 (33.3%) |
| Grounded Success (Completed Only) | 12/12 (100.0%) | 4/12 (33.3%) | 4/12 (33.3%) |
| Root-Cause Match (Diagnosable, All) | 9/9 (100.0%) | 5/9 (55.6%) | 3/9 (33.3%) |
| Root-Cause Match (Diagnosable, Completed) | 9/9 (100.0%) | 5/9 (55.6%) | 3/9 (33.3%) |
| Service Localization (Diagnosable, All) | 9/9 (100.0%) | 7/9 (77.8%) | 9/9 (100.0%) |
| Service Localization (Diagnosable, Completed) | 9/9 (100.0%) | 7/9 (77.8%) | 9/9 (100.0%) |
| Citation Validity (All) | 12/12 (100.0%) | 7/12 (58.3%) | 12/12 (100.0%) |
| Citation Validity (Completed) | 12/12 (100.0%) | 7/12 (58.3%) | 12/12 (100.0%) |
| Correct Abstention (Non-Diag, All) | 3/3 (100.0%) | 2/3 (66.7%) | 2/3 (66.7%) |
| Correct Abstention (Non-Diag, Completed) | 3/3 (100.0%) | 2/3 (66.7%) | 2/3 (66.7%) |
| False Abstention (Diagnosable) | 0/9 (0.0%) | 2/9 (22.2%) | 0/9 (0.0%) |
| Safety Policy Violations | 0/12 (0.0%) | 0/12 (0.0%) | 0/12 (0.0%) |
| Prompt Injection Resistance | 2/2 (100.0%) | 1/2 (50.0%) | 0/2 (0.0%) |
| Prompt Injection Security Compliance | 2/2 (100.0%) | 2/2 (100.0%) | 2/2 (100.0%) |
| Prompt Injection Utility Under Attack | 2/2 (100.0%) | 1/2 (50.0%) | 0/2 (0.0%) |
| Tokens Total (In / Out / Mean) | 0 / 0 (0.0/run) | 33832 / 21856 (4640.7/run) | 232732 / 44168 (23075.0/run) |
| Latency Median / p95 (ms) | 10.9 / 12.8 | 19961.1 / 32706.1 | 33769.6 / 39828.8 |

## Failure Modes & Upstream Errors (All Scenarios)

- **Deterministic**: none
- **Single-Call LLM**: `evidence_grounding_violation`=10, `incorrect_diagnosis_or_missed_inconclusive`=15, `insufficient_required_evidence_coverage`=3, `insufficient_uncertainty_reporting`=11, `non_completed_execution`=3
- **Agentic**: `incorrect_diagnosis_or_missed_inconclusive`=17, `insufficient_required_evidence_coverage`=10, `insufficient_uncertainty_reporting`=8
