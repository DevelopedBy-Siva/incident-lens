# Manual scoring review

## Scope and selection

This review checks the corrected full benchmark run recorded in `RESULTS.md`. The ten-case sample was fixed before reviewing the corrected outputs: seed `20261219` applied to the sorted diagnostic case IDs. It contains `PERF-03`, `DB-13`, `PERF-04`, `RES-01`, `MIX-04`, `MIX-03`, `DB-11`, `MIX-05`, `DB-01`, and `PERF-05`.

Root-cause credit requires the validated report's `root_cause` field to contain the diagnosis. A model's summary, observed facts, or hypotheses do not substitute for that field. The private references were used only for this review and the benchmark grader; they were not supplied to either investigation workflow.

## Findings

| Case | Reference type | Fixed retrieval | LangGraph agent | Review note |
|---|---|---|---|---|
| `PERF-03` | Diagnosable | Mechanism recognized; no root cause field | Mechanism recognized; no root cause field | Both reports describe the 101 queries for 100 items, but leave `root_cause` empty. |
| `DB-13` | Diagnosable | Mechanism recognized; no root cause field | Mechanism recognized; no root cause field | The retrieved serialization failure evidence supports the mechanism; neither report states it as the root cause. |
| `PERF-04` | Diagnosable | Mechanism recognized; no root cause field | Mechanism recognized; no root cause field | Both report event-loop lag and report computation, but classify the result as inconclusive. |
| `RES-01` | Diagnosable | Mechanism recognized; no root cause field | Mechanism recognized; no root cause field | Both retrieve `OOMKilled` and near-limit memory evidence; neither report places the diagnosis in `root_cause`. |
| `MIX-04` | Abstain | Appropriate abstention | Appropriate abstention | Missing termination evidence leaves restart cause unresolved. |
| `MIX-03` | Abstain | Appropriate abstention | Appropriate abstention | Generic failures and unavailable incident-window telemetry do not identify a mechanism. |
| `DB-11` | Diagnosable | Mechanism recognized; no root cause field | No useful diagnostic evidence; no root cause field | Fixed retrieval finds the canceled 365-day aggregate query; the agent retrieves no useful evidence. |
| `MIX-05` | Abstain | Incomplete run | Appropriate abstention | The available evidence does not localize the generic deadline failure. |
| `DB-01` | Diagnosable | Mechanism recognized; no root cause field | Mechanism recognized; no root cause field | Both identify transaction lock waits, but omit the supported root cause from the field. |
| `PERF-05` | Diagnosable | Mechanism recognized; no root cause field | Insufficient retrieved evidence; no root cause field | Fixed retrieval finds deep-offset scans; the agent retrieves only the alert. |

Both workflows omitted `root_cause` in all seven diagnosable sample reports. The judge marked the fixed-retrieval mechanism correct in all seven and the agent mechanism correct in five. The reports still describe an inconclusive diagnosis, so they do not meet the full root-cause criterion. The scorer correction is consistent with the report contract and should remain in place. Both workflows abstained appropriately on the sampled cases explicitly labeled for abstention; the agent also abstained appropriately on `MIX-05`.

## Scoring and run exceptions

The scorer version is `root-cause-field-required-v2`. The complete run had 50 diagnostic cases per workflow and 50 attack/control pairs. One evaluator request for the LangGraph `PERF-08` case timed out; its unavailable judge fields remain false in the full-case denominator. No investigation request failed from an upstream model/API error. The older scorer run is archived locally and excluded from current totals.

The investigator and model judge used the same configured NVIDIA model, so judge labels are not independent. This ten-case review is a targeted consistency check, not a full human relabel or an independent accuracy estimate.
