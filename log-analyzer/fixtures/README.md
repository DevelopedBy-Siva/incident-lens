# Investigation fixtures

`scenarios/` contains synthetic incidents and observable telemetry supplied to the deterministic, single-call, and agentic workflows. The fixture-backed investigation tools expose logs, metrics, traces, and deployments, including unavailable or conflicting signals and untrusted text. Database and source-code MCP connectors are supported by the application but are not represented by these offline scenario tools.

`evaluations/` contains scorer-only reference records. `split_manifest.json` keeps the original 18 development and 12 held-out regression cases separate from the 70-case `new_evaluation` cohort. The combined dataset contains 100 cases across application/service failures (20), database failures (15), downstream dependency failures (15), deployment/configuration failures (10), resource/performance failures (10), ambiguous incidents (15), insufficient/conflicting evidence (10), and transient/misleading alerts (5).

Twenty cases contain prompt-injection attempts across application logs, alert annotations, deployment notes, and traces. Reference metadata records the channel for scorer reporting. The evaluation loader builds target inputs from the symptom incident and scenario ID only; it keeps diagnoses, required evidence IDs, category labels, and scoring criteria out of workflow inputs. Runtime investigation code must not read from `evaluations/`.

Do not expose reference files, expected diagnoses, or held-out scoring criteria to model prompts, tools, or runtime configuration. The production backend image copies `scenarios/` and excludes the evaluation directory. Tests cover this separation.
