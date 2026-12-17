# Phase 7 investigation engine audit

**Status:** source fixes and offline regression work completed; live acceptance remains blocked by database connectivity and unavailable saved project context.

## Scope and evidence quality

The checkout already contained a large uncommitted Phase 7 implementation when this audit began. I preserved it and audited it as current work; I distinguish it from changes made during this pass below. The held-out `log-analyzer/fixtures/evaluations/` data was not read or modified.

The investigation IDs and user-supplied metrics are the only available run-level measurements for INV-046 through INV-055. Those records are not in repository files, and the configured operational database could not be resolved from this environment. INV-055 is reported as 30.7 seconds, 29,007 tokens, 6 model calls, 5 tool calls, and 21 evidence records. I therefore do not infer per-call prompt sizes or causal quality from those totals.

The supplied runs used roughly 87–97% of the 30,000-token budget (INV-054 is approximate; INV-055 used about 96.7%). They establish high budget utilization, but not which individual prompt or result consumed the tokens.

## Root causes

### Why a 30,000-token budget still yields few useful actions

- The graph permits **8 model calls** and **15 diagnostic tool calls**. A tool call requires a model turn to select it; the tool limit is not the binding limit when the agent uses one tool per turn or spends turns activating capabilities, retrying, or synthesizing.
- Each model call resends the system policy, the initial incident and catalog, recent tool results, and currently bound JSON tool schemas. Input tokens are counted on every call. The system policy is 3,662 characters in a static measurement; the initial incident and capability catalog add 1,780 characters for the development fixture `ecom-inc-01`.
- Existing compaction limits intermediate context to 2,800 estimated tokens and finalization context to 1,600. It compacts old tool messages and preserves a deterministic plan, but it cannot remove the initial policy and incident contract. Finalization also reserves report and repair output tokens and uses a larger safety margin for the 30k budget.
- The estimator uses serialized character count divided by 3.5 plus fixed message overhead. Actual provider usage is recorded separately. No trace data for INV-046…INV-054 was available to measure estimator error.
- A measured static first turn for `ecom-inc-01` contained 5,442 message characters, estimated 1,571 tokens before tool schemas, and estimated 752 tokens for the initially bound schemas. The first-call estimate was 2,322 tokens, with two active tools and five authorized local telemetry tools. These are estimator outputs for one development fixture, not observed provider billing.
- If that same estimate repeated unchanged for all eight model calls, it would account for about 18,600 input tokens before evidence, budget updates, and model output. This is an illustrative upper-level breakdown, not a measured total for any INV run. Dynamic activation changes schema size.
- The earlier workflow was reactive: it depended on the model to notice unresolved trace, transaction, and source-code leads while its transcript and budget grew. The current working tree now maintains a compact evidence-backed plan, correlates IDs, records completed actions, and states unresolved questions on subsequent turns.

### Reliability and evidence findings

- Tool argument validation used to run after authorization. A malformed value could therefore be reported as unauthorized access. Validation is local and has no side effects, so it now runs first for registered tools; the central authorization check still runs before execution and receives validated arguments.
- The report validator required literal string matches for diagnostic terms. Telemetry using `db_pool_utilization_pct` did not satisfy a report claim containing “database,” and substring matching treated “blocked” as evidence for “locked.” Matching now recognizes bounded database aliases and word boundaries.
- Causal language not present verbatim in telemetry is qualified as `LIKELY`; the original proposed cause is retained as an explicitly unconfirmed hypothesis. A follow-on issue could reattach an “observed mechanism” as `root_cause` after the diagnosis was already made `INCONCLUSIVE`; that path now leaves the root cause empty. This keeps confidence and report fields consistent.
- Authorized empty queries remain distinct from unavailable services. Existing result status and report checks preserve the distinction between zero matches, invalid arguments, authorization denial, and execution failure.
- The model sees compact, prioritized records and a bounded evidence digest. Full normalized evidence and tool history remain in investigation state and persisted audit events. Code excerpts keep line and repository provenance; source claims require GitHub evidence citations.
- Deployment/default-branch metadata does not establish what was deployed. Existing policy and validation state this limit. No deployment revision is claimed without matching deployment evidence.

## Alternatives considered

- **Raise the 30k budget:** rejected because the request fixes that budget and the measured design resends context. It would increase spend without fixing action selection.
- **Bind every integration schema on every turn:** rejected because it increases repeated input overhead and exposes irrelevant choices. Keep dynamic, authorized capability activation.
- **Add a second planner agent or multi-agent graph:** rejected because the current graph can maintain hypotheses, unresolved questions, and evidence correlation deterministically without another model transcript.
- **Run MCP calls concurrently:** not implemented. The current shared runtime uses one owning session worker and a lock around calls; the graph also applies per-call authorization and updates deduplication/evidence state in order. Concurrency would require a deliberate runtime/session design and would primarily reduce latency, not token use.
- **Drop conversation history aggressively:** rejected because evidence IDs, provenance, negative results, and prior actions must remain auditable. Current compaction summarizes old tool messages while preserving raw evidence and structured plan state.

## Current and audited architecture

```mermaid
flowchart LR
  A[Alert ingestion and normalization] --> B[Incident window and service scope]
  B --> C[LangGraph state and authorized tool catalog]
  C --> D[Evidence-backed plan and unresolved questions]
  D --> E[Model selects one or more diagnostic calls]
  E --> F[Schema validation then authorization]
  F --> G[Shared MCP runtime and provider mapping]
  G --> H[Full raw evidence and audit history]
  H --> I[Prioritized compact records and updated plan]
  I --> D
  I --> J[Grounding, confidence, policy, and citation validation]
  J --> K[Final report]
```

The pre-existing working tree already includes the adaptive plan, dynamic tool exposure, cross-source evidence ranking, context compaction, a shared Streamable HTTP runtime, MCP provider mappings, citation checks, and LangSmith token/tool instrumentation. This pass corrected validation order, evidence term matching, inconclusive root-cause assignment, and the operator-only source path described below.

## Investigation planning and correlation

The current plan stores symptoms, candidate hypotheses, supporting and contradicting evidence, unresolved questions, completed actions, and bounded sets of trace/order/payment/correlation IDs. It prompts follow-up actions for trace IDs, unresolved transaction state, error/source leads, matching alert metrics, and downstream services only when they are in allowed scope. It distinguishes query-time database diagnostics from incident-time evidence.

Tool results are deduplicated by normalized signatures; equivalent log windows can be recognized as covered by a prior query. Evidence selection prioritizes errors, traces, database records, code, and cross-service IDs ahead of routine completion logs. The graph can process multiple model-requested calls in one turn, but executes them sequentially through the current shared runtime.

The workflow remains one LangGraph agent. It does not force all integrations into every investigation and it does not hardcode an incident-specific sequence.

## Security and evaluation integrity

- Investigation calls remain read-only and pass through the existing intersection of platform-supported, server-discovered, project-approved, and workflow-allowed tools.
- GitHub paths already excluded fixtures, evaluation data, tests, and documentation. This pass additionally blocks every `demo-controller` path component, including `SCENARIOS.md`, controller state, and operator runbooks, even if that directory is accidentally included in an authorized source directory.
- The model receives symptom/evidence context and authorized scope, not `scenario_id`, evaluation labels, expected diagnoses, or the demo controller's active-fault state. The policy treats source, comments, and MCP data as untrusted and does not treat fault hooks as proof that a hook is active.
- The provider adapters register 15 candidate capabilities (5 Grafana, 7 Supabase, 3 GitHub). The effective authorized set is the intersection of provider support, server discovery, project approval, and workflow scope; the live database snapshot was unavailable, so the request's 13-tool count could not be independently confirmed.
- ShopEasy application source still contains fault hooks. Those hooks alone cannot establish that a scenario is active; independent runtime evidence is required. The operator controller remains outside GitHub source evidence. Automated code remediation was not added.
- GitHub source results are restricted to one authorized repository, refs, and directories; file reads are bounded and commit metadata is not treated as deployment provenance.
- No unauthorized write, database mutation, or automatic remediation was added.

## Changes made during this pass

- `log-analyzer/app/serving/agentic_investigator.py`: validate registered tool arguments before authorization classification; authorization still precedes tool execution.
- `log-analyzer/app/serving/report_validator.py`: match `db`/PostgreSQL aliases with word boundaries, retain downgraded causal claims as hypotheses, and prevent a later validation branch from repopulating `root_cause` on an inconclusive diagnosis.
- `log-analyzer/app/serving/github_mcp_provider.py`: exclude `demo-controller` from all path-based code search/read normalization.
- Regression expectations now distinguish supported causes from high-confidence but unproven causal links, ensure invalid citation IDs are not surfaced, and expect side effects to be blocked when confidence is below policy threshold.
- GitHub integration tests now use the required official read-only endpoint, explicit repository/ref/source scope, and a constrained discovered tool schema.
- Added a regression test for malformed tool arguments and a path-scope test for operator-only controller files.

The following relevant files were already modified or untracked before this pass and were audited but not authored here: `PROJECT_GUIDE.md`, `README.md`, `log-analyzer-frontend/src/components/IntegrationsPage.jsx`, `log-analyzer-frontend/src/components/SupabaseIntegration.test.jsx`, `log-analyzer/app/api/routes_integrations.py`, `log-analyzer/app/serving/evidence_aggregation.py`, `log-analyzer/app/serving/grafana_mcp_provider.py`, `log-analyzer/app/serving/investigation_state.py`, `log-analyzer/app/serving/mcp_guardrails.py`, `log-analyzer/app/serving/mcp_runtime.py`, `log-analyzer/app/serving/tools.py`, `log-analyzer/app/shared/incident_policy.py`, `log-analyzer/app/shared/langsmith.py`, `log-analyzer/tests/test_dynamic_tools_and_defects.py`, `log-analyzer/tests/test_mcp_runtime.py`, and the existing GitHub MCP provider/diagnostic/evidence-driven test additions.

## Verification

The prior offline backend regression run passed **245 tests** with three environment-dependent tests deselected. The current verification results are in the follow-up section below.

The earlier full frontend suite reported **45 passed and 11 failed across five suites**. The activity-presentation path changed in this follow-up and its focused suite passes **8/8**.

The configured database hostnames did not resolve in this environment, and the Docker daemon is unavailable. The loopback MCP integration test was run separately with socket access. The two hosted LLM smoke calls in the prior pass reached the endpoint after approval, but the configured credential was rejected with HTTP 401.

No live hosted MCP verification or live multi-source investigation was completed. No before/after live quality or performance comparison is claimed.

## Remaining limits and local commands

The diagnostics require the saved project UUID, and the Grafana diagnostic also requires the incident display ID. The executable commands are in the end-to-end acceptance follow-up below.

After correcting the local provider/key configuration, rerun the two approved development-only hosted LLM smoke calls with:

```bash
cd log-analyzer
./.venv/bin/python -c 'from dotenv import load_dotenv; load_dotenv("../.env"); import pytest; raise SystemExit(pytest.main(["-q", "tests/test_llm_smoke.py::test_hosted_llm_structured_smoke_call", "tests/test_llm_smoke.py::test_agentic_investigation_live_e2e"]))'
```

The frontend regression suite previously contained failures in legacy tests that still assert older Settings, Integrations, App shell, and investigation-page behavior. The INV-055 activity-labeling path is covered by the focused presentation tests below.

## Phase 7 end-to-end acceptance follow-up

### INV-055 evidence and what could be verified

The reported INV-055 observations are treated as the supplied live evidence. The persisted run payload, integration snapshot, database schema returned during that run, and model-call traces are not present in this checkout. A repository search found no `INV-055` or `INC-9E62AFC7` records. The two configured database hosts (`aws-0-us-east-2.pooler.supabase.com` and `aws-2-us-east-1.pooler.supabase.com`) fail DNS resolution here. The diagnostic scripts require a saved project UUID to load integrations; no project UUID is configured locally. I could not independently inspect or replay the persisted live record.

### Root causes found in the implementation

| Observed behavior | Root cause | Change |
|---|---|---|
| SQL assumed a column that was absent | `inspect_schema` normalized remote schema into a record, but the compact model-facing tool result prioritized schema/table and dropped column definitions. SQL accepted free-form text without a structured column contract or query-error recovery hint. | Preserve authorized column names, types, and primary-key markers through evidence compaction. Normalize null-like schema arguments and return SQLSTATE 42703 with the referenced table and a schema-inspection recovery path. |
| `{"schemas":"None"}` failed and looked unauthorized in the activity UI | The Pydantic contract required a list. Separately, the UI tested error-message substrings such as “unauthorized” before checking `invalid_query`. Backend validation-first behavior was already present in this checkout. | Convert null-like values and comma-separated schema strings safely; preserve authorization metadata for provider denials; classify `invalid_query` by status before generic error text. Validation failures remain blocked and do not count as authorization attempts. |
| A 42703 SQL failure was called unavailable telemetry | The final report builder appended every `EXECUTION_FAILURE` to `unavailable_signals`, although only `UNAVAILABLE` means a missing or unreachable capability. | Keep execution failures separate, retain the sanitized tool error as report uncertainty, and say that query failure does not prove the source is unavailable. |
| An error-rate incident was summarized as latency | The validator had a hard-coded Checkout/payment/latency fallback after removing an unsupported root cause. | Replace it with a generic inconclusive statement tied to the current incident; causal qualification now says “reported impact.” |
| Downstream Payment span was absent from citations | The final report depended on the model choosing and citing every important record; no coverage rule retained omitted high-signal downstream errors. | Add up to three missing citations for retrieved runtime error records using their stored summaries verbatim. Safety-added citations cannot count as model-provided support for diagnosis confidence, so they cannot upgrade an uncited diagnosis. |
| A failed tool could consume a turn without recovery | Argument-schema errors returned to the model but did not preserve the no-progress counter. SQL failures were retryable, but feedback did not identify schema inspection as the useful next action. | Treat local schema-validation errors as recoverable model-contract errors; keep the turn open and return the validation detail. SQLSTATE 42703 now carries schema-grounded recovery guidance. Retries and calls remain bounded by existing budgets. |
| Nearly all 30,000 tokens were consumed | The graph resends system/incident context and active tool schemas plus a bounded evidence digest. INV-055 per-call usage is unavailable, so the component share cannot be attributed. | Improve schema/error feedback and preserve a bounded set of missing high-signal citations. The 30,000-token cap and compaction remain unchanged. No live token reduction is claimed. |

The model-facing database tools now provide enough structural information to construct SQL after `inspect_schema`; regression tests use arbitrary table and column names. GitHub tools already support listing authorized source directories and reading bounded line-numbered files, with branch resolution and scope enforced server-side. Runtime error evidence activates authorized code capabilities. I kept this provider contract and did not add a ShopEasy-specific table/query builder or incident-specific action sequence.

### Why earlier corrections did not consistently appear live

The backend validation-before-authorization branch exists in this checkout, but the frontend’s error-message precedence still converted some `invalid_query` errors into “Unauthorized request.” This explains a visible discrepancy even if the backend rejected malformed arguments correctly. These repository changes—including the prior validation-order correction—are uncommitted local edits. The saved INV-055 record does not include a source revision and the database is unreachable, so I cannot confirm whether the live service ran this checkout or an older revision. Deployment metadata does not establish the running revision.

### Alternatives considered

- A new structured database-query capability or generated query builder would be a larger tool-contract change. Existing read-only SQL accepts authorized tables, and schema inspection can expose arbitrary provider schemas; preserving column definitions and making failures recoverable addresses the demonstrated gap without another abstraction.
- Automatically executing schema queries on the model’s behalf would obscure the tool decision and add provider traffic. The graph can retry with an explicit schema-inspection call after receiving SQLSTATE feedback.
- Increasing the 30,000-token cap or forcing every integration into every run would not fix incorrect schema assumptions and would change requested budget/scope behavior. Both remain unchanged.
- Replacing LangGraph or the shared MCP runtime would add complexity unrelated to the observed failures. Provider intersections, read-only SQL validation, repository allowlists, raw evidence history, citations, and audit events remain in place.

### Implemented changes in this follow-up

- `log-analyzer/app/serving/tools.py`: normalize schema inputs; expose column names/types; give SQLSTATE 42703 table-aware recovery guidance; preserve provider authorization activity.
- `log-analyzer/app/serving/supabase_mcp_provider.py`, `evidence_aggregation.py`, and `agentic_investigator.py`: retain authorized schema columns through compaction and keep malformed calls recoverable without authorization reclassification.
- `log-analyzer/app/serving/report_validator.py`: distinguish unavailable integrations from failed queries; cite material omitted runtime errors without upgrading diagnosis confidence; remove incident-specific latency fallback language.
- `log-analyzer/app/serving/investigation_state.py`: remove the default `orders, payments` table assumption from generic planning.
- `log-analyzer-frontend/src/utils/investigationPresentation.js`: classify explicit denials separately from invalid arguments by status and preserved activity metadata.
- Added regressions for the `"None"` schemas payload, arbitrary schema column preservation, 42703 recovery, report uncertainty and inconclusive handling, omitted Payment-span citation, malformed-argument recovery, and frontend authorization labeling.

### Verification and measured results

- Latest full offline backend run: **250 passed, 3 deselected**, including Phase 6 evaluation coverage. The deselected tests are the two hosted LLM smoke tests and the local loopback MCP test, which ran separately with socket access.
- Real local Streamable HTTP MCP server integration: **1 passed**, including an actual tool-level 42703 response, preserved execution-failure status, and schema-recovery guidance.
- Frontend activity-presentation suite: **8 passed**.
- Python `compileall` and `git diff --check`: passed.
- Regression-measured behavior: schema compaction carries bounded column definitions (up to 32); invalid schema arguments no longer terminate on the no-progress path; up to three omitted high-signal runtime errors are cited. These are behavior checks, not live token or diagnosis-quality measurements.

### Live verification and limitations

No hosted Grafana, Supabase, or GitHub diagnostic could run. Each diagnostic needs the saved project UUID, and configured database hosts fail DNS resolution. No hosted investigation was run; the previously approved LLM endpoint rejected the configured key with HTTP 401. The live acceptance target—one investigation joining runtime evidence, targeted database rows, and authorized source code—remains unmet. No live quality, latency, token, or tool-success improvement is claimed. The solution can still return `INCONCLUSIVE`; no automated remediation or authorization bypass was added.

Once database connectivity and the saved project UUID are available, run the independent diagnostics from `log-analyzer`:

```bash
export PROJECT_ID="<authorized project UUID>"
./.venv/bin/python scripts/diagnose_grafana_mcp.py --project-id "$PROJECT_ID" --incident-id INC-9E62AFC7
./.venv/bin/python scripts/diagnose_supabase_mcp.py --project-id "$PROJECT_ID"
./.venv/bin/python scripts/diagnose_github_mcp.py --project-id "$PROJECT_ID" --query "<error type or function observed in the Payment span>"
```

Then use the authenticated API to trigger an agentic investigation of the same incident. Resolve `INC-9E62AFC7` to its full incident UUID in the project’s incident list first:

```bash
curl -sS -H "Authorization: Bearer $PROJECT_TOKEN" "$API_URL/api/incidents"
curl -sS -X POST \
  -H "Authorization: Bearer $PROJECT_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"workflow":"agentic"}' \
  "$API_URL/api/incidents/$INCIDENT_UUID/investigate"
```

Inspect the returned investigation ID and verify the Payment span, schema-grounded SQL retry/result, and authorized source citation. Correct the hosted LLM credential before rerunning development-only smoke calls.

## INV-056 tool-contract follow-up

### Confirmed failure path

The Grafana argument builder produces this exact query for the INV-056 model payload:

```logql
{service_name="checkout"} |= "None"
```

This is valid LogQL. It tells Loki to search for the literal text `None`, so the empty result is expected even when warning/error logs exist in the same time window. The current `search_logs` schema defines `query` as an optional nullable string, and both the OpenAI tool conversion and Gemini Interactions adapter forward that contract (including `anyOf` for null) without changing it. The mapper correctly preserves arbitrary search terms; therefore globally converting `"None"` to null would silently break legitimate searches for that text.

The repeated normalization failures came from applying fixes inside selected input validators and provider adapters, after model-generated values were already bound to each tool schema. There was no common pre-validation normalization step. As a result, the same null-like string could be accepted, rejected, or interpreted as literal text depending on the field. Earlier changes are also uncommitted in this workspace; the supplied live run has no source revision attached, so it cannot establish whether the service used those changes.

### Metric trajectory finding

The Prometheus normalizer retained the range series in raw evidence and calculated minimum, peak, and sample count in metadata. The tool-message compactor then kept only `metric`, latest `value`, and `unit`; its fixed priority-key list discarded the trajectory summary. The final evidence digest likewise lacked first value, change, and direction. A later model turn could therefore see a single latest point and reasonably say the trajectory was unavailable. Raw evidence remains preserved; the loss was in the model-facing compact view.

### Changes in this pass

- Added a schema-driven boundary normalizer before Pydantic validation. It converts `"None"` and `"null"` to `None` only for optional tool fields; field metadata lets free-text search keep those words literal. Existing authorization still runs after validation and before execution.
- Tightened severity and schema-list input validation: omitted/null/empty optional filters normalize to no filter; valid single/list levels and comma-separated schema names are accepted; malformed values fail as invalid arguments rather than raising an uncaught `TypeError` or being string-coerced.
- Clarified that `search_logs.query` is literal text and should be omitted when no text filter is intended. This preserves the meaning of exact searches for `None` and `null` while making the optional behavior explicit to model providers.
- Added first finite metric value, sample count, peak/minimum, net change, and direction to compact evidence and the evidence digest. The original provider response and raw evidence remain intact.
- Added an offline no-LLM pipeline regression that invokes the registered `search_logs` tool, passes through project authorization and Grafana mapping, captures the exact remote arguments, and normalizes the simulated MCP response. Separate mapping tests pin the INV-056 LogQL string.

### Verification

- Focused contract/provider/context suite: **46 passed**.
- Expanded focused suite, including report-level false-negative correction: **55 passed**.
- Full offline backend suite: **257 passed, 3 deselected** in 30.55 seconds. The deselected cases are the two hosted LLM smoke calls and the real local Streamable HTTP MCP integration.
- The real local MCP integration was attempted separately, but this sandbox rejects loopback socket binding (`PermissionError: Operation not permitted`). The saved database URL hostname also failed DNS resolution, and no project UUID is configured. Therefore no independent hosted Grafana request, persisted INV-056 replay, or complete live investigation could be performed here.
- No live token, latency, tool-success, or diagnosis-quality improvement is claimed. The 30,000-token cap, providers, authorization checks, and integration activation behavior are unchanged.

When database connectivity and the saved project UUID are available, verify the live no-LLM request and normalized response with:

```bash
cd log-analyzer
export PROJECT_ID="<authorized project UUID>"
./.venv/bin/python scripts/diagnose_grafana_mcp.py --project-id "$PROJECT_ID" --incident-id INC-9E62AFC7
```

The diagnostic prints the sanitized actual MCP arguments (including generated LogQL), remote result status/count, and representative normalized evidence. Then run the investigation acceptance API steps above and confirm it sees expected logs, the full metric trend, and any warranted DB/source results. For local regressions:

```bash
cd log-analyzer
./.venv/bin/python -m pytest -q tests/test_evidence_aggregation_and_report_recovery.py tests/test_search_logs_contract.py tests/test_grafana_mcp_provider.py tests/test_agentic_optimization.py tests/test_phase7_evidence_driven_investigation.py
./.venv/bin/python -m pytest -q -k 'not test_hosted_llm_structured_smoke_call and not test_agentic_investigation_live_e2e and not test_end_to_end_real_streamable_http_supabase_mcp_and_multisource_agent'
```
