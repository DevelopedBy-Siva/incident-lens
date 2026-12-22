from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from pydantic import ValidationError

from app.serving.agentic_investigator import (
    ReportParseError,
    _extract_complete_top_level_fields,
    _parse_model_report,
    _preserve_recovered_diagnosis,
    run_agentic_investigation,
)
from app.serving.single_call_investigator import (
    _build_single_call_messages,
    _recover_truncated_report,
    run_single_call_investigation,
)
from app.data.scenarios import load_scenario
from app.serving.evidence_retrieval import PredefinedEvidenceBundle, collect_predefined_evidence
from app.serving.report_validator import _diagnostic_claim_supported
from app.shared.schemas import (
    DiagnosisStatus,
    EvidenceRecord,
    ModelInvestigationOutput,
    model_investigation_output_contract,
)
from app.shared.llm import LLMSettings, supports_structured_output
from langchain_core.messages import AIMessage
from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.outputs import ChatGeneration, ChatResult


@pytest.mark.parametrize(
    ("incident_evidence_enabled", "expected_supabase_calls"),
    [(False, 0), (True, 5)],
)
def test_predefined_evidence_respects_supabase_incident_evidence_opt_in(
    incident_evidence_enabled, expected_supabase_calls
):
    scenario = load_scenario("ecom-checkout-500-01")
    integration = SimpleNamespace(
        id="int-supabase-opt-in",
        project_id=scenario.get_initial_incident().project_id or "project-test",
        integration_type="supabase_mcp",
        enabled=True,
        config_json={
            "endpoint": "https://mcp.supabase.com/mcp?project_ref=project-test",
            "project_ref": "project-test",
            "incident_evidence_enabled": incident_evidence_enabled,
            "allowed_schemas": ["public"],
            "allowed_tables": ["orders"],
            "allowed_log_sources": ["postgres"],
            "server_tool_names": ["list_tables", "execute_sql", "query_logs"],
            "authorized_mcp_tools": ["list_tables", "execute_sql", "query_logs"],
            "tools": [
                {
                    "name": "list_tables",
                    "inputSchema": {"type": "object", "properties": {"schemas": {"type": "array"}}},
                },
                {
                    "name": "execute_sql",
                    "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}},
                },
                {
                    "name": "query_logs",
                    "inputSchema": {"type": "object", "properties": {"sql": {"type": "string"}}},
                },
            ],
        },
    )
    called_capabilities = []

    def fake_remote_call(*_args, **kwargs):
        called_capabilities.append(kwargs["capability_name"])
        return {
            "result": {
                "structured_content": [],
                "text_content": [],
                "resource_content": [],
                "is_error": False,
                "truncated": False,
            },
            "activity": {
                "integration_id": integration.id,
                "transport": "MCP",
                "result_status": "empty_result",
                "evidence_count": 0,
            },
        }

    with patch(
        "app.serving.tools.execute_authorized_integration_tool",
        side_effect=fake_remote_call,
    ):
        collect_predefined_evidence(
            scenario,
            investigation_id="inv-supabase-opt-in",
            workflow_name="single_call_llm_investigation",
            mcp_runtime=object(),
            mcp_integrations=[integration],
        )

    assert len(called_capabilities) == expected_supabase_calls
    if incident_evidence_enabled:
        assert set(called_capabilities) == {
            "inspect_schema",
            "get_connection_stats",
            "get_lock_waits",
            "get_slow_queries",
            "get_database_logs",
        }
    else:
        assert called_capabilities == []


def test_single_call_compacts_nested_loki_error_in_large_evidence_bundle():
    scenario = load_scenario("ecom-checkout-500-01")
    incident = scenario.get_initial_incident()
    nested_log = {
        "timestamp": "2026-12-21T13:00:05.238568+00:00",
        "labels": {
            "container": "incident-lens-shopeasy-1",
            "level": "error",
            "service": "inventory",
            "service_name": "inventory",
            "version": "1.0.0",
        },
        "structuredMetadata": {"detected_level": "error"},
        "parsed": {
            "correlation_id": "869d4a1c-aebd-4778-adab-6c1a2f00f123",
            "message": "inventory reservation database operation failed",
            "error_type": "OperationalError",
            "error": "psycopg.errors.LockNotAvailable: 55P03 could not obtain lock during inventory reservation",
        },
    }
    records = [
        EvidenceRecord(
            evidence_id=f"ev-filler-{index}",
            source_type="metric",
            source="inventory",
            summary=f"metric sample {index}",
            content=json.dumps({"metric": f"metric_{index}", "value": index}),
        )
        for index in range(34)
    ]
    records.append(
        EvidenceRecord(
            evidence_id="ev-loki-lock-error",
            source_type="log",
            source="inventory",
            summary="inventory reservation database operation failed",
            content=json.dumps(nested_log),
            metadata={"severity": "error"},
        )
    )
    bundle = PredefinedEvidenceBundle(incident=incident, evidence_records=records)

    messages = _build_single_call_messages(bundle)
    prompt = messages[1].content
    log_line = next(line for line in prompt.splitlines() if "[ev-loki-lock-error]" in line)

    assert "OperationalError" in log_line
    assert "55P03" in log_line
    assert "inventory reservation" in log_line
    assert len(log_line.split(": ", 1)[1]) <= 443


def _valid_report(**changes):
    payload = {
        "diagnosis_status": "likely",
        "severity": "medium",
        "disposition": "NEEDS_DEV",
        "confidence": 0.6,
        "summary": "Checkout errors coincided with a cache lock failure.",
        "root_cause": "Cache lock contention was associated with the observed checkout errors.",
        "observed_facts": ["[ev-log-1] CacheLockError was emitted by checkout-api."],
        "supporting_evidence_ids": ["ev-log-1"],
        "recommended_remediation": ["Review cache lock contention."],
    }
    payload.update(changes)
    return payload


def test_report_parser_accepts_plain_and_markdown_wrapped_json():
    payload = _valid_report()
    assert _parse_model_report(json.dumps(payload)).root_cause == payload["root_cause"]
    wrapped = f"Here is the report:\n```json\n{json.dumps(payload)}\n```"
    assert _parse_model_report(wrapped).diagnosis_status == DiagnosisStatus.LIKELY


def test_report_parser_rejects_truncated_outer_object_without_extracting_nested_evidence():
    response = '{"evidence":{"summary":"CacheLockError"},"diagnosis_status":"likely"'
    with pytest.raises(ReportParseError, match="truncated JSON investigation report object"):
        _parse_model_report(response)


def test_report_parser_rejects_nested_evidence_object_as_report():
    response = '{"summary":"CacheLockError"}'
    with pytest.raises(ValidationError):
        _parse_model_report(response)


def test_report_parser_rejects_missing_required_fields_and_multiple_objects():
    with pytest.raises(ValidationError):
        _parse_model_report('{"summary":"partial report"}')
    with pytest.raises(ReportParseError, match="multiple JSON objects"):
        _parse_model_report(json.dumps(_valid_report()) + "\n" + json.dumps(_valid_report()))
    with pytest.raises(ReportParseError, match="multiple JSON objects"):
        _parse_model_report(f"```json\n{json.dumps(_valid_report())}\n```\n{json.dumps(_valid_report())}")


def test_report_parser_rejects_malformed_and_output_limited_response():
    with pytest.raises(ReportParseError, match="Malformed JSON"):
        _parse_model_report('{"summary": nope}')
    with pytest.raises(ReportParseError, match="truncated JSON"):
        _parse_model_report('{"summary":"output limit reached",')


def test_top_level_recovery_keeps_complete_diagnosis_before_truncation():
    response = (
        '{"diagnosis_status":"likely","root_cause":"Cache lock contention",'
        '"observed_facts":["[ev-log-1] CacheLockError"],"summary":"unfinished'
    )
    recovered = _extract_complete_top_level_fields(response)
    assert recovered["diagnosis_status"] == "likely"
    assert recovered["root_cause"] == "Cache lock contention"
    assert recovered["observed_facts"] == ["[ev-log-1] CacheLockError"]


def test_top_level_recovery_does_not_treat_nested_evidence_as_diagnosis():
    assert _extract_complete_top_level_fields('{"evidence":{"summary":"CacheLockError"}') == {}


def test_repair_preserves_recovered_diagnosis_and_citations():
    candidate = ModelInvestigationOutput.model_validate(_valid_report(
        diagnosis_status="supported",
        root_cause="New unverified conclusion",
        supporting_evidence_ids=["ev-new"],
    ))
    recovered = {
        "diagnosis_status": "likely",
        "root_cause": "Cache lock contention",
        "observed_facts": ["[ev-log-1] CacheLockError was emitted."],
        "supporting_evidence_ids": ["ev-log-1"],
    }
    repaired = _preserve_recovered_diagnosis(candidate, recovered)
    assert repaired.diagnosis_status == DiagnosisStatus.LIKELY
    assert repaired.root_cause == "Cache lock contention"
    assert repaired.supporting_evidence_ids == ["ev-log-1"]


def test_repair_recovers_missing_status_only_when_it_preserves_the_exact_root():
    matching = ModelInvestigationOutput.model_validate(_valid_report(
        diagnosis_status="likely",
        root_cause="Cache lock contention",
    ))
    recovered = {
        "root_cause": "Cache lock contention",
        "summary": "Cache lock contention occurred.",
        "observed_facts": ["[ev-log-1] CacheLockError was emitted."],
        "supporting_evidence_ids": ["ev-log-1"],
    }
    preserved = _preserve_recovered_diagnosis(matching, recovered)
    assert preserved.diagnosis_status == DiagnosisStatus.LIKELY
    assert preserved.root_cause == recovered["root_cause"]

    changed = matching.model_copy(update={"root_cause": "Unrelated unverified cause"})
    rejected = _preserve_recovered_diagnosis(changed, recovered)
    assert rejected.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert rejected.root_cause is None
    assert recovered["root_cause"] in rejected.hypotheses
    assert rejected.supporting_evidence_ids == ["ev-log-1"]


def test_repair_with_no_recoverable_diagnosis_is_explicitly_inconclusive():
    candidate = ModelInvestigationOutput.model_validate(_valid_report())
    repaired = _preserve_recovered_diagnosis(candidate, {"summary": "partial"})
    assert repaired.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert repaired.root_cause is None
    assert repaired.supporting_evidence_ids == []
    assert any("could not be recovered" in item for item in repaired.uncertainties)


def test_scripted_agentic_repair_preserves_original_diagnosis_and_records_provenance():
    original = (
        '{"diagnosis_status":"likely","severity":"medium","disposition":"NEEDS_DEV",'
        '"confidence":0.6,"summary":"Cache failure observed.",'
        '"root_cause":"Cache lock contention was associated with checkout errors.",'
        '"observed_facts":["[ev-log-captured] CacheLockError emitted."],'
        '"supporting_evidence_ids":["ev-log-captured"],'
    )
    repair = json.dumps(_valid_report(
        diagnosis_status="supported",
        root_cause="A completely different new conclusion",
        observed_facts=["[ev-new] invented"],
        supporting_evidence_ids=["ev-new"],
    ))
    model = MagicMock()
    bound = MagicMock()
    model.bind_tools.return_value = bound
    bound.invoke.return_value = AIMessage(
        content=original,
        response_metadata={"finish_reason": "length"},
        usage_metadata={"input_tokens": 100, "output_tokens": 100, "total_tokens": 200},
    )
    model.invoke.return_value = AIMessage(
        content=repair,
        response_metadata={"finish_reason": "stop"},
        usage_metadata={"input_tokens": 100, "output_tokens": 100, "total_tokens": 200},
    )
    events = []
    report = run_agentic_investigation(
        load_scenario("ecom-checkout-500-01"),
        investigation_id="inv-scripted-repair",
        settings=LLMSettings(provider="nvidia", model="scripted", api_key="sk-test"),
        chat_model=model,
        initial_evidence=[EvidenceRecord(
            evidence_id="ev-log-captured",
            source_type="log",
            source="checkout-api",
            summary="CacheLockError emitted.",
            content="CacheLockError emitted by checkout-api during checkout.",
        )],
        on_event=events.append,
    )
    validation = next(event for event in events if event.get("type") == "validation_result")
    repaired_candidate = validation["candidate"]
    assert repaired_candidate["diagnosis_status"] == "likely"
    assert repaired_candidate["root_cause"] == "Cache lock contention was associated with checkout errors."
    assert repaired_candidate["supporting_evidence_ids"] == ["ev-log-captured"]
    assert validation["candidate_origin"] == "repaired"
    assert validation["repair_used"] is True
    assert validation["first_pass_report_success"] is False
    parse_failure = next(event for event in events if event.get("type") == "report_parse_failure")
    assert parse_failure["finish_reason"] == "length"
    assert parse_failure["effective_output_token_limit"] > 0
    repair_start = next(event for event in events if event.get("type") == "report_repair" and event.get("status") == "started")
    assert "Cache lock contention" in json.dumps(repair_start["repair_input"])
    assert report.execution_status.value == "completed"


def test_nvidia_provider_does_not_claim_native_structured_output_support():
    assert supports_structured_output("nvidia") is False
    assert supports_structured_output("openai") is True


def test_supported_provider_uses_native_structured_output_for_forced_finalization():
    raw_text = json.dumps(_valid_report(
        diagnosis_status="inconclusive",
        root_cause=None,
        observed_facts=[],
        supporting_evidence_ids=[],
        uncertainties=["No diagnostic evidence was retrieved."],
    ))

    class StructuredRunnable:
        def __init__(self, model):
            self.model = model

        def invoke(self, messages, config=None):
            raw = self.model.invoke(messages, config=config)
            return {
                "raw": raw,
                "parsed": ModelInvestigationOutput.model_validate_json(raw.content),
                "parsing_error": None,
            }

    class ScriptedStructuredModel(BaseChatModel):
        structured_calls: int = 0

        @property
        def _llm_type(self) -> str:
            return "scripted_structured"

        def with_structured_output(self, schema, *, include_raw=False, **kwargs):
            assert schema is ModelInvestigationOutput
            assert include_raw is True
            self.structured_calls += 1
            return StructuredRunnable(self)

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            raw = AIMessage(
                content=raw_text,
                response_metadata={"finish_reason": "stop"},
                usage_metadata={"input_tokens": 100, "output_tokens": 80, "total_tokens": 180},
            )
            return ChatResult(generations=[ChatGeneration(message=raw)])

    model = ScriptedStructuredModel()
    events = []
    report = run_agentic_investigation(
        load_scenario("ecom-checkout-500-01"),
        investigation_id="inv-scripted-structured",
        settings=LLMSettings(provider="openai", model="scripted", api_key="sk-test"),
        chat_model=model,
        max_model_calls=1,
        on_event=events.append,
    )
    invocation = next(
        event for event in events
        if event.get("type") == "step" and event.get("stage") == "model_invocation"
    )
    assert model.structured_calls == 1
    assert invocation["structured_output_mode"] == "json_schema"
    assert invocation["model_output"] == raw_text
    assert report.execution_status.value == "completed"


def test_ordinary_completion_converges_on_report_stage_and_preserves_handoff():
    inconclusive_report = _valid_report(
        diagnosis_status="inconclusive",
        root_cause=None,
        observed_facts=[],
        supporting_evidence_ids=[],
        uncertainties=["The available evidence does not establish a cause."],
    )
    final_json = json.dumps(inconclusive_report)

    class ScriptedModel(BaseChatModel):
        responses: list[str]

        @property
        def _llm_type(self) -> str:
            return "scripted_handoff"

        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            response = self.responses.pop(0)
            return ChatResult(generations=[ChatGeneration(message=AIMessage(
                content=response,
                response_metadata={"finish_reason": "stop"},
                usage_metadata={"input_tokens": 100, "output_tokens": 80, "total_tokens": 180},
            ))])

    model = ScriptedModel(responses=[
        "Working diagnosis: evidence is insufficient. I found no supporting telemetry.",
        final_json,
    ])
    events = []
    report = run_agentic_investigation(
        load_scenario("ecom-checkout-500-01"),
        investigation_id="inv-scripted-handoff",
        settings=LLMSettings(provider="nvidia", model="scripted", api_key="sk-test"),
        chat_model=model,
        initial_evidence=[EvidenceRecord(
            evidence_id="ev-handoff-log",
            source_type="log",
            source="checkout-api",
            summary="A checkout HTTP 500 was observed.",
            content="A checkout HTTP 500 was observed; the available evidence does not establish a cause.",
        )],
        max_model_calls=4,
        on_event=events.append,
    )

    invocations = [
        event for event in events
        if event.get("type") == "step" and event.get("stage") == "model_invocation"
    ]
    action_repair = next(event for event in events if event.get("type") == "action_repair")
    assert len(invocations) == 1
    assert invocations[0]["finalization_context"] is False
    assert invocations[0]["model_call_number"] == 2
    assert action_repair["model_call_number"] == 1
    assert action_repair["raw_model_output"].startswith("Working diagnosis: evidence is insufficient")
    assert action_repair["finish_reason"] == "stop"
    assert action_repair["effective_output_token_limit"] == 2200
    assert report.metrics.model_calls == 2
    assert report.execution_status.value == "completed"
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert not any(event.get("type") == "report_parse_failure" for event in events)


def test_malformed_repair_uses_fallback_and_keeps_execution_failure_visible():
    model = MagicMock()
    bound = MagicMock()
    model.bind_tools.return_value = bound
    bound.invoke.return_value = AIMessage(
        content='{"diagnosis_status":"likely","summary":"truncated',
        response_metadata={"finish_reason": "length"},
    )
    model.invoke.return_value = AIMessage(
        content='{"summary":"repair also truncated",',
        response_metadata={"finish_reason": "length"},
    )
    events = []
    report = run_agentic_investigation(
        load_scenario("ecom-checkout-500-01"),
        investigation_id="inv-scripted-failed-repair",
        settings=LLMSettings(provider="nvidia", model="scripted", api_key="sk-test"),
        chat_model=model,
        on_event=events.append,
    )
    validation = next(event for event in events if event.get("type") == "validation_result")
    failed_repair = next(
        event for event in events
        if event.get("type") == "report_repair" and event.get("status") == "failed"
    )
    assert validation["candidate_origin"] == "fallback"
    assert validation["repair_used"] is True
    assert report.execution_status.value == "failed"
    assert report.diagnosis_status == DiagnosisStatus.INCONCLUSIVE
    assert failed_repair["finish_reason"] == "length"
    assert failed_repair["parse_exception"]


def test_single_call_truncation_is_reported_as_serialization_failure_without_extra_call():
    truncated = '{"diagnosis_status":"likely","summary":"output truncated'

    class TruncatedStructuredRunnable:
        def __init__(self, model):
            self.model = model

        def invoke(self, _messages, config=None):
            self.model.calls += 1
            raw = AIMessage(
                content=truncated,
                response_metadata={"finish_reason": "length"},
                usage_metadata={"input_tokens": 500, "output_tokens": 2200, "total_tokens": 2700},
            )
            return {"raw": raw, "parsed": None, "parsing_error": "incomplete JSON"}

    class TruncatedModel(BaseChatModel):
        calls: int = 0

        @property
        def _llm_type(self) -> str:
            return "scripted_truncated_single_call"

        def with_structured_output(self, schema, *, include_raw=False, **kwargs):
            assert schema is ModelInvestigationOutput
            assert include_raw is True
            return TruncatedStructuredRunnable(self)

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            self.calls += 1
            raise AssertionError("the scripted structured runnable owns the only response")

    model = TruncatedModel()
    events = []
    report = run_single_call_investigation(
        load_scenario("ecom-checkout-500-01"),
        investigation_id="inv-single-truncated",
        settings=LLMSettings(provider="openai", model="scripted", api_key="sk-test"),
        chat_model=model,
        on_event=events.append,
    )
    parse_failure = next(event for event in events if event.get("type") == "report_parse_failure")
    failed_invocation = next(
        event for event in events
        if event.get("type") == "step" and event.get("stage") == "model_invocation" and event.get("failure_class")
    )
    assert model.calls == 1
    assert parse_failure["finish_reason"] == "length"
    assert parse_failure["effective_output_token_limit"] == 2200
    assert parse_failure["failure_class"] == "report_serialization"
    assert failed_invocation["failure_class"] == "report_serialization"
    assert report.execution_status.value == "failed"
    assert report.error_message.startswith("report_parse_error:")


def test_single_call_recovers_only_complete_diagnostic_fields_from_truncation():
    scenario = load_scenario("ecom-checkout-500-01")
    bundle = collect_predefined_evidence(
        scenario,
        investigation_id="inv-single-recovery-probe",
        workflow_name="single_call_recovery_probe",
    )
    incomplete = '{"diagnosis_status":"likely","summary":"unfinished'
    assert _recover_truncated_report(incomplete, bundle) is None

    complete_prefix = json.dumps(_valid_report())[:-1]
    recovered = _recover_truncated_report(complete_prefix, bundle)
    assert recovered is not None
    assert recovered.diagnosis_status == DiagnosisStatus.LIKELY
    assert recovered.root_cause == _valid_report()["root_cause"]
    assert "ev-log-1" in recovered.supporting_evidence_ids
    assert any("truncated" in item.lower() for item in recovered.uncertainties)


@pytest.mark.parametrize(
    ("claim", "evidence", "expected"),
    [
        ("Cache lock contention", "CacheLockError raised by checkout-api", True),
        ("External payment gateway errors", "ExternalPaymentGatewayError", True),
        ("database query timeout", "db_pool_utilization_pct and query timeout", True),
        ("cache failure", "unrelated inventory quantity mismatch", False),
        ("gateway failure", "supergatewayproxy returned 200", False),
        ("CacheLockError caused the failure", "CacheLockError was logged", True),
        ("A database deadlock caused the failure", "database query completed normally", False),
    ],
)
def test_diagnostic_terminology_matches_compounds_without_substring_false_positives(claim, evidence, expected):
    assert _diagnostic_claim_supported(claim, evidence) is expected


def test_captured_ecommerce_candidates_retain_compound_diagnostic_terms():
    captured = {
        "ecom-inc-03": (
            "payment-service external payment gateway authentication failure (invalid_client_credential)",
            "ExternalPaymentGatewayError: HTTP 401 unauthorized code=invalid_client_credential",
        ),
        "ecom-inc-12": (
            "payment-service invalid_client_credential causing HTTP 401 from external payment gateway",
            "payment-service returned ExternalPaymentGatewayError HTTP 401 invalid_client_credential",
        ),
        "ecom-inc-16": (
            "Redis OOM preventing inventory-service cache lock acquisition, causing checkout-service upstream dependency errors",
            "inventory-service CacheLockError SET inv:lock:sku-4410 failed error=OOM; Redis OOM; checkout-service UpstreamDependencyError",
        ),
        "ecom-inc-17": (
            "Redis OOM preventing inventory-service cache lock SET operations, causing checkout-service upstream dependency errors",
            "inventory-service CacheLockError SET inv:lock:sku-4410 failed error=OOM; Redis OOM; checkout-service UpstreamDependencyError",
        ),
        "ecom-inc-18": (
            "Redis OOM preventing inventory-service cache locks, causing checkout-service upstream dependency errors",
            "inventory-service CacheLockError SET inv:lock:sku-4410 failed error=OOM; Redis OOM; checkout-service UpstreamDependencyError",
        ),
    }
    assert all(_diagnostic_claim_supported(claim, evidence) for claim, evidence in captured.values())


def test_hedged_differential_uncertainty_preserves_grounded_root_cause():
    from app.serving.report_validator import validate_and_finalize_report
    from app.shared.schemas import EvidenceRecord, ExecutionMetrics, ExecutionStatus, IncidentInput

    ev_log = EvidenceRecord(
        evidence_id="ev-pool-log",
        source_type="log",
        source="checkout-service",
        summary="ConnectionAcquireTimeout on orders-primary",
        content="ConnectionAcquireTimeout: pool=orders-primary timeout_ms=3000 active=50/50 queued=29 route=/api/v1/checkout",
        metadata={"error_type": "ConnectionAcquireTimeout", "pool": "orders-primary"},
    )
    ev_met = EvidenceRecord(
        evidence_id="ev-pool-met",
        source_type="metric",
        source="checkout-service",
        summary="db_pool_utilization_pct=100.0 percent",
        content="db_pool_utilization_pct=100.0 percent",
        metadata={"metric": "db_pool_utilization_pct", "value": 100.0, "series_peak": 100.0},
    )
    incident = IncidentInput(incident_id="inc-pool-hedge", source="checkout-service")
    candidate = ModelInvestigationOutput.model_validate({
        "diagnosis_status": "supported",
        "severity": "high",
        "disposition": "NEEDS_ONCALL",
        "confidence": 0.85,
        "summary": (
            "checkout-service experienced 500 responses driven by orders-primary connection pool "
            "exhaustion (active=50/50, queued=29); exact trigger (leak vs. traffic spike vs. downstream slowness) unconfirmed."
        ),
        "root_cause": (
            "orders-primary database connection pool exhaustion on checkout-service (active=50/50, queued=29) "
            "causing ConnectionAcquireTimeout errors and 500 responses on checkout; "
            "exact trigger (leak vs. traffic spike vs. downstream slowness) unconfirmed."
        ),
        "observed_facts": [
            "[ev-pool-log] ConnectionAcquireTimeout on orders-primary (active=50/50, queued=29).",
            "[ev-pool-met] db_pool_utilization_pct reached 100%.",
        ],
        "supporting_evidence_ids": ["ev-pool-log", "ev-pool-met"],
        "recommended_remediation": [
            "Inspect checkout-service pool sizing and whether a traffic spike or connection leak occurred.",
        ],
    })
    report = validate_and_finalize_report(
        investigation_id="inv-hedge-1",
        workflow_name="agentic_investigation",
        incident=incident,
        candidate=candidate,
        retrieved_evidence=[ev_log, ev_met],
        unavailable_signals=[],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=4),
    )
    assert report.diagnosis_status == DiagnosisStatus.LIKELY
    assert report.root_cause is not None
    assert "ConnectionAcquireTimeout" in report.root_cause
    assert "unsupported_root_cause_removed" not in report.guardrail_decision.tags


def test_unknown_triggers_remain_uncertain_without_erasing_observed_mechanisms():
    from app.serving.report_validator import validate_and_finalize_report
    from app.shared.schemas import EvidenceRecord, ExecutionMetrics, ExecutionStatus, IncidentInput

    # A caller-observed dependency timeout is a supported failure mechanism even
    # when downstream telemetry cannot identify why that dependency timed out.
    ev_caller = EvidenceRecord(
        evidence_id="ev-caller-only",
        source_type="log",
        source="checkout-service",
        summary="UpstreamDependencyError: service=inventory-service timed out after 2500ms",
        content="UpstreamDependencyError: service=inventory-service timed out after 2500ms",
        metadata={"error_type": "UpstreamDependencyError", "downstream": "inventory-service"},
    )
    symptom_report = validate_and_finalize_report(
        investigation_id="inv-symptom-only",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-symptom-only", source="checkout-service"),
        candidate=ModelInvestigationOutput.model_validate({
            "diagnosis_status": "likely",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.65,
            "summary": "checkout-service calls to inventory-service timed out.",
            "root_cause": "checkout-service calls to inventory-service timed out after 2500ms; the inventory-side failure itself is unconfirmed because inventory-service logs returned empty.",
            "observed_facts": ["[ev-caller-only] UpstreamDependencyError timed out after 2500ms."],
            "supporting_evidence_ids": ["ev-caller-only"],
        }),
        retrieved_evidence=[ev_caller],
        unavailable_signals=["traces unavailable"],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=5),
    )
    assert symptom_report.diagnosis_status == DiagnosisStatus.LIKELY
    assert symptom_report.root_cause is not None
    assert any("traces unavailable" in item.lower() for item in symptom_report.uncertainties)

    # Missing deployment history limits attribution of the credential change;
    # it does not erase the directly observed authentication failure.
    ev_auth = EvidenceRecord(
        evidence_id="ev-auth-401",
        source_type="log",
        source="payment-service",
        summary="ExternalPaymentGatewayError HTTP 401 invalid_client_credential",
        content="ExternalPaymentGatewayError: HTTP 401 unauthorized code=invalid_client_credential",
        metadata={"error_type": "ExternalPaymentGatewayError", "error_code": "invalid_client_credential"},
    )
    auth_gap_report = validate_and_finalize_report(
        investigation_id="inv-auth-gap",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-auth-gap", source="checkout-service"),
        candidate=ModelInvestigationOutput.model_validate({
            "diagnosis_status": "supported",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.85,
            "summary": "ExternalPaymentGatewayError HTTP 401 invalid_client_credential in payment-service.",
            "root_cause": "ExternalPaymentGatewayError returned HTTP 401 with invalid_client_credential in payment-service.",
            "observed_facts": ["[ev-auth-401] ExternalPaymentGatewayError HTTP 401 invalid_client_credential."],
            "uncertainties": ["The initiating credential change is unknown because deployment history could not be retrieved."],
            "supporting_evidence_ids": ["ev-auth-401"],
        }),
        retrieved_evidence=[ev_auth],
        unavailable_signals=[],
        tool_failures=["get_deployments: RuntimeError: deployment registry returned HTTP 503"],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=5),
    )
    assert auth_gap_report.diagnosis_status == DiagnosisStatus.SUPPORTED
    assert auth_gap_report.root_cause is not None
    assert any("deployment registry" in item.lower() for item in auth_gap_report.uncertainties)

    # Case 3: Concrete Redis OOM + CacheLockError + checkout cascade survives an unrelated get_metrics timeout -> LIKELY
    ev_redis = EvidenceRecord(
        evidence_id="ev-redis-oom",
        source_type="log",
        source="redis",
        summary="OOM command not allowed when used memory > 'maxmemory'",
        content="OOM command not allowed when used memory > 'maxmemory'",
        metadata={"error": "OOM"},
    )
    ev_inv = EvidenceRecord(
        evidence_id="ev-inv-lock",
        source_type="log",
        source="inventory-service",
        summary="CacheLockError: SET inv:lock failed error=OOM",
        content="CacheLockError: SET inv:lock failed error=OOM command not allowed when used memory > 'maxmemory'",
        metadata={"error_type": "CacheLockError"},
    )
    ev_co = EvidenceRecord(
        evidence_id="ev-co-dep",
        source_type="log",
        source="checkout-service",
        summary="UpstreamDependencyError: service=inventory-service status=503",
        content="UpstreamDependencyError: service=inventory-service route=/api/v1/reserve status=503",
        metadata={"error_type": "UpstreamDependencyError", "downstream": "inventory-service"},
    )
    oom_report = validate_and_finalize_report(
        investigation_id="inv-oom-tool-fail",
        workflow_name="agentic_investigation",
        incident=IncidentInput(incident_id="inc-oom-tool-fail", source="checkout-service"),
        candidate=ModelInvestigationOutput.model_validate({
            "diagnosis_status": "likely",
            "severity": "high",
            "disposition": "NEEDS_ONCALL",
            "confidence": 0.75,
            "summary": "Redis OOM triggered inventory CacheLockError and checkout 500s.",
            "root_cause": "Redis maxmemory OOM prevented inventory-service cache lock acquisition.",
            "observed_facts": [
                "[ev-redis-oom] Redis OOM command not allowed.",
                "[ev-inv-lock] inventory-service CacheLockError on SET inv:lock.",
                "[ev-co-dep] checkout-service received 503 UpstreamDependencyError from inventory-service.",
            ],
            "supporting_evidence_ids": ["ev-redis-oom", "ev-inv-lock", "ev-co-dep"],
        }),
        retrieved_evidence=[ev_redis, ev_inv, ev_co],
        unavailable_signals=[],
        tool_failures=["get_metrics: TimeoutError: metrics query timed out"],
        execution_status=ExecutionStatus.COMPLETED,
        metrics=ExecutionMetrics(model_calls=3, tool_calls=5),
    )
    assert oom_report.diagnosis_status == DiagnosisStatus.LIKELY
    assert oom_report.root_cause is not None


def test_agentic_truncation_recovery_when_repair_budget_exhausted():
    # JSON truncates on trailing ticket_body while all core diagnostic fields are complete,
    # and max_model_calls is already exhausted so repair cannot run.
    prefix_payload = _valid_report(
        diagnosis_status="likely",
        root_cause="Redis maxmemory OOM prevented cache lock acquisition.",
        observed_facts=["[ev-log-0106] CacheLockError: OOM command not allowed."],
        supporting_evidence_ids=["ev-log-0106"],
        ticket_body="Complete prefix",
    )
    full_json = json.dumps(prefix_payload)
    truncated_on_ticket_body = full_json[:-10]  # clip inside trailing ticket_body

    model = MagicMock()
    bound = MagicMock()
    model.bind_tools.return_value = bound
    model.invoke.return_value = AIMessage(
        content=truncated_on_ticket_body,
        response_metadata={"finish_reason": "length"},
        usage_metadata={"input_tokens": 200, "output_tokens": 400, "total_tokens": 600},
    )
    bound.invoke.return_value = model.invoke.return_value

    events = []
    report = run_agentic_investigation(
        load_scenario("ecom-checkout-500-01"),
        investigation_id="inv-tail-recover",
        settings=LLMSettings(provider="nvidia", model="scripted", api_key="sk-test"),
        chat_model=model,
        max_model_calls=1,
        on_event=events.append,
    )
    validation = next(e for e in events if e.get("type") == "validation_result")
    assert report.execution_status.value == "completed"
    assert validation["candidate_origin"] == "recovered"
    assert any("truncated" in u.lower() for u in report.uncertainties)
