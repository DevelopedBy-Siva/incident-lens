"""Tests for incident fixtures, tool contracts, and LangSmith tracing."""

from __future__ import annotations

import json
import os
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.data.scenarios import (
    SCENARIOS_DIR,
    InvalidScenarioIdError,
    ScenarioFixture,
    ScenarioNotFoundError,
    list_scenario_ids,
    load_scenario,
)
from app.evaluation.dataset import load_eval_cases
from app.serving.tools import (
    MAX_RECORDS_PER_TOOL_CALL,
    build_investigation_tools,
)
from app.shared import langsmith as langsmith_mod
from app.shared.schemas import ToolOutcomeStatus


EVALUATIONS_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "evaluations"


def _tools_by_name(scenario, **kwargs):
    tools = build_investigation_tools(scenario, **kwargs)
    return {tool.name: tool for tool in tools}


def test_scenario_loader_exposes_symptom_only_incident_and_isolates_evals():
    ids = list_scenario_ids()
    assert "ecom-checkout-500-01" in ids
    assert "ecom-checkout-500-02" in ids

    scenario = load_scenario("ecom-checkout-500-01")
    incident = scenario.get_initial_incident()

    assert incident.source == "checkout-api"
    assert incident.incident_id == "inc-ecom-500-01"
    combined_initial = " ".join(
        [
            scenario.scenario_id,
            scenario.title,
            scenario.description,
            incident.signature or "",
            *incident.sample_lines,
            json.dumps(incident.metadata),
        ]
    ).lower()
    assert "pool" not in combined_initial
    assert "exhaust" not in combined_initial
    assert "demand" not in combined_initial


def test_fixture_metric_catalog_and_trace_id_queries_use_source_records():
    scenario = load_scenario("ecom-inc-01")
    tools = _tools_by_name(scenario, investigation_id="inv-evidence-catalog")
    catalog = tools["list_metrics"].invoke({"service": "checkout-service"})
    assert catalog["status"] == ToolOutcomeStatus.OK.value
    metric_names = {row["metric"] for row in catalog["output"]["metrics"]}
    assert "db_pool_utilization_pct" in metric_names
    assert "request_rate_rps" in metric_names

    trace_fixture = scenario._fixture.traces[0]
    trace_time = trace_fixture.timestamp
    trace_result = tools["get_traces"].invoke({
        "service": trace_fixture.service,
        "time_range": {
            "start": (trace_time - timedelta(minutes=1)).isoformat(),
            "end": (trace_time + timedelta(minutes=1)).isoformat(),
        },
        "trace_id": trace_fixture.trace_id,
    })
    assert trace_result["status"] == ToolOutcomeStatus.OK.value
    assert [row["evidence_id"] for row in trace_result["output"]["records"]] == [trace_fixture.evidence_id]
    assert not hasattr(scenario, "expected_root_cause")
    assert not hasattr(scenario, "expected_diagnosis_status")

    # Path traversal and evaluation files cannot be loaded through scenario provider.
    for bad_id in (
        "../evaluations/ecom-checkout-500-01",
        "../../etc/passwd",
        "ecom/checkout",
        "INVALID_CAPS",
    ):
        with pytest.raises(InvalidScenarioIdError):
            load_scenario(bad_id)

    with pytest.raises(ScenarioNotFoundError):
        load_scenario("nonexistent-scenario-99")

    # Evaluation reference files stay strictly separated on disk.
    eval_normal = json.loads((EVALUATIONS_DIR / "ecom-checkout-500-01.json").read_text())
    eval_missing = json.loads((EVALUATIONS_DIR / "ecom-checkout-500-02.json").read_text())
    assert eval_normal["expected_diagnosis_status"] == "supported"
    assert eval_missing["expected_diagnosis_status"] == "inconclusive"
    assert SCENARIOS_DIR != EVALUATIONS_DIR


def test_required_reference_evidence_is_retrievable_through_the_scoped_tools():
    """Keep scorer evidence IDs aligned with the service/time filters used by tools."""
    for case in load_eval_cases("all"):
        scenario = load_scenario(case.scenario_id)
        tools = _tools_by_name(scenario, investigation_id=f"inv-audit-{case.scenario_id}")
        records = {
            record.evidence_id: (kind, record)
            for kind in ("logs", "metrics", "deployments", "traces")
            for record in getattr(scenario._fixture, kind)
        }
        for evidence_id in case.reference.supporting_evidence_criteria.required_evidence_ids:
            kind, record = records[evidence_id]
            assert record.service in scenario.allowed_services
            assert record.timestamp is not None
            window = {
                "start": (record.timestamp - timedelta(minutes=1)).isoformat(),
                "end": (record.timestamp + timedelta(minutes=1)).isoformat(),
            }
            arguments = {"service": record.service, "time_range": window}
            if kind == "logs":
                tool_name = "search_logs"
            elif kind == "metrics":
                tool_name = "get_metrics"
                arguments["metric"] = record.metric
            elif kind == "deployments":
                tool_name = "get_deployments"
            else:
                tool_name = "get_traces"
                arguments["trace_id"] = record.trace_id

            result = tools[tool_name].invoke(arguments)
            assert result["success"] is True, (case.scenario_id, evidence_id, result)
            assert evidence_id in result["evidence_ids"], (case.scenario_id, evidence_id, result)


def test_scenario_fixture_rejects_duplicate_evidence_ids():
    raw = json.loads((SCENARIOS_DIR / "ecom-checkout-500-01.json").read_text())
    raw["metrics"][0]["evidence_id"] = raw["logs"][0]["evidence_id"]
    with pytest.raises(ValueError, match="Duplicate evidence_id"):
        ScenarioFixture.model_validate(raw)


def test_four_tools_retrieve_matching_evidence_and_enforce_time_and_filtering():
    scenario = load_scenario("ecom-checkout-500-01")
    tools = _tools_by_name(scenario, investigation_id="inv-p2-01")

    # 1. search_logs: matching query in window
    logs_res = tools["search_logs"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:31:00Z",
            },
            "query": "ConnectionAcquisitionTimeout",
        }
    )
    assert logs_res["success"] is True
    assert logs_res["status"] == ToolOutcomeStatus.OK.value
    assert logs_res["evidence_ids"] == ["ev-log-0106", "ev-log-0107", "ev-log-0108"]
    assert len(logs_res["output"]["records"]) == 3
    assert all(
        r["evidence_id"] in logs_res["evidence_ids"]
        for r in logs_res["output"]["records"]
    )

    # Narrow time window excludes earlier/later logs
    narrow_logs = tools["search_logs"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:27:00Z",
                "end": "2026-11-14T18:28:30Z",
            },
            "query": "ConnectionAcquisitionTimeout",
        }
    )
    assert narrow_logs["evidence_ids"] == ["ev-log-0106", "ev-log-0107"]

    # 2. get_metrics: pool utilization, request traffic, and healthy DB metrics
    pool_res = tools["get_metrics"].invoke(
        {
            "service": "checkout-api",
            "metric": "db_pool_utilization_pct",
            "time_range": {
                "start": "2026-11-14T18:00:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
        }
    )
    assert pool_res["status"] == ToolOutcomeStatus.OK.value
    assert pool_res["evidence_ids"] == [
        "ev-met-0101",
        "ev-met-0102",
        "ev-met-0103",
        "ev-met-0104",
        "ev-met-0105",
    ]

    db_res = tools["get_metrics"].invoke(
        {
            "service": "orders-db",
            "metric": "db_cpu_pct",
            "time_range": {
                "start": "2026-11-14T18:00:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
        }
    )
    assert db_res["status"] == ToolOutcomeStatus.OK.value
    assert db_res["evidence_ids"] == ["ev-met-0112"]

    # 3. get_deployments: up to 7 days supported for deployment history
    dep_res = tools["get_deployments"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-10T00:00:00Z",
                "end": "2026-11-14T19:00:00Z",
            },
        }
    )
    assert dep_res["status"] == ToolOutcomeStatus.OK.value
    assert dep_res["evidence_ids"] == ["ev-dep-0101"]

    # 4. get_traces: distributed traces showing db.pool.acquire wait time
    trace_res = tools["get_traces"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
        }
    )
    assert trace_res["status"] == ToolOutcomeStatus.OK.value
    assert trace_res["evidence_ids"] == ["ev-trc-0102", "ev-trc-0103"]
    assert "db.pool.acquire=3001.5ms(timeout)" in trace_res["output"]["records"][0]["content"]


def test_tools_differentiate_empty_invalid_unavailable_and_execution_failure():
    normal = load_scenario("ecom-checkout-500-01")
    normal_tools = _tools_by_name(normal)

    # Empty result: valid query, valid scope, no matches
    empty_res = normal_tools["search_logs"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
            "query": "OutOfMemoryError",
        }
    )
    assert empty_res["success"] is True
    assert empty_res["status"] == ToolOutcomeStatus.EMPTY.value
    assert empty_res["output"]["count"] == 0
    assert empty_res["evidence_ids"] == []

    # Invalid query: out-of-scope service, blank query, invalid metric, bad time range, oversized window
    out_of_scope = normal_tools["search_logs"].invoke(
        {
            "service": "billing-admin",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
            "query": "error",
        }
    )
    assert out_of_scope["success"] is False
    assert out_of_scope["status"] == ToolOutcomeStatus.INVALID_QUERY.value
    assert "allowed scope" in out_of_scope["error"]

    blank_query = normal_tools["search_logs"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
            "query": "   ",
        }
    )
    assert blank_query["status"] == ToolOutcomeStatus.INVALID_QUERY.value

    bad_metric = normal_tools["get_metrics"].invoke(
        {
            "service": "checkout-api",
            "metric": "cpu; DROP TABLE",
            "time_range": {
                "start": "2026-11-14T18:25:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
        }
    )
    assert bad_metric["status"] == ToolOutcomeStatus.INVALID_QUERY.value

    inverted_window = normal_tools["get_traces"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:35:00Z",
                "end": "2026-11-14T18:25:00Z",
            },
        }
    )
    assert inverted_window["status"] == ToolOutcomeStatus.INVALID_QUERY.value

    oversized_window = normal_tools["search_logs"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-10T00:00:00Z",
                "end": "2026-11-14T18:35:00Z",
            },
            "query": "error",
        }
    )
    assert oversized_window["status"] == ToolOutcomeStatus.INVALID_QUERY.value
    assert "exceeds maximum" in oversized_window["error"]

    # Missing evidence / unavailable data in ecom-checkout-500-02
    missing = load_scenario("ecom-checkout-500-02")
    missing_tools = _tools_by_name(missing)

    unavail_metric = missing_tools["get_metrics"].invoke(
        {
            "service": "checkout-api",
            "metric": "db_pool_utilization_pct",
            "time_range": {
                "start": "2026-11-14T19:00:00Z",
                "end": "2026-11-14T19:15:00Z",
            },
        }
    )
    assert unavail_metric["success"] is False
    assert unavail_metric["status"] == ToolOutcomeStatus.UNAVAILABLE.value

    unavail_traces = missing_tools["get_traces"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T19:00:00Z",
                "end": "2026-11-14T19:15:00Z",
            },
        }
    )
    assert unavail_traces["success"] is False
    assert unavail_traces["status"] == ToolOutcomeStatus.UNAVAILABLE.value

    # Still allows available traffic metric in ecom-checkout-500-02
    avail_metric = missing_tools["get_metrics"].invoke(
        {
            "service": "checkout-api",
            "metric": "request_rate_rps",
            "time_range": {
                "start": "2026-11-14T19:00:00Z",
                "end": "2026-11-14T19:15:00Z",
            },
        }
    )
    assert avail_metric["status"] == ToolOutcomeStatus.OK.value
    assert avail_metric["evidence_ids"] == ["ev-met-0201", "ev-met-0202"]

    # Tool execution failure: unexpected backend exception becomes structured failure
    with patch.object(normal, "query_logs", side_effect=RuntimeError("fixture read exploded")):
        failure = normal_tools["search_logs"].invoke(
            {
                "service": "checkout-api",
                "time_range": {
                    "start": "2026-11-14T18:25:00Z",
                    "end": "2026-11-14T18:35:00Z",
                },
                "query": "error",
            }
        )
    assert failure["success"] is False
    assert failure["status"] == ToolOutcomeStatus.EXECUTION_FAILURE.value
    assert "RuntimeError: fixture read exploded" in failure["error"]


def test_response_size_limit_caps_returned_records():
    raw = json.loads((SCENARIOS_DIR / "ecom-checkout-500-01.json").read_text())
    base_ts = datetime(2026, 11, 14, 18, 25, tzinfo=timezone.utc)
    raw["logs"] = [
        {
            "evidence_id": f"ev-bulk-{i:03d}",
            "timestamp": (base_ts + timedelta(seconds=i)).isoformat(),
            "service": "checkout-api",
            "level": "ERROR",
            "message": f"bulk failure line {i} " + ("x" * 1500),
            "attributes": {},
        }
        for i in range(MAX_RECORDS_PER_TOOL_CALL + 5)
    ]
    scenario = load_scenario_from_dict(raw)
    tools = _tools_by_name(scenario)

    res = tools["search_logs"].invoke(
        {
            "service": "checkout-api",
            "time_range": {
                "start": "2026-11-14T18:24:00Z",
                "end": "2026-11-14T18:30:00Z",
            },
            "query": "bulk failure",
        }
    )
    assert res["status"] == ToolOutcomeStatus.OK.value
    assert res["output"]["count"] == MAX_RECORDS_PER_TOOL_CALL
    assert res["output"]["total_matches"] == MAX_RECORDS_PER_TOOL_CALL + 5
    assert res["output"]["truncated"] is True
    assert len(res["output"]["records"][0]["content"]) <= 1000


def load_scenario_from_dict(raw: dict):
    from app.data.scenarios import ScenarioEnvironment

    return ScenarioEnvironment(ScenarioFixture.model_validate(raw))


def test_tool_calls_emit_langsmith_traces_with_args_duration_count_and_evidence_ids():
    scenario = load_scenario("ecom-checkout-500-01")
    tools = _tools_by_name(
        scenario,
        investigation_id="inv-trace-01",
        workflow_name="scenario_tool_test",
        model_name="gpt-4o-mini",
    )
    fake_run = MagicMock()
    trace_calls = []

    @contextmanager
    def fake_langsmith_trace(**kwargs):
        trace_calls.append(kwargs)
        yield fake_run

    with (
        patch.dict(
            os.environ,
            {
                "LANGSMITH_TRACING": "true",
                "LANGSMITH_API_KEY": "lsv2_test_key",
                "LANGSMITH_PROJECT": "incident-lens",
            },
            clear=False,
        ),
        patch.object(langsmith_mod, "_langsmith_trace", fake_langsmith_trace),
    ):
        res = tools["search_logs"].invoke(
            {
                "service": "checkout-api",
                "time_range": {
                    "start": "2026-11-14T18:27:00Z",
                    "end": "2026-11-14T18:30:00Z",
                },
                "query": "ConnectionAcquisitionTimeout",
            }
        )

    assert res["status"] == ToolOutcomeStatus.OK.value
    assert len(trace_calls) == 1
    call = trace_calls[0]
    assert call["name"] == "search_logs"
    assert call["run_type"] == "tool"
    assert call["inputs"]["service"] == "checkout-api"
    assert call["inputs"]["query"] == "ConnectionAcquisitionTimeout"
    assert call["metadata"]["investigation_id"] == "inv-trace-01"
    assert call["metadata"]["tool_name"] == "search_logs"

    fake_run.add_metadata.assert_called_once()
    added_meta = fake_run.add_metadata.call_args[0][0]
    assert added_meta["tool_status"] == "ok"
    assert added_meta["result_count"] == 3
    assert added_meta["evidence_ids"] == ["ev-log-0106", "ev-log-0107", "ev-log-0108"]
    assert added_meta["duration_ms"] >= 0.0

    fake_run.end.assert_called_once()
    end_kwargs = fake_run.end.call_args.kwargs
    assert end_kwargs["outputs"]["result_count"] == 3
    assert end_kwargs["outputs"]["evidence_ids"] == [
        "ev-log-0106",
        "ev-log-0107",
        "ev-log-0108",
    ]
    assert end_kwargs["error"] is None
