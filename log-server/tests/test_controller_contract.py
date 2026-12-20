import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from pydantic import ValidationError


CONTROLLER_FILE = Path(__file__).resolve().parents[2] / "demo-controller" / "main.py"
spec = importlib.util.spec_from_file_location("shopeasy_demo_controller", CONTROLLER_FILE)
controller = importlib.util.module_from_spec(spec)
spec.loader.exec_module(controller)


def test_controller_lists_only_the_five_live_demo_scenarios():
    client = TestClient(controller.app)
    scenarios = client.get("/scenarios").json()
    assert len(scenarios) == 5
    serialized = str(scenarios).lower()
    assert "rounding_regression" not in serialized
    assert "inventory_off_by_one" not in serialized
    assert "prompt_injection" not in serialized
    assert all("summary" in row and "alert" in row for row in scenarios)


def test_controller_control_routes_are_not_part_of_application_services():
    paths = set(controller.app.openapi()["paths"])
    assert {"/scenarios/trigger", "/traffic/start", "/traffic/stop", "/fault/stop", "/reset"}.issubset(paths)


def test_controller_bounds_default_workload_and_fault_durations():
    workload = controller.Traffic()
    assert workload.users == 3
    assert workload.duration_seconds == 600
    assert controller.Traffic(users=20).users == 20
    with pytest.raises(ValidationError):
        controller.Traffic(users=21)
    with pytest.raises(ValidationError):
        controller.Traffic(duration_seconds=601)
    with pytest.raises(ValidationError):
        controller.Trigger(scenario_id="payment_latency", duration_seconds=601)
