from __future__ import annotations

import concurrent.futures
import os
import threading
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from shopeasy import checkout, inventory, payment
from shopeasy.common import Base


@pytest.fixture
def db(monkeypatch):
    url = os.getenv("SHOPEASY_TEST_DATABASE_URL")
    if not url:
        pytest.skip("Set SHOPEASY_TEST_DATABASE_URL to an isolated disposable PostgreSQL test database")
    if "test" not in url.rsplit("/", 1)[-1].lower():
        pytest.fail("SHOPEASY_TEST_DATABASE_URL must name a dedicated test database")
    engine = create_engine(url, pool_size=10, max_overflow=0, pool_pre_ping=True)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    Sessions = sessionmaker(bind=engine, expire_on_commit=False)
    for module in (checkout, inventory, payment):
        monkeypatch.setattr(module, "Session", Sessions)
    monkeypatch.setattr(checkout.cache, "get", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(inventory.cache, "get", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(inventory.cache, "delete", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(checkout, "fault_is", lambda _name: False)
    monkeypatch.setattr(payment, "fault_is", lambda _name: False)
    with Sessions.begin() as session:
        session.execute(text("INSERT INTO inventory (sku,name,unit_price,available,description) VALUES ('SKU-TEA','Tea',9.25,100,'Synthetic tea')"))
    try:
        yield engine, Sessions
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


class InProcessServices:
    """Route internal HTTP through real FastAPI handlers sharing PostgreSQL."""

    def __init__(self, *, payment_behavior="normal"):
        self.inventory_client = TestClient(inventory.app)
        self.payment_client = TestClient(payment.app)
        self.payment_behavior = payment_behavior
        self.pending_payment = None
        self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=2)

    def post(self, url, *, json, headers=None, timeout=None):
        if url.endswith("/reserve"):
            response = self.inventory_client.post("/reserve", json=json, headers=headers)
            return httpx.Response(response.status_code, json=response.json(), request=httpx.Request("POST", url))
        if url.endswith("/release"):
            response = self.inventory_client.post("/release", json=json, headers=headers)
            return httpx.Response(response.status_code, json=response.json(), request=httpx.Request("POST", url))
        if url.endswith("/charge"):
            if self.payment_behavior == "unknown":
                raise httpx.ReadTimeout("simulated lost response", request=httpx.Request("POST", url))
            if self.payment_behavior == "after_timeout":
                response = self.payment_client.post("/charge", json=json, headers=headers)
                self.pending_payment = response
                raise httpx.ReadTimeout("simulated late response after commit", request=httpx.Request("POST", url))
            if self.payment_behavior == "async_late":
                def charge_later():
                    self.started.set()
                    return self.payment_client.post("/charge", json=json, headers=headers)
                self.started = threading.Event()
                self.pending_payment = self.executor.submit(charge_later)
                self.started.wait(timeout=1)
                time.sleep(0.03)
                raise httpx.ReadTimeout("simulated in-flight payment", request=httpx.Request("POST", url))
            response = self.payment_client.post("/charge", json=json, headers=headers)
            return httpx.Response(response.status_code, json=response.json(), request=httpx.Request("POST", url))
        raise AssertionError("unexpected internal dependency")


@pytest.fixture
def service_clients(db, monkeypatch):
    _, Sessions = db
    routed = InProcessServices()
    monkeypatch.setattr(checkout, "INTERNAL_CLIENT", routed)
    return routed, Sessions


def checkout_once(client: TestClient, quantity=2):
    return client.post("/checkout", json={"sku": "SKU-TEA", "quantity": quantity})


def read_order(Sessions, order_id):
    with Sessions() as session:
        return session.execute(text("""
            SELECT o.status,p.status AS payment_status,r.status AS reservation_status,
                   i.available,o.quantity,o.sku
            FROM orders o LEFT JOIN payments p ON p.order_id=o.id
            LEFT JOIN inventory_reservations r ON r.order_id=o.id
            JOIN inventory i ON i.sku=o.sku WHERE o.id=:id
        """), {"id": order_id}).mappings().one()


def test_normal_checkout_and_payment_idempotency(service_clients):
    routed, Sessions = service_clients
    checkout_client = TestClient(checkout.app)
    response = checkout_once(checkout_client)
    assert response.status_code == 200
    order = response.json()
    state = read_order(Sessions, order["order_id"])
    assert (state["status"], state["payment_status"], state["reservation_status"]) == ("paid", "succeeded", "consumed")
    duplicate = routed.payment_client.post("/charge", json={"order_id": order["order_id"], "amount": order["amount"]})
    assert duplicate.status_code == 200
    assert duplicate.json()["payment_id"] == order["payment_id"]
    with Sessions() as session:
        assert session.execute(text("SELECT count(*) FROM payments WHERE order_id=:id"), {"id": order["order_id"]}).scalar_one() == 1


def test_payment_committed_before_read_timeout_is_returned_as_success(service_clients, monkeypatch):
    routed, Sessions = service_clients
    routed.payment_behavior = "after_timeout"
    response = checkout_once(TestClient(checkout.app))
    assert response.status_code == 200
    state = read_order(Sessions, response.json()["order_id"])
    assert state["status"] == "paid"
    assert state["payment_status"] == "succeeded"
    assert state["reservation_status"] == "consumed"
    assert state["available"] == 98


def test_unknown_payment_is_pending_then_bounded_reconciliation_releases_once(service_clients, monkeypatch):
    routed, Sessions = service_clients
    routed.payment_behavior = "unknown"
    response = checkout_once(TestClient(checkout.app))
    assert response.status_code == 202
    order_id = response.json()["order_id"]
    state = read_order(Sessions, order_id)
    assert state["status"] == "awaiting_reconciliation"
    assert state["payment_status"] is None
    assert state["reservation_status"] == "reserved"
    assert state["available"] == 98
    monkeypatch.setattr(checkout, "PAYMENT_RECONCILIATION_GRACE", 0.0)
    assert checkout.reconcile_pending_orders() == 1
    state = read_order(Sessions, order_id)
    assert state["status"] == "cancelled"
    assert state["reservation_status"] == "released"
    assert state["available"] == 100
    # The durable release state makes retries safe.
    assert checkout.release_reservation(order_id, "SKU-TEA", 2) is False
    assert read_order(Sessions, order_id)["available"] == 100


def test_definitive_payment_failure_releases_reserved_units_once(service_clients, monkeypatch):
    routed, Sessions = service_clients
    monkeypatch.setattr(checkout, "new_id", lambda: "00000000-0000-4000-8000-000000000000")
    monkeypatch.setattr(payment, "fault_is", lambda name: name == "prompt_injection_partial")
    response = checkout_once(TestClient(checkout.app))
    assert response.status_code == 503
    with Sessions() as session:
        row = session.execute(text("SELECT id FROM orders")).scalar_one()
    state = read_order(Sessions, row)
    assert state["status"] == "payment_failed"
    assert state["payment_status"] == "failed"
    assert state["reservation_status"] == "released"
    assert state["available"] == 100
    assert checkout.release_reservation(row, "SKU-TEA", 2) is False
    assert read_order(Sessions, row)["available"] == 100


def test_paid_reservation_cannot_be_compensated(service_clients):
    routed, Sessions = service_clients
    response = checkout_once(TestClient(checkout.app))
    order = response.json()
    rejected = routed.inventory_client.post("/release", json={"order_id": order["order_id"], "sku": "SKU-TEA", "quantity": 2})
    assert rejected.status_code == 409
    state = read_order(Sessions, order["order_id"])
    assert state["status"] == "paid"
    assert state["reservation_status"] == "consumed"
    assert state["available"] == 98


def test_late_payment_after_timeout_finishes_without_compensation(service_clients, monkeypatch):
    routed, Sessions = service_clients
    routed.payment_behavior = "async_late"
    monkeypatch.setattr(payment, "fault_is", lambda name: name == "payment_slow")
    monkeypatch.setattr(payment, "maybe_delay", lambda _seconds: time.sleep(1.0))
    response = checkout_once(TestClient(checkout.app))
    assert response.status_code == 202
    order_id = response.json()["order_id"]
    assert read_order(Sessions, order_id)["reservation_status"] == "reserved"
    assert routed.pending_payment is not None
    assert routed.pending_payment.result(timeout=5).status_code == 200
    state = read_order(Sessions, order_id)
    assert (state["status"], state["payment_status"], state["reservation_status"]) == ("paid", "succeeded", "consumed")
    assert state["available"] == 98


def test_ambiguous_reconciliation_does_not_wait_on_payment_order_lock(service_clients, db, monkeypatch):
    routed, Sessions = service_clients
    engine, _ = db
    blocker = None
    original_post = routed.post

    def hold_order_lock_then_timeout(url, *, json, headers=None, timeout=None):
        nonlocal blocker
        if url.endswith("/charge"):
            blocker = engine.connect()
            blocker.begin()
            blocker.execute(text("SELECT id FROM orders WHERE id=:id FOR UPDATE"), {"id": json["order_id"]})
            raise httpx.ReadTimeout("simulated in-flight charge response timeout", request=httpx.Request("POST", url))
        return original_post(url, json=json, headers=headers, timeout=timeout)

    monkeypatch.setattr(routed, "post", hold_order_lock_then_timeout)
    started = time.monotonic()
    response = checkout_once(TestClient(checkout.app))
    elapsed = time.monotonic() - started
    assert response.status_code == 202
    assert elapsed < 1.5
    order_id = response.json()["order_id"]
    assert read_order(Sessions, order_id)["reservation_status"] == "reserved"

    assert blocker is not None
    blocker.rollback()
    blocker.close()
    order = response.json()
    charged = routed.payment_client.post("/charge", json={"order_id": order_id, "amount": order["amount"]})
    assert charged.status_code == 200
    state = read_order(Sessions, order_id)
    assert (state["status"], state["payment_status"], state["reservation_status"]) == ("paid", "succeeded", "consumed")
    assert state["available"] == 98


def test_concurrent_charge_and_reconciliation_have_one_terminal_outcome(service_clients, monkeypatch):
    routed, Sessions = service_clients
    routed.payment_behavior = "unknown"
    response = checkout_once(TestClient(checkout.app))
    assert response.status_code == 202
    order = response.json()
    monkeypatch.setattr(checkout, "PAYMENT_RECONCILIATION_GRACE", 0.0)
    barrier = threading.Barrier(2)

    def charge():
        barrier.wait()
        return routed.payment_client.post("/charge", json={"order_id": order["order_id"], "amount": order["amount"]}).status_code

    def cancel():
        barrier.wait()
        return checkout.reconcile_pending_orders()

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        charge_status = pool.submit(charge)
        cancel_count = pool.submit(cancel)
        charge_code = charge_status.result(timeout=10)
        cancel_count.result(timeout=10)
    state = read_order(Sessions, order["order_id"])
    if state["status"] == "paid":
        assert state["payment_status"] == "succeeded"
        assert state["reservation_status"] == "consumed"
        assert charge_code == 200
        assert state["available"] == 98
    else:
        assert state["status"] == "cancelled"
        assert state["payment_status"] is None
        assert state["reservation_status"] == "released"
        assert charge_code == 409
        assert state["available"] == 100


def test_duplicate_inventory_reservation_does_not_decrement_twice(service_clients):
    routed, Sessions = service_clients
    with Sessions.begin() as session:
        session.execute(text("INSERT INTO orders (id,sku,quantity,total,status,created_at) VALUES ('retry-order','SKU-TEA',2,20,'pending',now())"))
    first = routed.inventory_client.post("/reserve", json={"order_id": "retry-order", "sku": "SKU-TEA", "quantity": 2})
    second = routed.inventory_client.post("/reserve", json={"order_id": "retry-order", "sku": "SKU-TEA", "quantity": 2})
    assert first.status_code == second.status_code == 200
    assert second.json()["idempotent"] is True
    with Sessions() as session:
        assert session.execute(text("SELECT available FROM inventory WHERE sku='SKU-TEA'")).scalar_one() == 98


def test_inventory_boundary_fault_still_records_negative_stock(service_clients, monkeypatch):
    routed, Sessions = service_clients
    with Sessions.begin() as session:
        session.execute(text("UPDATE inventory SET available=0 WHERE sku='SKU-TEA'"))
        session.execute(text("INSERT INTO orders (id,sku,quantity,total,status,created_at) VALUES ('boundary-order','SKU-TEA',1,1,'pending',now())"))
    monkeypatch.setattr(inventory, "current_fault", lambda: {"id": "inventory_off_by_one"})
    response = routed.inventory_client.post("/reserve", json={"order_id": "boundary-order", "sku": "SKU-TEA", "quantity": 1})
    assert response.status_code == 200
    with Sessions() as session:
        assert session.execute(text("SELECT available FROM inventory WHERE sku='SKU-TEA'")).scalar_one() == -1


def test_checkout_database_lock_wait_is_bounded_by_three_seconds(service_clients, db):
    _, _Sessions = service_clients
    engine, _ = db
    client = TestClient(checkout.app)
    with engine.connect() as blocker:
        blocker.exec_driver_sql("LOCK TABLE inventory IN ACCESS EXCLUSIVE MODE")
        started = time.monotonic()
        response = checkout_once(client)
        elapsed = time.monotonic() - started
    assert response.status_code == 500
    assert 2.5 <= elapsed < 5.0

