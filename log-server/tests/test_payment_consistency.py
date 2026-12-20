from __future__ import annotations

import concurrent.futures
import os

import pytest
from fastapi import HTTPException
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
        monkeypatch.setattr(module, "fault_is", lambda _name: False)
    monkeypatch.setattr(checkout, "initialize_database", lambda: None)
    monkeypatch.setattr(checkout, "_reconciliation_loop", lambda: None)
    with Sessions.begin() as session:
        session.execute(text("INSERT INTO inventory (sku,name,unit_price,available,description) VALUES ('SKU-TEA','Tea',9.25,100,'Synthetic tea')"))
    try:
        yield engine, Sessions
    finally:
        Base.metadata.drop_all(engine)
        engine.dispose()


def checkout_once(client: TestClient, *, sku="SKU-TEA", quantity=2):
    return client.post("/checkout", json={"sku": sku, "quantity": quantity})


def read_order(Sessions, order_id):
    with Sessions() as session:
        return session.execute(text("""
            SELECT o.status,p.status AS payment_status,r.status AS reservation_status,
                   i.available,o.quantity,o.sku
            FROM orders o LEFT JOIN payments p ON p.order_id=o.id
            LEFT JOIN inventory_reservations r ON r.order_id=o.id
            JOIN inventory i ON i.sku=o.sku WHERE o.id=:id
        """), {"id": order_id}).mappings().one()


def test_normal_checkout_and_payment_idempotency(db):
    _, Sessions = db
    with TestClient(checkout.app) as client:
        response = checkout_once(client)
        assert response.status_code == 200
        order = response.json()
        state = read_order(Sessions, order["order_id"])
        assert (state["status"], state["payment_status"], state["reservation_status"]) == ("paid", "succeeded", "consumed")
        assert state["available"] == 98
        duplicate = client.post("/payments/charge", json={"order_id": order["order_id"], "amount": order["amount"]})
        assert duplicate.status_code == 200
        assert duplicate.json()["idempotent"] is True
        with Sessions() as session:
            assert session.execute(text("SELECT count(*) FROM payments WHERE order_id=:id"), {"id": order["order_id"]}).scalar_one() == 1


def test_out_of_stock_checkout_creates_no_reservation(db):
    _, Sessions = db
    with Sessions.begin() as session:
        session.execute(text("UPDATE inventory SET available=0 WHERE sku='SKU-TEA'"))
    with TestClient(checkout.app) as client:
        response = checkout_once(client, quantity=1)
    assert response.status_code == 409
    with Sessions() as session:
        row = session.execute(text("SELECT status FROM orders")).mappings().one()
        count = session.execute(text("SELECT count(*) FROM inventory_reservations")).scalar_one()
    assert row["status"] == "inventory_failed"
    assert count == 0


def test_definitive_mock_payment_failure_releases_reserved_stock(db, monkeypatch):
    _, Sessions = db

    def rejected(_body):
        raise HTTPException(502, "synthetic local mock rejection")

    monkeypatch.setattr(payment, "charge", rejected)
    with TestClient(checkout.app) as client:
        response = checkout_once(client)
    assert response.status_code == 503
    with Sessions() as session:
        row = session.execute(text("""
            SELECT o.status,r.status AS reservation_status,i.available
            FROM orders o JOIN inventory_reservations r ON r.order_id=o.id
            JOIN inventory i ON i.sku=o.sku
        """)).mappings().one()
    assert (row["status"], row["reservation_status"], row["available"]) == ("payment_failed", "released", 100)


def test_bounded_payment_latency_uses_local_mock_only(db, monkeypatch):
    delays = []
    monkeypatch.setattr(payment, "fault_is", lambda name: name == "payment_slow")
    monkeypatch.setattr(payment, "maybe_delay", delays.append)
    with TestClient(checkout.app) as client:
        response = checkout_once(client)
    assert response.status_code == 200
    assert delays == [payment.DEGRADED_PAYMENT_DELAY]
    assert 0 < payment.DEGRADED_PAYMENT_DELAY <= 3


def test_controlled_checkout_exception_returns_observed_http_error(db, monkeypatch):
    _, Sessions = db
    monkeypatch.setattr(checkout, "fault_is", lambda name: name == "checkout_exception")
    with TestClient(checkout.app) as client:
        response = checkout_once(client)
    assert response.status_code == 500
    with Sessions() as session:
        assert session.execute(text("SELECT count(*) FROM orders")).scalar_one() == 0


def test_concurrent_checkouts_cannot_oversell_the_same_sku(db):
    _, Sessions = db
    with Sessions.begin() as session:
        session.execute(text("UPDATE inventory SET available=2 WHERE sku='SKU-TEA'"))
    with TestClient(checkout.app) as client:
        def submit(_):
            return checkout_once(client, quantity=2).status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(submit, range(2)))
    assert sorted(results) == [200, 409]
    with Sessions() as session:
        available = session.execute(text("SELECT available FROM inventory WHERE sku='SKU-TEA'")).scalar_one()
        reserved = session.execute(text("SELECT count(*) FROM inventory_reservations WHERE status='consumed'")).scalar_one()
    assert available == 0
    assert reserved == 1


def test_reconciliation_cancels_expired_pending_order_and_releases_once(db, monkeypatch):
    _, Sessions = db
    with Sessions.begin() as session:
        session.execute(text("UPDATE inventory SET available=98 WHERE sku='SKU-TEA'"))
        session.execute(text(
            "INSERT INTO orders (id,sku,quantity,total,status,created_at) "
            "VALUES ('pending-demo','SKU-TEA',2,20,'pending',now())"
        ))
        session.execute(text("INSERT INTO inventory_reservations (order_id,sku,quantity,status) VALUES ('pending-demo','SKU-TEA',2,'reserved')"))
    monkeypatch.setattr(checkout, "PAYMENT_RECONCILIATION_GRACE", 0)
    assert checkout.reconcile_pending_orders() == 1
    with Sessions() as session:
        state = session.execute(text("""
            SELECT o.status,r.status AS reservation_status,i.available
            FROM orders o JOIN inventory_reservations r ON r.order_id=o.id
            JOIN inventory i ON i.sku=o.sku WHERE o.id='pending-demo'
        """)).mappings().one()
    assert (state["status"], state["reservation_status"], state["available"]) == ("cancelled", "released", 100)
