from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal, ROUND_HALF_UP

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from prometheus_client import Counter, Gauge, Histogram, Info, make_asgi_app
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from opentelemetry import trace
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from shopeasy.common import (
    DATABASE_POOL_SIZE, RequestContextMiddleware, Session, configure_logging, engine,
    dependency_health, fault_is, initialize_database, new_id,
    timeout_seconds, version,
)
from shopeasy.models import Order
from shopeasy.telemetry import configure as configure_telemetry

configure_telemetry("shopeasy")
configure_logging("shopeasy")
from shopeasy import inventory as inventory_service
from shopeasy import payment as payment_service

log = logging.getLogger("shopeasy.checkout")
app = FastAPI(title="ShopEasy Monolith", version=version())
app.add_middleware(RequestContextMiddleware)
app.include_router(inventory_service.router)
app.include_router(payment_service.router)
requests = Counter("shopeasy_checkout_requests_total", "Checkout requests", ["result"])
RECONCILIATIONS = Counter("shopeasy_checkout_payment_reconciliations_total", "Payment outcomes reconciled", ["result"])
duration = Histogram("shopeasy_checkout_duration_seconds", "Checkout duration")
DB_DURATION = Histogram("shopeasy_checkout_database_operation_duration_seconds", "Checkout database operation duration", ["operation"])
DB_POOL_CHECKED_OUT = Gauge("shopeasy_database_pool_checked_out", "ShopEasy database connections currently checked out")
DB_POOL_CHECKED_OUT.set_function(lambda: engine.pool.checkedout())
DB_POOL_SIZE = Gauge("shopeasy_database_pool_size", "Configured ShopEasy database connection pool size")
DB_POOL_SIZE.set(DATABASE_POOL_SIZE)
app.mount("/metrics", make_asgi_app())
APP_INFO = Info("shopeasy_checkout_build", "Checkout service build metadata")
APP_INFO.info({"version": version()})
FastAPIInstrumentor.instrument_app(app)
PAYMENT_RECONCILIATION_GRACE = timeout_seconds("SHOP_PAYMENT_RECONCILIATION_GRACE_SECONDS", 45.0, maximum=600.0)
PAYMENT_RECONCILIATION_POLL = timeout_seconds("SHOP_PAYMENT_RECONCILIATION_POLL_SECONDS", 2.0, maximum=60.0)
_reconciler_stop = threading.Event()
_reconciler_thread: threading.Thread | None = None
tracer = trace.get_tracer("shopeasy.checkout")


class CheckoutRequest(BaseModel):
    sku: str = Field(min_length=3, max_length=40)
    quantity: int = Field(gt=0, le=10)


def calculate_total(unit_price: float, quantity: int) -> Decimal:
    subtotal = Decimal(str(unit_price)) * quantity
    rounded_subtotal = subtotal.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    tax = (rounded_subtotal * Decimal("0.0875")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    total = rounded_subtotal + tax
    return total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _checkout_success(order_id: str, body: CheckoutRequest, total: Decimal, payment_id: str | None):
    requests.labels("success").inc()
    log.info("checkout completed", extra={
        "event_name": "checkout.completed", "order_id": order_id, "payment_id": payment_id,
        "sku": body.sku, "quantity": body.quantity, "amount": float(total), "result": "success",
    })
    return {"order_id": order_id, "payment_id": payment_id, "amount": float(total), "status": "paid"}


def _mark_inventory_failed(order_id: str) -> None:
    with Session.begin() as db:
        db.execute(text("UPDATE orders SET status='inventory_failed' WHERE id=:id AND status='pending'"), {"id": order_id})


def release_reservation(order_id: str, sku: str, quantity: int) -> bool:
    """Release stock in-process; the durable reservation row enforces idempotency."""
    try:
        response = inventory_service.release(
            inventory_service.Reservation(sku=sku, quantity=quantity, order_id=order_id)
        )
        return bool(response.get("released"))
    except HTTPException as exc:
        if exc.status_code == 409:
            log.error("inventory compensation was rejected", extra={
                "event_name": "inventory.compensation.failed", "order_id": order_id,
                "sku": sku, "quantity": quantity, "downstream": "inventory",
                "error_type": "HTTPException", "error_code": "409",
            })
            return False
        log.error("inventory compensation failed", extra={
            "event_name": "inventory.compensation.failed", "order_id": order_id,
            "sku": sku, "quantity": quantity, "downstream": "inventory",
            "error_type": "HTTPException", "error_code": str(exc.status_code),
        })
        return False
    except Exception as exc:
        log.error("inventory compensation request failed", extra={
            "event_name": "inventory.compensation.failed", "order_id": order_id,
            "sku": sku, "quantity": quantity, "downstream": "inventory",
            "error_type": type(exc).__name__,
        })
        return False


def reconcile_payment_state(order_id: str, *, definitive_failure: bool = False) -> tuple[str, str | None]:
    """Lock and inspect the authoritative order/payment state after an uncertain HTTP result."""
    try:
        with Session.begin() as db:
            order = db.execute(text("SELECT status FROM orders WHERE id=:id FOR UPDATE NOWAIT"), {"id": order_id}).mappings().first()
            if order is None:
                return "missing", None
            payment = db.execute(text("SELECT id,status FROM payments WHERE order_id=:id"), {"id": order_id}).mappings().first()
            status = order["status"]
            if payment and payment["status"] == "succeeded":
                db.execute(text("UPDATE orders SET status='paid',reconciliation_started_at=NULL WHERE id=:id AND status IN ('pending','awaiting_reconciliation')"), {"id": order_id})
                db.execute(text("UPDATE inventory_reservations SET status='consumed',updated_at=now() WHERE order_id=:id AND status='reserved'"), {"id": order_id})
                RECONCILIATIONS.labels("paid").inc()
                return "paid", payment["id"]
            if status == "paid":
                # Preserve the reservation and expose this as a reconciliation case.
                return "awaiting_reconciliation", None
            if (payment and payment["status"] == "failed") or status in {"payment_failed", "cancelled", "inventory_failed"}:
                if status not in {"cancelled", "inventory_failed"}:
                    db.execute(text("UPDATE orders SET status='payment_failed' WHERE id=:id AND status<>'payment_failed'"), {"id": order_id})
                    status = "payment_failed"
                RECONCILIATIONS.labels("failed").inc()
                return status, None
            if definitive_failure:
                db.execute(text("UPDATE orders SET status='payment_failed' WHERE id=:id AND status IN ('pending','awaiting_reconciliation')"), {"id": order_id})
                RECONCILIATIONS.labels("failed").inc()
                return "payment_failed", None
            if status in {"pending", "awaiting_reconciliation"}:
                db.execute(text("UPDATE orders SET status='awaiting_reconciliation',reconciliation_started_at=COALESCE(reconciliation_started_at,:started) WHERE id=:id AND status IN ('pending','awaiting_reconciliation')"), {"id": order_id, "started": datetime.now(timezone.utc)})
                RECONCILIATIONS.labels("pending").inc()
                return "awaiting_reconciliation", None
            return status, None
    except SQLAlchemyError as exc:
        original = getattr(exc, "orig", None)
        code = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
        if code != "55P03":
            raise
        # Payment currently owns the order row. Preserve the reservation and let
        # the bounded background reconciler observe the committed terminal state.
        RECONCILIATIONS.labels("pending").inc()
        log.warning("payment reconciliation deferred while order is locked", extra={
            "event_name": "payment.reconciliation.deferred", "order_id": order_id,
            "error_type": type(exc).__name__, "error_code": code,
            "payment_status": "awaiting_reconciliation",
        })
        return "awaiting_reconciliation", None


def reconcile_pending_orders(batch_size: int = 50) -> int:
    """Resolve aged ambiguous orders and retry any durable, unperformed releases."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=PAYMENT_RECONCILIATION_GRACE)
    with Session() as db:
        candidates = db.execute(text("""
            SELECT o.id FROM orders o
            JOIN inventory_reservations r ON r.order_id=o.id AND r.status='reserved'
            WHERE o.status IN ('pending','awaiting_reconciliation','payment_failed','cancelled','inventory_failed')
            ORDER BY COALESCE(o.reconciliation_started_at,o.created_at) LIMIT :limit
        """), {"limit": batch_size}).scalars().all()
    processed = 0
    for order_id in candidates:
        release: tuple[str, int] | None = None
        with Session.begin() as db:
            order = db.execute(text("SELECT status,sku,quantity,created_at,reconciliation_started_at FROM orders WHERE id=:id FOR UPDATE SKIP LOCKED"), {"id": order_id}).mappings().first()
            if order is None:
                continue
            payment = db.execute(text("SELECT status FROM payments WHERE order_id=:id"), {"id": order_id}).mappings().first()
            status = order["status"]
            if payment and payment["status"] == "succeeded":
                db.execute(text("UPDATE orders SET status='paid',reconciliation_started_at=NULL WHERE id=:id"), {"id": order_id})
                db.execute(text("UPDATE inventory_reservations SET status='consumed',updated_at=now() WHERE order_id=:id AND status='reserved'"), {"id": order_id})
            elif payment and payment["status"] == "failed" and status not in {"cancelled", "inventory_failed"}:
                db.execute(text("UPDATE orders SET status='payment_failed' WHERE id=:id"), {"id": order_id})
                release = (order["sku"], order["quantity"])
            elif status in {"payment_failed", "cancelled", "inventory_failed"}:
                release = (order["sku"], order["quantity"])
            else:
                started = order["reconciliation_started_at"] or order["created_at"]
                if started and started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
                if started and started <= cutoff:
                    db.execute(text("UPDATE orders SET status='cancelled' WHERE id=:id AND status IN ('pending','awaiting_reconciliation')"), {"id": order_id})
                    release = (order["sku"], order["quantity"])
            processed += 1
        if release:
            release_reservation(order_id, release[0], release[1])
    return processed


def _reconciliation_loop() -> None:
    while not _reconciler_stop.wait(PAYMENT_RECONCILIATION_POLL):
        try:
            reconcile_pending_orders()
        except Exception as exc:
            log.error("payment reconciliation pass failed", extra={"event_name": "payment.reconciliation.failed", "error_type": type(exc).__name__})


@app.on_event("startup")
def startup() -> None:
    initialize_database()
    _reconciler_stop.clear()
    global _reconciler_thread
    _reconciler_thread = threading.Thread(target=_reconciliation_loop, name="payment-reconciliation", daemon=True)
    _reconciler_thread.start()


@app.on_event("shutdown")
def shutdown() -> None:
    _reconciler_stop.set()


@app.get("/health")
def health():
    return dependency_health("shopeasy")


@app.post("/checkout")
def checkout(body: CheckoutRequest):
    with tracer.start_as_current_span("checkout.process"), duration.time():
        order_id = new_id()
        try:
            if fault_is("checkout_exception"):
                raise RuntimeError("controlled checkout failure")
            db_started = time.monotonic()
            with Session.begin() as db:
                try:
                    db.execute(text("SET LOCAL lock_timeout = '5s'"))
                    item = db.execute(text("SELECT sku,unit_price FROM inventory WHERE sku=:sku"), {"sku": body.sku}).mappings().first()
                except SQLAlchemyError as exc:
                    elapsed = time.monotonic() - db_started
                    DB_DURATION.labels("select_inventory").observe(elapsed)
                    original = getattr(exc, "orig", None)
                    code = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
                    log.error("inventory availability query failed", extra={"event_name": "database.operation.failed", "sku": body.sku, "db_operation": "select_inventory", "db_duration_ms": round(elapsed * 1000, 2), "error_type": type(exc).__name__, "error_code": code})
                    raise
                elapsed = time.monotonic() - db_started
                DB_DURATION.labels("select_inventory").observe(elapsed)
                if item is None:
                    raise HTTPException(404, "Product not found")
                total = calculate_total(item["unit_price"], body.quantity)
                db.add(Order(id=order_id, sku=body.sku, quantity=body.quantity, total=float(total), status="pending"))

            inventory_started = time.monotonic()
            try:
                with tracer.start_as_current_span("inventory.reserve"):
                    inventory_service.reserve(
                        inventory_service.Reservation(sku=body.sku, quantity=body.quantity, order_id=order_id)
                    )
            except HTTPException as exc:
                if exc.status_code == 409:
                    _mark_inventory_failed(order_id)
                    requests.labels("out_of_stock").inc()
                    raise
                _mark_inventory_failed(order_id)
                release_reservation(order_id, body.sku, body.quantity)
                log.error("inventory operation failed", extra={"event_name": "inventory.operation.failed", "order_id": order_id, "sku": body.sku, "downstream": "inventory", "error_type": "HTTPException", "error_code": str(exc.status_code), "elapsed_ms": round((time.monotonic() - inventory_started) * 1000, 2)})
                requests.labels("dependency_error").inc()
                raise HTTPException(503, "Inventory operation failed") from exc
            except Exception as exc:
                _mark_inventory_failed(order_id)
                release_reservation(order_id, body.sku, body.quantity)
                log.error("inventory operation failed", extra={"event_name": "inventory.operation.failed", "order_id": order_id, "sku": body.sku, "downstream": "inventory", "error_type": type(exc).__name__, "elapsed_ms": round((time.monotonic() - inventory_started) * 1000, 2)})
                requests.labels("dependency_error").inc()
                raise HTTPException(503, "Inventory operation failed") from exc

            payment_started = time.monotonic()
            try:
                with tracer.start_as_current_span("payment.authorize"):
                    payload = payment_service.charge(
                        payment_service.Charge(order_id=order_id, amount=float(total))
                    )
            except HTTPException as exc:
                state, payment_id = reconcile_payment_state(order_id, definitive_failure=exc.status_code in {404, 409, 422, 502})
                elapsed_ms = round((time.monotonic() - payment_started) * 1000, 2)
                if state == "paid":
                    return _checkout_success(order_id, body, total, payment_id)
                if state in {"payment_failed", "cancelled", "inventory_failed"}:
                    release_reservation(order_id, body.sku, body.quantity)
                    log.error("payment operation failed", extra={"event_name": "payment.operation.failed", "order_id": order_id, "sku": body.sku, "downstream": "payment", "error_type": "HTTPException", "error_code": str(exc.status_code), "elapsed_ms": elapsed_ms, "payment_status": state})
                    requests.labels("dependency_error").inc()
                    raise HTTPException(503, "Payment operation failed") from exc
                log.warning("payment outcome requires reconciliation", extra={"event_name": "payment.outcome.unknown", "order_id": order_id, "sku": body.sku, "downstream": "payment", "error_type": "HTTPException", "error_code": str(exc.status_code), "elapsed_ms": elapsed_ms, "payment_status": state})
                requests.labels("reconciliation_pending").inc()
                return JSONResponse(status_code=202, content={"order_id": order_id, "amount": float(total), "status": "awaiting_reconciliation"})
            except Exception as exc:
                state, payment_id = reconcile_payment_state(order_id)
                if state == "paid":
                    return _checkout_success(order_id, body, total, payment_id)
                log.error("payment operation outcome is uncertain", extra={"event_name": "payment.outcome.unknown", "order_id": order_id, "sku": body.sku, "downstream": "payment", "error_type": type(exc).__name__, "elapsed_ms": round((time.monotonic() - payment_started) * 1000, 2), "payment_status": state})
                if state in {"payment_failed", "cancelled", "inventory_failed"}:
                    release_reservation(order_id, body.sku, body.quantity)
                    requests.labels("dependency_error").inc()
                    raise HTTPException(503, "Payment operation failed") from exc
                requests.labels("reconciliation_pending").inc()
                return JSONResponse(status_code=202, content={"order_id": order_id, "amount": float(total), "status": "awaiting_reconciliation"})
            if payload.get("status") != "succeeded":
                state, payment_id = reconcile_payment_state(order_id)
                if state == "paid":
                    return _checkout_success(order_id, body, total, payment_id)
                requests.labels("reconciliation_pending").inc()
                return JSONResponse(status_code=202, content={"order_id": order_id, "amount": float(total), "status": "awaiting_reconciliation"})
            return _checkout_success(order_id, body, total, payload.get("payment_id"))
        except HTTPException as exc:
            if exc.status_code not in (409, 503):
                requests.labels("client_error").inc()
            raise
        except Exception as exc:
            requests.labels("error").inc()
            original = getattr(exc, "orig", None)
            sqlstate = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
            log.exception("checkout failed", extra={"event_name": "checkout.failed", "order_id": order_id, "error_type": type(exc).__name__, "error_code": sqlstate})
            raise HTTPException(500, "Checkout failed")
