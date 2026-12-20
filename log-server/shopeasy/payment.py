import logging
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram
from sqlalchemy import text
from opentelemetry import trace

from shopeasy.common import Session, fault_is, maybe_delay, new_id, timeout_seconds
from shopeasy.models import Payment

log = logging.getLogger("shopeasy.payment")
router = APIRouter(prefix="/payments")
tracer = trace.get_tracer("shopeasy.payment")
CHARGES = Counter("shopeasy_payment_charges_total", "Payment attempts", ["result"])
LATENCY = Histogram("shopeasy_payment_duration_seconds", "Payment processing duration")
DEGRADED_PAYMENT_DELAY = timeout_seconds("SHOP_PAYMENT_DEGRADED_DELAY_SECONDS", 1.5, maximum=3.0)


class Charge(BaseModel):
    order_id: str
    amount: float = Field(gt=0)


@router.post("/charge")
def charge(body: Charge):
    with tracer.start_as_current_span("payment.authorize") as span, LATENCY.time():
        started = time.monotonic()
        span.set_attribute("payment.mode", "mock")
        log.info("payment processing started", extra={"event_name": "payment.processing.started", "order_id": body.order_id, "downstream": "local_mock_payment"})
        if fault_is("payment_slow"):
            maybe_delay(DEGRADED_PAYMENT_DELAY)
        with Session.begin() as db:
            order = db.execute(text("SELECT status,total FROM orders WHERE id=:id FOR UPDATE"), {"id": body.order_id}).mappings().first()
            if order is None:
                CHARGES.labels("order_not_found").inc()
                raise HTTPException(404, "Order not found")
            existing = db.execute(text("SELECT id,status FROM payments WHERE order_id=:id"), {"id": body.order_id}).mappings().first()
            if existing:
                if existing["status"] == "succeeded":
                    if order["status"] in {"pending", "awaiting_reconciliation"}:
                        db.execute(text("UPDATE orders SET status='paid',reconciliation_started_at=NULL WHERE id=:id"), {"id": body.order_id})
                        db.execute(text("UPDATE inventory_reservations SET status='consumed',updated_at=now() WHERE order_id=:id AND status='reserved'"), {"id": body.order_id})
                    elif order["status"] != "paid":
                        CHARGES.labels("state_conflict").inc()
                        log.error("successful payment conflicts with terminal order state", extra={"event_name": "payment.state_conflict", "order_id": body.order_id, "payment_id": existing["id"], "result": order["status"]})
                        raise HTTPException(409, "Payment state conflicts with a terminal order")
                    CHARGES.labels("idempotent_success").inc()
                    return {"payment_id": existing["id"], "status": "succeeded", "idempotent": True}
                CHARGES.labels("idempotent_failure").inc()
                raise HTTPException(409, "Payment attempt is already settled")
            if order["status"] not in {"pending", "awaiting_reconciliation"}:
                CHARGES.labels("order_not_chargeable").inc()
                log.warning("payment rejected for non-pending order", extra={"event_name": "payment.order_not_chargeable", "order_id": body.order_id, "result": order["status"]})
                raise HTTPException(409, "Order is no longer pending")
            if abs(float(order["total"]) - body.amount) >= 0.005:
                CHARGES.labels("amount_mismatch").inc()
                raise HTTPException(409, "Charge amount does not match order total")
            reservation = db.execute(text("SELECT status FROM inventory_reservations WHERE order_id=:id FOR UPDATE"), {"id": body.order_id}).mappings().first()
            if reservation is None or reservation["status"] != "reserved":
                CHARGES.labels("reservation_missing").inc()
                raise HTTPException(409, "Order has no active inventory reservation")
            payment_id = new_id()
            db.add(Payment(id=payment_id, order_id=body.order_id, amount=body.amount, status="succeeded"))
            db.execute(text("UPDATE orders SET status='paid',reconciliation_started_at=NULL WHERE id=:id AND status IN ('pending','awaiting_reconciliation')"), {"id": body.order_id})
            db.execute(text("UPDATE inventory_reservations SET status='consumed',updated_at=now() WHERE order_id=:id AND status='reserved'"), {"id": body.order_id})
        elapsed_ms = round((time.monotonic() - started) * 1000, 2)
        span.set_attribute("payment.duration_ms", elapsed_ms)
        CHARGES.labels("success").inc()
        if elapsed_ms >= 1000.0:
            log.warning("payment authorization slow", extra={"event_name": "payment.authorization.slow", "order_id": body.order_id, "payment_id": payment_id, "amount": body.amount, "downstream": "local_mock_payment", "duration_ms": elapsed_ms, "result": "success"})
        log.info("payment authorized", extra={"event_name": "payment.authorization.succeeded", "order_id": body.order_id, "payment_id": payment_id, "amount": body.amount, "downstream": "local_mock_payment", "duration_ms": elapsed_ms, "result": "success"})
        return {"payment_id": payment_id, "status": "succeeded", "idempotent": False}
