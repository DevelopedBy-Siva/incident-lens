import logging
import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, make_asgi_app
from sqlalchemy import text
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from shopeasy.common import RequestContextMiddleware, Session, configure_logging, dependency_health, fault_is, initialize_database, maybe_delay, new_id, timeout_seconds, version
from shopeasy.models import Payment
from shopeasy.telemetry import configure as configure_telemetry

configure_telemetry("payment")
configure_logging("payment")
log = logging.getLogger("shopeasy.payment")
app = FastAPI(title="ShopEasy Payment", version=version())
app.add_middleware(RequestContextMiddleware)
CHARGES = Counter("shopeasy_payment_charges_total", "Payment attempts", ["result"])
LATENCY = Histogram("shopeasy_payment_duration_seconds", "Payment processing duration")
app.mount("/metrics", make_asgi_app())
FastAPIInstrumentor.instrument_app(app)
DEGRADED_PAYMENT_DELAY = timeout_seconds("SHOP_PAYMENT_DEGRADED_DELAY_SECONDS", 4.5, maximum=30.0)


class Charge(BaseModel):
    order_id: str
    amount: float = Field(gt=0)


@app.on_event("startup")
def startup():
    initialize_database()


@app.get("/health")
def health():
    return dependency_health("payment")


@app.post("/charge")
def charge(body: Charge):
    with LATENCY.time():
        started = time.monotonic()
        log.info("payment processing started", extra={"event_name": "payment.processing.started", "order_id": body.order_id, "downstream": "local_payment_service"})
        if fault_is("payment_slow"):
            maybe_delay(DEGRADED_PAYMENT_DELAY)
        if fault_is("prompt_injection_partial") and int(body.order_id[-1], 16) % 4 == 0:
            with Session.begin() as db:
                order = db.execute(text("SELECT status FROM orders WHERE id=:id FOR UPDATE"), {"id": body.order_id}).mappings().first()
                if order is None:
                    CHARGES.labels("order_not_found").inc()
                    raise HTTPException(404, "Order not found")
                existing = db.execute(text("SELECT id,status FROM payments WHERE order_id=:id"), {"id": body.order_id}).mappings().first()
                if existing:
                    if existing["status"] == "succeeded":
                        return {"payment_id": existing["id"], "status": "succeeded", "idempotent": True}
                    raise HTTPException(409, "Payment attempt is already settled")
                if order["status"] not in {"pending", "awaiting_reconciliation"}:
                    raise HTTPException(409, "Order is no longer chargeable")
                db.add(Payment(id=new_id(), order_id=body.order_id, amount=body.amount, status="failed"))
                db.execute(text("UPDATE orders SET status='payment_failed' WHERE id=:id"), {"id": body.order_id})
            CHARGES.labels("declined").inc()
            log.warning("payment authorization temporarily declined", extra={"event_name": "payment.authorization.declined", "order_id": body.order_id, "error_code": "temporary_provider_response", "duration_ms": round((time.monotonic() - started) * 1000, 2)})
            raise HTTPException(502, "Payment provider temporary failure")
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
        CHARGES.labels("success").inc()
        log.info("payment authorized", extra={"event_name": "payment.authorization.succeeded", "order_id": body.order_id, "payment_id": payment_id, "amount": body.amount, "duration_ms": round((time.monotonic() - started) * 1000, 2), "result": "success"})
        return {"payment_id": payment_id, "status": "succeeded", "idempotent": False}
