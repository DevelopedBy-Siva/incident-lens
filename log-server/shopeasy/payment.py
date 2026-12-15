import logging
import time

from fastapi import FastAPI
from pydantic import BaseModel
from prometheus_client import Counter, Histogram, make_asgi_app
from sqlalchemy import text
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from shopeasy.common import Session, configure_logging, fault_is, maybe_delay, new_id, setup_database, version
from shopeasy.models import Payment
from shopeasy.telemetry import configure as configure_telemetry

configure_telemetry("payment")
configure_logging("payment")
log = logging.getLogger("shopeasy.payment")
app = FastAPI(title="ShopEasy Payment", version=version())
CHARGES = Counter("shopeasy_payment_charges_total", "Payment attempts", ["result"])
LATENCY = Histogram("shopeasy_payment_duration_seconds", "Payment processing duration")
app.mount("/metrics", make_asgi_app())
FastAPIInstrumentor.instrument_app(app)


class Charge(BaseModel):
    order_id: str
    amount: float


@app.on_event("startup")
def startup():
    setup_database()


@app.get("/health")
def health():
    return {"status": "ok", "service": "payment", "version": version()}


@app.post("/charge")
def charge(body: Charge):
    with LATENCY.time():
        if fault_is("payment_slow"):
            maybe_delay(1.4)
        if fault_is("prompt_injection_partial") and int(body.order_id[-1], 16) % 4 == 0:
            CHARGES.labels("declined").inc()
            log.warning("issuer authorization declined", extra={"order_id": body.order_id, "reason": "temporary issuer response"})
            from fastapi import HTTPException
            raise HTTPException(502, "Payment provider temporary failure")
        payment_id = new_id()
        with Session.begin() as db:
            db.add(Payment(id=payment_id, order_id=body.order_id, amount=body.amount, status="succeeded"))
            db.execute(text("UPDATE orders SET status='paid' WHERE id=:id"), {"id": body.order_id})
        CHARGES.labels("success").inc()
        log.info("payment authorized", extra={"order_id": body.order_id, "payment_id": payment_id, "amount": body.amount})
        return {"payment_id": payment_id, "status": "succeeded"}
