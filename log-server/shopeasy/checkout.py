from __future__ import annotations

import logging
import os
import time
from decimal import Decimal, ROUND_HALF_UP

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, make_asgi_app
from sqlalchemy import text
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor

from shopeasy.common import Session, configure_logging, fault_is, maybe_delay, new_id, setup_database, version
from shopeasy.models import Order
from shopeasy.telemetry import configure as configure_telemetry

configure_telemetry("checkout")
configure_logging("checkout")
log = logging.getLogger("shopeasy.checkout")
app = FastAPI(title="ShopEasy Checkout", version=version())
requests = Counter("shopeasy_checkout_requests_total", "Checkout requests", ["result"])
duration = Histogram("shopeasy_checkout_duration_seconds", "Checkout duration")
app.mount("/metrics", make_asgi_app())
from prometheus_client import Info
APP_INFO = Info("shopeasy_checkout_build", "Checkout service build metadata")
APP_INFO.info({"version": version()})
FastAPIInstrumentor.instrument_app(app)
HTTPXClientInstrumentor().instrument()


class CheckoutRequest(BaseModel):
    sku: str = Field(min_length=3, max_length=40)
    quantity: int = Field(gt=0, le=10)


def calculate_total(unit_price: float, quantity: int, *, injected_rounding_defect: bool = False) -> Decimal:
    subtotal = Decimal(str(unit_price)) * quantity
    rounded_subtotal = subtotal.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    tax = (rounded_subtotal * Decimal("0.0875")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    total = rounded_subtotal + tax
    if injected_rounding_defect:
        # Represents a real class of currency bugs: tax rounded per unit, then multiplied.
        unit_tax = (Decimal(str(unit_price)) * Decimal("0.0875")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        total = subtotal + unit_tax * quantity
    return total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


@app.on_event("startup")
def startup() -> None:
    setup_database()


@app.get("/health")
def health():
    return {"status": "ok", "service": "checkout", "version": version()}


@app.post("/checkout")
def checkout(body: CheckoutRequest):
    started = time.monotonic()
    with duration.time():
        order_id = new_id()
        try:
            with Session.begin() as db:
                item = db.execute(text("SELECT sku, unit_price, available FROM inventory WHERE sku=:sku"), {"sku": body.sku}).mappings().first()
                if item is None:
                    raise HTTPException(404, "Product not found")
                # Cache is advisory only; DB remains authoritative.
                try:
                    if fault_is("redis_latency"):
                        maybe_delay(0.45)
                    from shopeasy.common import cache
                    cache.get(f"inventory:{body.sku}")
                except Exception as exc:
                    log.warning("inventory cache unavailable", extra={"sku": body.sku, "error_type": type(exc).__name__})
                defective = fault_is("rounding_regression")
                total = calculate_total(item["unit_price"], body.quantity, injected_rounding_defect=defective)
                db.add(Order(id=order_id, sku=body.sku, quantity=body.quantity, total=float(total), status="pending"))
            inventory_response = httpx.post(
                os.getenv("INVENTORY_URL", "http://inventory:8003") + "/reserve",
                json={"sku": body.sku, "quantity": body.quantity}, timeout=1.0,
            )
            if inventory_response.status_code == 409:
                with Session.begin() as db:
                    db.execute(text("DELETE FROM orders WHERE id=:id"), {"id": order_id})
                requests.labels("out_of_stock").inc()
                raise HTTPException(409, "Insufficient inventory")
            inventory_response.raise_for_status()
            try:
                response = httpx.post(
                    os.getenv("PAYMENT_URL", "http://payment:8002") + "/charge",
                    json={"order_id": order_id, "amount": float(total)}, timeout=0.8,
                )
                response.raise_for_status()
            except (httpx.HTTPError, httpx.TimeoutException) as exc:
                with Session.begin() as db:
                    db.execute(text("UPDATE orders SET status='payment_failed' WHERE id=:id"), {"id": order_id})
                httpx.post(os.getenv("INVENTORY_URL", "http://inventory:8003") + "/release", json={"sku": body.sku, "quantity": body.quantity}, timeout=1.0)
                log.error("payment dependency failed", extra={"order_id": order_id, "error_type": type(exc).__name__})
                requests.labels("dependency_error").inc()
                raise HTTPException(503, "Payment is temporarily unavailable") from exc
            requests.labels("success").inc()
            log.info("checkout completed", extra={"order_id": order_id, "sku": body.sku, "quantity": body.quantity, "amount": float(total)})
            return {"order_id": order_id, "amount": float(total), "status": "paid"}
        except HTTPException as exc:
            if exc.status_code not in (409, 503):
                requests.labels("client_error").inc()
            raise
        except Exception:
            requests.labels("error").inc()
            log.exception("checkout failed", extra={"order_id": order_id})
            raise HTTPException(500, "Checkout failed")
        finally:
            log.info("checkout request finished", extra={"elapsed_ms": round((time.monotonic()-started)*1000, 2)})
