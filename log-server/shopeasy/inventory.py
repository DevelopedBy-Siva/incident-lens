import logging

from fastapi import FastAPI
from pydantic import BaseModel, Field
from prometheus_client import Counter, make_asgi_app
from sqlalchemy import text
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from shopeasy.common import Session, configure_logging, current_fault, setup_database, version
from shopeasy.telemetry import configure as configure_telemetry

configure_telemetry("inventory")
configure_logging("inventory")
log = logging.getLogger("shopeasy.inventory")
app = FastAPI(title="ShopEasy Inventory", version=version())
LOOKUPS = Counter("shopeasy_inventory_lookups_total", "Inventory reads", ["result"])
app.mount("/metrics", make_asgi_app())
FastAPIInstrumentor.instrument_app(app)


def reservation_allowed(available: int, requested: int, *, reproduce_off_by_one: bool = False) -> bool:
    if reproduce_off_by_one:
        return available >= requested - 1
    return available >= requested


class Reservation(BaseModel):
    sku: str
    quantity: int = Field(gt=0, le=10)


@app.on_event("startup")
def startup():
    setup_database()


@app.get("/health")
def health():
    return {"status": "ok", "service": "inventory", "version": version()}


@app.get("/products/{sku}")
def product(sku: str):
    with Session() as db:
        row = db.execute(text("SELECT sku,name,unit_price,available,description FROM inventory WHERE sku=:sku"), {"sku": sku}).mappings().first()
    if not row:
        LOOKUPS.labels("not_found").inc()
        return {"error": "not found"}
    LOOKUPS.labels("success").inc()
    log.info("inventory product read", extra={"sku": sku, "available": row["available"]})
    return dict(row)


@app.post("/reserve")
def reserve(body: Reservation):
    with Session.begin() as db:
        row = db.execute(text("SELECT available FROM inventory WHERE sku=:sku FOR UPDATE"), {"sku": body.sku}).mappings().first()
        if not row:
            return {"error": "not found"}
        active = current_fault()
        allowed = reservation_allowed(
            row["available"], body.quantity,
            reproduce_off_by_one=bool(active and active.get("id") == "inventory_off_by_one"),
        )
        if not allowed:
            LOOKUPS.labels("insufficient").inc()
            return __import__("fastapi").responses.JSONResponse({"error": "insufficient inventory"}, status_code=409)
        db.execute(text("UPDATE inventory SET available=available-:quantity WHERE sku=:sku"), {"quantity": body.quantity, "sku": body.sku})
    LOOKUPS.labels("reserved").inc()
    log.info("inventory reserved", extra={"sku": body.sku, "quantity": body.quantity})
    return {"reserved": True}


@app.post("/release")
def release(body: Reservation):
    with Session.begin() as db:
        db.execute(text("UPDATE inventory SET available=available+:quantity WHERE sku=:sku"), {"quantity": body.quantity, "sku": body.sku})
    return {"released": True}
