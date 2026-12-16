import logging
import json
import time

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram, make_asgi_app
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor

from shopeasy.common import RequestContextMiddleware, Session, cache, configure_logging, current_fault, dependency_health, initialize_database, version
from shopeasy.telemetry import configure as configure_telemetry

configure_telemetry("inventory")
configure_logging("inventory")
log = logging.getLogger("shopeasy.inventory")
app = FastAPI(title="ShopEasy Inventory", version=version())
app.add_middleware(RequestContextMiddleware)
LOOKUPS = Counter("shopeasy_inventory_lookups_total", "Inventory reads", ["result"])
INVARIANTS = Counter("shopeasy_inventory_invariant_violations_total", "Inventory reservations that leave stock below zero")
INVARIANTS.inc(0)
CACHE_REQUESTS = Counter("shopeasy_inventory_cache_requests_total", "Inventory product cache lookups", ["result"])
DB_DURATION = Histogram("shopeasy_inventory_database_operation_duration_seconds", "Inventory database operation duration", ["operation"])
app.mount("/metrics", make_asgi_app())
FastAPIInstrumentor.instrument_app(app)


def reservation_allowed(available: int, requested: int, *, reproduce_off_by_one: bool = False) -> bool:
    if reproduce_off_by_one:
        return available >= requested - 1
    return available >= requested


class Reservation(BaseModel):
    sku: str
    quantity: int = Field(gt=0, le=10)
    order_id: str


@app.on_event("startup")
def startup():
    initialize_database()


@app.get("/health")
def health():
    return dependency_health("inventory")


@app.get("/products/{sku}")
def product(sku: str):
    try:
        cached = cache.get(f"inventory:{sku}")
    except Exception as exc:
        cached = None
        CACHE_REQUESTS.labels("error").inc()
        log.warning("inventory cache unavailable", extra={"event_name": "inventory.cache.unavailable", "sku": sku, "error_type": type(exc).__name__})
    else:
        CACHE_REQUESTS.labels("hit" if cached else "miss").inc()
    if cached:
        try:
            row = json.loads(cached)
            log.info("inventory product read", extra={"event_name": "inventory.product.read", "sku": sku, "available_before": row["available"], "product_description": row["description"], "result": "cache_hit"})
            return row
        except (json.JSONDecodeError, KeyError, TypeError):
            CACHE_REQUESTS.labels("error").inc()
            cache.delete(f"inventory:{sku}")
    with Session() as db:
        db_row = db.execute(text("SELECT sku,name,unit_price,available,description FROM inventory WHERE sku=:sku"), {"sku": sku}).mappings().first()
        row = dict(db_row) if db_row else None
    if not row:
        LOOKUPS.labels("not_found").inc()
        raise HTTPException(404, "Product not found")
    LOOKUPS.labels("success").inc()
    log.info("inventory product read", extra={"event_name": "inventory.product.read", "sku": sku, "available_before": row["available"], "product_description": row["description"], "result": "database_read"})
    try:
        cache.set(f"inventory:{sku}", json.dumps(row), ex=10)
    except Exception as exc:
        CACHE_REQUESTS.labels("error").inc()
        log.warning("inventory cache write failed", extra={"event_name": "inventory.cache.write_failed", "sku": sku, "error_type": type(exc).__name__})
    return row


@app.post("/reserve")
def reserve(body: Reservation):
    started = time.monotonic()
    try:
        with Session.begin() as db:
            db.execute(text("SET LOCAL lock_timeout = '3s'"))
            order = db.execute(text("SELECT status FROM orders WHERE id=:id FOR UPDATE"), {"id": body.order_id}).mappings().first()
            if not order:
                raise HTTPException(404, "Order not found")
            prior = db.execute(text("SELECT sku,quantity,status FROM inventory_reservations WHERE order_id=:id FOR UPDATE"), {"id": body.order_id}).mappings().first()
            if prior:
                if prior["sku"] != body.sku or prior["quantity"] != body.quantity:
                    raise HTTPException(409, "Order reservation parameters do not match")
                if prior["status"] in {"reserved", "consumed"}:
                    return {"reserved": True, "idempotent": True, "status": prior["status"]}
                raise HTTPException(409, "Order reservation was already released")
            if order["status"] != "pending":
                raise HTTPException(409, "Order is no longer reservable")
            active = current_fault()
            reproduce_off_by_one = bool(active and active.get("id") == "inventory_off_by_one")
            minimum = body.quantity - 1 if reproduce_off_by_one else body.quantity
            updated = db.execute(text("""
                UPDATE inventory SET available=available-:quantity
                WHERE sku=:sku AND available >= :minimum
                RETURNING available+:quantity AS available_before, available AS available_after
            """), {"sku": body.sku, "quantity": body.quantity, "minimum": minimum}).mappings().first()
            if not updated:
                exists = db.execute(text("SELECT 1 FROM inventory WHERE sku=:sku"), {"sku": body.sku}).first()
                if not exists:
                    raise HTTPException(404, "Product not found")
                LOOKUPS.labels("insufficient").inc()
                log.info("inventory reservation rejected", extra={"event_name": "inventory.reservation.rejected", "order_id": body.order_id, "sku": body.sku, "requested_quantity": body.quantity, "reservation_result": "insufficient"})
                raise HTTPException(409, "Insufficient inventory")
            available_before = updated["available_before"]
            available_after = updated["available_after"]
            invariant_violation = available_after < 0
            db.execute(text("INSERT INTO inventory_reservations (order_id,sku,quantity,status) VALUES (:id,:sku,:quantity,'reserved')"), {"id": body.order_id, "sku": body.sku, "quantity": body.quantity})
    except SQLAlchemyError as exc:
        elapsed = time.monotonic() - started
        DB_DURATION.labels("reserve_inventory").observe(elapsed)
        original = getattr(exc, "orig", None)
        code = getattr(original, "sqlstate", None) or getattr(original, "pgcode", None)
        log.error("inventory reservation database operation failed", extra={"event_name": "database.operation.failed", "order_id": body.order_id, "sku": body.sku, "db_operation": "reserve_inventory", "db_duration_ms": round(elapsed * 1000, 2), "error_type": type(exc).__name__, "error_code": code})
        raise
    db_duration = time.monotonic() - started
    DB_DURATION.labels("reserve_inventory").observe(db_duration)
    if invariant_violation:
        INVARIANTS.inc()
    invalidate_cache(body.sku)
    LOOKUPS.labels("reserved").inc()
    log.info("inventory reserved", extra={"event_name": "inventory.reservation.completed", "order_id": body.order_id, "sku": body.sku, "quantity": body.quantity, "requested_quantity": body.quantity, "available_before": available_before, "available_after": available_after, "reservation_result": "reserved", "db_operation": "reserve_inventory", "db_duration_ms": round(db_duration * 1000, 2)})
    return {"reserved": True, "idempotent": False, "status": "reserved"}


@app.post("/release")
def release(body: Reservation):
    with Session.begin() as db:
        reservation = db.execute(text("SELECT sku,quantity,status FROM inventory_reservations WHERE order_id=:id FOR UPDATE"), {"id": body.order_id}).mappings().first()
        if not reservation:
            return {"released": False, "idempotent": True, "status": "reservation_not_found"}
        if reservation["sku"] != body.sku or reservation["quantity"] != body.quantity:
            raise HTTPException(409, "Order reservation parameters do not match")
        if reservation["status"] == "released":
            return {"released": False, "idempotent": True, "status": "released"}
        if reservation["status"] == "consumed":
            log.error("inventory release rejected for settled reservation", extra={"event_name": "inventory.compensation.rejected", "order_id": body.order_id, "sku": body.sku, "quantity": body.quantity, "reservation_result": "already_consumed"})
            raise HTTPException(409, "Paid order inventory cannot be released")
        result = db.execute(text("UPDATE inventory SET available=available+:quantity WHERE sku=:sku"), {"quantity": body.quantity, "sku": body.sku})
        if result.rowcount == 0:
            raise HTTPException(404, "Product not found")
        db.execute(text("UPDATE inventory_reservations SET status='released',updated_at=now() WHERE order_id=:id AND status='reserved'"), {"id": body.order_id})
    invalidate_cache(body.sku)
    log.info("inventory reservation released", extra={"event_name": "inventory.reservation.released", "order_id": body.order_id, "sku": body.sku, "quantity": body.quantity, "reservation_result": "released"})
    return {"released": True, "idempotent": False, "status": "released"}


def invalidate_cache(sku: str) -> None:
    try:
        cache.delete(f"inventory:{sku}")
    except Exception as exc:
        CACHE_REQUESTS.labels("error").inc()
        log.warning("inventory cache invalidation failed", extra={"event_name": "inventory.cache.invalidation_failed", "sku": sku, "error_type": type(exc).__name__})
