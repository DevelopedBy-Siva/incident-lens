import logging
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from prometheus_client import Counter, Histogram
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from opentelemetry import trace

from shopeasy.common import Session, fault_is, maybe_delay

log = logging.getLogger("shopeasy.inventory")
router = APIRouter()
tracer = trace.get_tracer("shopeasy.inventory")
LOOKUPS = Counter("shopeasy_inventory_lookups_total", "Inventory reads", ["result"])
INVARIANTS = Counter("shopeasy_inventory_invariant_violations_total", "Inventory reservations that leave stock below zero")
INVARIANTS.inc(0)
DB_DURATION = Histogram("shopeasy_inventory_database_operation_duration_seconds", "Inventory database operation duration", ["operation"])


def reservation_allowed(available: int, requested: int) -> bool:
    return available >= requested


class Reservation(BaseModel):
    sku: str
    quantity: int = Field(gt=0, le=10)
    order_id: str


@router.get("/products/{sku}")
def product(sku: str):
    with Session() as db:
        db_row = db.execute(text("SELECT sku,name,unit_price,available,description FROM inventory WHERE sku=:sku"), {"sku": sku}).mappings().first()
        row = dict(db_row) if db_row else None
    if not row:
        LOOKUPS.labels("not_found").inc()
        raise HTTPException(404, "Product not found")
    LOOKUPS.labels("success").inc()
    log.info("inventory product read", extra={"event_name": "inventory.product.read", "sku": sku, "available_before": row["available"], "result": "database_read"})
    return row


@router.get("/products")
def search_products(query: str = "coffee", limit: int = 50):
    """Bounded exact lookup with an intentionally broad scan only during the demo fault."""
    bounded_limit = min(max(int(limit), 1), 50)
    cleaned = query[:80].lower()
    started = time.monotonic()
    query_mode = "bounded_catalog_scan" if fault_is("slow_query") else (
        "sku_lookup" if cleaned.startswith(("sku-", "syn-")) else "exact_name_lookup"
    )
    with tracer.start_as_current_span("inventory.search_products") as span:
        span.set_attribute("db.query.operation", query_mode)
        with Session() as db:
            if fault_is("slow_query"):
                # The query below is intentionally bounded but scans the seeded
                # disposable catalog; no sleep or missing-index claim is used.
                rows = db.execute(
                    text("""
                        SELECT sku,name,unit_price,available,description
                        FROM inventory
                        WHERE lower(name) LIKE :pattern OR lower(description) LIKE :pattern
                        ORDER BY sku
                        LIMIT :limit
                    """),
                    {"pattern": f"%{cleaned}%", "limit": bounded_limit},
                ).mappings().all()
            elif cleaned.startswith(("sku-", "syn-")):
                rows = db.execute(
                    text("""
                        SELECT sku,name,unit_price,available,description
                        FROM inventory WHERE sku=:sku LIMIT :limit
                    """),
                    {"sku": query[:40], "limit": bounded_limit},
                ).mappings().all()
            else:
                rows = db.execute(
                    text("""
                        SELECT sku,name,unit_price,available,description
                        FROM inventory WHERE lower(name)=:name ORDER BY sku LIMIT :limit
                    """),
                    {"name": cleaned, "limit": bounded_limit},
                ).mappings().all()
    elapsed = time.monotonic() - started
    DB_DURATION.labels("search_products").observe(elapsed)
    LOOKUPS.labels("success").inc()
    log.info("product search completed", extra={"event_name": "inventory.product.search.completed", "db_operation": "search_products", "query_mode": query_mode, "db_duration_ms": round(elapsed * 1000, 2), "result": "success"})
    return {"items": [dict(row) for row in rows], "limit": bounded_limit}


@router.post("/inventory/reserve")
def reserve(body: Reservation):
    started = time.monotonic()
    try:
        with Session.begin() as db:
            db.execute(text("SET LOCAL lock_timeout = '5s'"))
            if fault_is("pool_exhaustion"):
                # Hold only this request's checked-out connection for a short,
                # bounded interval so modest concurrency can fill the small pool.
                maybe_delay(1.2)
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
            updated = db.execute(text("""
                UPDATE inventory SET available=available-:quantity
                WHERE sku=:sku AND available >= :minimum
                RETURNING available+:quantity AS available_before, available AS available_after
            """), {"sku": body.sku, "quantity": body.quantity, "minimum": body.quantity}).mappings().first()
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
    LOOKUPS.labels("reserved").inc()
    log.info("inventory reserved", extra={"event_name": "inventory.reservation.completed", "order_id": body.order_id, "sku": body.sku, "quantity": body.quantity, "requested_quantity": body.quantity, "available_before": available_before, "available_after": available_after, "reservation_result": "reserved", "db_operation": "reserve_inventory", "db_duration_ms": round(db_duration * 1000, 2)})
    return {"reserved": True, "idempotent": False, "status": "reserved"}


@router.post("/inventory/release")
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
    log.info("inventory reservation released", extra={"event_name": "inventory.reservation.released", "order_id": body.order_id, "sku": body.sku, "quantity": body.quantity, "reservation_result": "released"})
    return {"released": True, "idempotent": False, "status": "released"}
