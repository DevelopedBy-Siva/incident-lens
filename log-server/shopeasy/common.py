from __future__ import annotations

import json
import logging
import math
import os
import re
import time
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import redis
from opentelemetry import trace
from fastapi import HTTPException
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


def configure_logging(service: str) -> None:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(message)s",
        force=True,
    )
    logging.getLogger().handlers[0].setFormatter(JsonFormatter(service))


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str):
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        span = trace.get_current_span().get_span_context()
        level = {"WARNING": "warn"}.get(record.levelname, record.levelname.lower())
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level,
            "severity": record.levelname,
            "service_name": self.service,
            "service_version": os.getenv("APP_VERSION", "1.0.0"),
            "environment": os.getenv("ENVIRONMENT", "demo"),
            "message": record.getMessage(),
            "trace_id": f"{span.trace_id:032x}" if span.is_valid else None,
            "span_id": f"{span.span_id:016x}" if span.is_valid else None,
            "request_id": _request_id.get(),
            "correlation_id": _correlation_id.get(),
        }
        for key in _SAFE_LOG_FIELDS:
            value = getattr(record, key, None)
            if value is not None and isinstance(value, (str, int, float, bool)):
                payload[key] = value
        if record.exc_info:
            payload["error_type"] = record.exc_info[0].__name__
        return json.dumps(payload, separators=(",", ":"))


class Base(DeclarativeBase):
    pass


def timeout_seconds(name: str, default: float, *, minimum: float = 0.1, maximum: float = 60.0) -> float:
    """Parse a bounded timeout value, failing fast on invalid configuration."""
    raw = os.getenv(name)
    try:
        value = float(raw) if raw is not None else float(default)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum} seconds")
    return value


DATABASE_URL = os.getenv(
    "SHOP_DATABASE_URL", "postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy"
)
_database_host = (urlparse(DATABASE_URL).hostname or "").lower()
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL.removeprefix("postgres://")
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL.removeprefix("postgresql://")
DATABASE_CONNECT_TIMEOUT = timeout_seconds("SHOP_DATABASE_CONNECT_TIMEOUT_SECONDS", 2.0, maximum=30.0)
try:
    DATABASE_POOL_SIZE = int(os.getenv("SHOP_DB_POOL_SIZE", "5"))
except ValueError as exc:
    raise ValueError("SHOP_DB_POOL_SIZE must be an integer from 1 to 20") from exc
if not 1 <= DATABASE_POOL_SIZE <= 20:
    raise ValueError("SHOP_DB_POOL_SIZE must be an integer from 1 to 20")
engine = create_engine(
    DATABASE_URL,
    pool_size=DATABASE_POOL_SIZE,
    max_overflow=0,
    pool_timeout=timeout_seconds("SHOP_DB_POOL_TIMEOUT_SECONDS", 2.0, maximum=30.0),
    pool_pre_ping=True,
    pool_recycle=300,
    connect_args={"connect_timeout": max(1, math.ceil(DATABASE_CONNECT_TIMEOUT))},
)
Session = sessionmaker(bind=engine, expire_on_commit=False)
cache = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
logger = logging.getLogger("shopeasy")

_request_id: ContextVar[str | None] = ContextVar("shopeasy_request_id", default=None)
_correlation_id: ContextVar[str | None] = ContextVar("shopeasy_correlation_id", default=None)
_SAFE_LOG_FIELDS = {
    "event_name", "order_id", "payment_id", "sku", "quantity", "amount",
    "error_type", "error_code", "method", "route", "status_code", "duration_ms",
    "elapsed_ms", "configured_timeout_ms", "timeout_phase", "payment_status",
    "downstream", "retry_attempt", "available_before", "available_after",
    "requested_quantity", "reservation_result", "db_operation", "db_duration_ms", "result",
    "product_description", "query_mode",
}


def context_headers() -> dict[str, str]:
    """Return the current request identifiers for an internal service call."""
    headers: dict[str, str] = {}
    if request_id := _request_id.get():
        headers["X-Request-ID"] = request_id
    if correlation_id := _correlation_id.get():
        headers["X-Correlation-ID"] = correlation_id
    return headers


class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any) -> Response:
        def accepted(value: str | None) -> str:
            if value and len(value) <= 128 and re.fullmatch(r"[A-Za-z0-9._:-]+", value):
                return value
            return new_id()

        request_id = accepted(request.headers.get("x-request-id"))
        correlation_id = accepted(request.headers.get("x-correlation-id"))
        request_token = _request_id.set(request_id)
        correlation_token = _correlation_id.set(correlation_id)
        started = time.monotonic()
        try:
            response = await call_next(request)
            response.headers["X-Request-ID"] = request_id
            response.headers["X-Correlation-ID"] = correlation_id
            route = request.scope.get("route")
            logging.getLogger("shopeasy.http").info(
                "HTTP request completed",
                extra={
                    "event_name": "http.request.completed",
                    "method": request.method,
                    "route": getattr(route, "path", request.url.path),
                    "status_code": response.status_code,
                    "duration_ms": round((time.monotonic() - started) * 1000, 2),
                },
            )
            return response
        finally:
            _request_id.reset(request_token)
            _correlation_id.reset(correlation_token)


def current_fault() -> dict | None:
    try:
        value = cache.get("shopeasy:active_fault")
        return json.loads(value) if value else None
    except redis.RedisError:
        return None


def fault_is(name: str) -> bool:
    active = current_fault()
    return bool(active and active.get("id") == name)


def setup_database() -> None:
    from shopeasy.models import Base as ModelBase

    with engine.begin() as connection:
        connection.execute(text("SELECT pg_advisory_xact_lock(784221, 101)"))
        ModelBase.metadata.create_all(connection)
        # Safe, repeatable app-schema migration for existing ShopEasy projects.
        connection.execute(text("ALTER TABLE orders ADD COLUMN IF NOT EXISTS reconciliation_started_at TIMESTAMPTZ"))
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_payments_order_id ON payments(order_id)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_orders_reconciliation ON orders(status, reconciliation_started_at)"))
        connection.execute(text("ALTER TABLE inventory_reservations ALTER COLUMN created_at SET DEFAULT now()"))
        connection.execute(text("ALTER TABLE inventory_reservations ALTER COLUMN updated_at SET DEFAULT now()"))
        connection.execute(text("""
            INSERT INTO inventory_reservations (order_id, sku, quantity, status)
            SELECT o.id, o.sku, o.quantity, 'consumed'
            FROM orders o JOIN payments p ON p.order_id=o.id AND p.status='succeeded'
            WHERE o.status='paid'
            ON CONFLICT (order_id) DO NOTHING
        """))
    with Session.begin() as db:
        for sku, name, price, quantity, description in [
            ("SKU-COFFEE", "Coffee beans", 12.50, 10000, "Medium roast, 1 kg bag."),
            ("SKU-MUG", "Ceramic mug", 8.75, 10000, "Stoneware mug, 350 ml."),
            ("SKU-TEA", "Green tea", 9.25, 10000, "Loose leaf green tea."),
        ]:
            exists = db.execute(text("SELECT 1 FROM inventory WHERE sku=:sku"), {"sku": sku}).first()
            if not exists:
                db.execute(
                    text("INSERT INTO inventory (sku, name, unit_price, available, description) VALUES (:sku,:name,:price,:qty,:description) ON CONFLICT (sku) DO NOTHING"),
                    {"sku": sku, "name": name, "price": price, "qty": quantity, "description": description},
                )

    # The slow-query demo uses a disposable local catalog. Never expand a
    # hosted/unknown database with benchmark seed rows on application startup.
    if _database_host in {"shop-db", "localhost", "127.0.0.1"}:
        try:
            synthetic_count = min(max(int(os.getenv("SHOP_SYNTHETIC_PRODUCT_COUNT", "25000")), 0), 50000)
        except ValueError as exc:
            raise ValueError("SHOP_SYNTHETIC_PRODUCT_COUNT must be an integer from 0 to 50000") from exc
        if synthetic_count:
            with Session.begin() as db:
                db.execute(text("CREATE INDEX IF NOT EXISTS ix_inventory_name_lower ON inventory (lower(name))"))
                seeded = db.execute(text("SELECT 1 FROM inventory WHERE sku='SYN-000001' LIMIT 1")).first()
                if not seeded:
                    rows = [
                        {
                            "sku": f"SYN-{index:06d}",
                            "name": f"Synthetic catalog item {index:06d}",
                            "price": round(1.0 + (index % 5000) / 100, 2),
                            "available": 100,
                            "description": f"Disposable searchable product row {index:06d} for local catalog demonstrations.",
                        }
                        for index in range(1, synthetic_count + 1)
                    ]
                    db.execute(
                        text("""
                            INSERT INTO inventory (sku,name,unit_price,available,description)
                            VALUES (:sku,:name,:price,:available,:description)
                            ON CONFLICT (sku) DO NOTHING
                        """),
                        rows,
                    )


def initialize_database(max_attempts: int = 5) -> None:
    for attempt in range(1, max_attempts + 1):
        try:
            setup_database()
            return
        except SQLAlchemyError as exc:
            if attempt == max_attempts:
                logger.error("ShopEasy database initialization failed", extra={"error_type": type(exc).__name__})
                raise
            delay = min(2 ** (attempt - 1), 8)
            logger.warning("ShopEasy database is not ready; retrying initialization", extra={"error_type": type(exc).__name__, "retry_attempt": attempt, "duration_ms": delay * 1000})
            time.sleep(delay)


def dependency_health(service: str) -> dict[str, str]:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:
        raise HTTPException(503, "ShopEasy database is unavailable") from exc
    try:
        cache.ping()
    except redis.RedisError as exc:
        raise HTTPException(503, "ShopEasy Redis is unavailable") from exc
    return {"status": "ok", "service": service, "version": version(), "database": "connected", "redis": "connected"}


def new_id() -> str:
    return str(uuid.uuid4())


def version() -> str:
    return os.getenv("APP_VERSION", "1.0.0")


def maybe_delay(seconds: float) -> None:
    time.sleep(seconds)
