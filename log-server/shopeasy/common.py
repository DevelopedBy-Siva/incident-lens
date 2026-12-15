from __future__ import annotations

import json
import logging
import os
import time
import uuid
from datetime import datetime, timezone

import redis
from opentelemetry import trace
from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker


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
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "service_name": self.service,
            "service_version": os.getenv("APP_VERSION", "1.0.0"),
            "message": record.getMessage(),
            "trace_id": f"{span.trace_id:032x}" if span.is_valid else None,
            "span_id": f"{span.span_id:016x}" if span.is_valid else None,
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, separators=(",", ":"))


class Base(DeclarativeBase):
    pass


DATABASE_URL = os.getenv(
    "SHOP_DATABASE_URL", "postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy"
)
engine = create_engine(DATABASE_URL, pool_size=5, max_overflow=0, pool_timeout=2, pool_pre_ping=True)
Session = sessionmaker(bind=engine, expire_on_commit=False)
cache = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
logger = logging.getLogger("shopeasy")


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
    with Session.begin() as db:
        for sku, name, price, quantity, description in [
            ("SKU-COFFEE", "Coffee beans", 12.50, 100, "Medium roast, 1 kg bag."),
            ("SKU-MUG", "Ceramic mug", 8.75, 60, "Stoneware mug, 350 ml."),
            ("SKU-TEA", "Green tea", 9.25, 80, "Loose leaf green tea."),
        ]:
            exists = db.execute(text("SELECT 1 FROM inventory WHERE sku=:sku"), {"sku": sku}).first()
            if not exists:
                db.execute(
                    text("INSERT INTO inventory (sku, name, unit_price, available, description) VALUES (:sku,:name,:price,:qty,:description) ON CONFLICT (sku) DO NOTHING"),
                    {"sku": sku, "name": name, "price": price, "qty": quantity, "description": description},
                )


def new_id() -> str:
    return str(uuid.uuid4())


def version() -> str:
    return os.getenv("APP_VERSION", "1.0.0")


def maybe_delay(seconds: float) -> None:
    time.sleep(seconds)
