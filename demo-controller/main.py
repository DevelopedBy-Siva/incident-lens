"""Private control plane for starting real ShopEasy faults and Locust traffic."""
from __future__ import annotations

import json
import math
import os
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx
import redis
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import create_engine, text

app = FastAPI(title="ShopEasy Demo Controller", description="Private local control plane for the ShopEasy live demo.", version="1.0.0")
cache = redis.Redis.from_url(os.getenv("REDIS_URL", "redis://redis:6379/0"), decode_responses=True)
SHOP_DATABASE_URL = os.getenv("SHOP_DATABASE_URL", "postgresql+psycopg://shopeasy:shopeasy@shop-db:5432/shopeasy")
if SHOP_DATABASE_URL.startswith("postgres://"):
    SHOP_DATABASE_URL = "postgresql://" + SHOP_DATABASE_URL.removeprefix("postgres://")
if SHOP_DATABASE_URL.startswith("postgresql://"):
    SHOP_DATABASE_URL = "postgresql+psycopg://" + SHOP_DATABASE_URL.removeprefix("postgresql://")
try:
    DATABASE_CONNECT_TIMEOUT = float(os.getenv("SHOP_DATABASE_CONNECT_TIMEOUT_SECONDS", "2"))
except ValueError as exc:
    raise ValueError("SHOP_DATABASE_CONNECT_TIMEOUT_SECONDS must be a number") from exc
if not math.isfinite(DATABASE_CONNECT_TIMEOUT) or not 0.1 <= DATABASE_CONNECT_TIMEOUT <= 30:
    raise ValueError("SHOP_DATABASE_CONNECT_TIMEOUT_SECONDS must be between 0.1 and 30 seconds")
engine = create_engine(
    SHOP_DATABASE_URL,
    pool_size=2,
    max_overflow=0,
    pool_timeout=2,
    pool_pre_ping=True,
    pool_recycle=300,
    connect_args={"connect_timeout": max(1, math.ceil(DATABASE_CONNECT_TIMEOUT))},
)
LOCUST = os.getenv("LOCUST_URL", "http://locust:8089")
MAX_FAULT_SECONDS = 600
MAX_TRAFFIC_SECONDS = 600
LOCAL_DEMO_DB_HOSTS = frozenset({"shop-db", "localhost", "127.0.0.1", "::1"})
DEMO_ALLOW_REMOTE_DB = os.getenv("DEMO_ALLOW_REMOTE_DB", "false").strip().lower() == "true"
_lock_thread: threading.Thread | None = None


def _database_host() -> str:
    return (urlparse(SHOP_DATABASE_URL).hostname or "").strip().lower()


def _is_local_demo_database() -> bool:
    host = _database_host()
    return host in LOCAL_DEMO_DB_HOSTS


def _assert_safe_demo_database(action: str) -> None:
    """Prevent destructive resets or live row locks from hitting an unintended remote database."""
    host = _database_host()
    if _is_local_demo_database():
        return
    if DEMO_ALLOW_REMOTE_DB:
        return
    raise HTTPException(
        403,
        f"Refused '{action}' against non-local database host '{host or 'unknown'}'. "
        "Point SHOP_DATABASE_URL at local 'shop-db' (or explicitly set DEMO_ALLOW_REMOTE_DB=true for a disposable database).",
    )

SCENARIOS = [
    {"id": "lock_contention", "title": "Inventory row lock contention", "summary": "Checkout reservations wait briefly for a held inventory row.", "alert": "ShopEasy checkout latency rises while inventory writes wait", "fault": "lock_contention", "duration_seconds": 90},
    {"id": "slow_query", "title": "Bounded catalog search query", "summary": "A bounded search scans the disposable seeded catalog.", "alert": "ShopEasy product search database span is slower than its healthy baseline", "fault": "slow_query", "duration_seconds": 90},
    {"id": "pool_exhaustion", "title": "Application database pool saturation", "summary": "Concurrent checkout work briefly occupies all five application connections.", "alert": "ShopEasy checkout connection acquisition waits rise", "fault": "pool_exhaustion", "duration_seconds": 90},
    {"id": "application_exception", "title": "Controlled checkout exception", "summary": "A bounded local switch raises an application exception during checkout.", "alert": "ShopEasy checkout returns HTTP 500", "fault": "checkout_exception", "duration_seconds": 60},
    {"id": "payment_latency", "title": "Mock payment latency", "summary": "The local payment operation waits for a bounded interval.", "alert": "ShopEasy checkout payment span latency rises", "fault": "payment_slow", "duration_seconds": 90},
]


class Trigger(BaseModel):
    scenario_id: str
    duration_seconds: int | None = Field(default=None, ge=10, le=MAX_FAULT_SECONDS)


class Traffic(BaseModel):
    model_config = ConfigDict(validate_default=True)
    users: int = Field(default=int(os.getenv("DEMO_DEFAULT_USERS", "3")), ge=1, le=20)
    spawn_rate: float = Field(default=float(os.getenv("DEMO_DEFAULT_SPAWN_RATE", "1")), gt=0, le=10)
    duration_seconds: int = Field(default=int(os.getenv("DEMO_DEFAULT_DURATION_SECONDS", "600")), ge=10, le=MAX_TRAFFIC_SECONDS)


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


@app.on_event("startup")
def resume_traffic_watchdog():
    raw = cache.get("shopeasy:traffic_run")
    if not raw:
        return
    try:
        payload = json.loads(raw)
        token = str(payload["token"])
        expires_at = float(payload["expires_at_epoch"])
    except (ValueError, TypeError, KeyError):
        cache.delete("shopeasy:traffic_run")
        return
    threading.Thread(target=_stop_traffic_at, args=(token, expires_at), daemon=True).start()


def active_fault():
    raw = cache.get("shopeasy:active_fault")
    return json.loads(raw) if raw else None


@app.get("/health")
def health():
    try:
        with engine.connect() as db:
            db.execute(text("SELECT 1"))
        cache.ping()
        httpx.get(LOCUST + "/", timeout=1).raise_for_status()
    except Exception as exc:
        raise HTTPException(503, f"Demo controller dependency unavailable: {type(exc).__name__}") from exc
    return {"status": "ok", "service": "demo-controller", "database": "connected", "redis": "connected", "locust": "connected"}


@app.get("/scenarios")
def scenarios():
    return [{k: v for k, v in item.items() if k != "fault"} for item in SCENARIOS]


@app.get("/status")
def status():
    try:
        with engine.connect() as db:
            db.execute(text("SELECT 1"))
        database = "connected"
    except Exception:
        database = "unavailable"
    try:
        cache.ping()
        redis_status = "connected"
    except redis.RedisError:
        redis_status = "unavailable"
    try:
        response = httpx.get(LOCUST + "/stats/requests", timeout=1)
        traffic = response.json() if response.is_success else {"running": False}
    except Exception:
        traffic = {"running": False}
    return {"application": {"database": database, "database_host": _database_host(), "database_host_local": _is_local_demo_database(), "redis": redis_status}, "fault": active_fault(), "traffic": traffic, "observed_at": now()}


@app.post("/scenarios/trigger", status_code=202)
def trigger(body: Trigger):
    scenario = next((x for x in SCENARIOS if x["id"] == body.scenario_id), None)
    if not scenario:
        raise HTTPException(404, "Unknown scenario")
    if scenario["fault"] == "lock_contention":
        _assert_safe_demo_database("lock_contention")
    duration = min(body.duration_seconds or scenario["duration_seconds"], MAX_FAULT_SECONDS)
    if cache.get("shopeasy:active_fault") or not cache.set("shopeasy:fault_starting", scenario["id"], ex=30, nx=True):
        raise HTTPException(409, "Stop the active fault before starting another scenario")
    try:
        if scenario["fault"] == "lock_contention":
            # The request succeeds only after the separate PostgreSQL transaction owns the SKU row.
            acquired = threading.Event()
            lock_errors: list[Exception] = []
            cache.set("shopeasy:lock_requested", "1", ex=duration)
            global _lock_thread
            _lock_thread = threading.Thread(target=_hold_inventory_lock, args=(acquired, lock_errors), daemon=True)
            _lock_thread.start()
            if not acquired.wait(timeout=8):
                cache.delete("shopeasy:lock_requested")
                raise HTTPException(503, "Database lock could not be acquired")
            if lock_errors:
                cache.delete("shopeasy:lock_requested")
                raise HTTPException(503, "Database lock worker failed") from lock_errors[0]
        payload = {"id": scenario["fault"], "scenario_id": scenario["id"], "started_at": now(), "expires_at_epoch": time.time() + duration}
        if not cache.set("shopeasy:active_fault", json.dumps(payload), ex=duration, nx=True):
            cache.delete("shopeasy:lock_requested")
            raise HTTPException(409, "Stop the active fault before starting another scenario")
        return {"status": "fault_active", "scenario_id": scenario["id"], "duration_seconds": duration, "expires_at": payload["expires_at_epoch"]}
    except Exception as exc:
        cache.delete("shopeasy:lock_requested")
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(503, f"Scenario setup failed: {type(exc).__name__}") from exc
    finally:
        cache.delete("shopeasy:fault_starting")


@app.post("/fault/stop")
def stop_fault():
    cache.delete("shopeasy:active_fault", "shopeasy:lock_requested")
    if _lock_thread and _lock_thread.is_alive():
        _lock_thread.join(timeout=4)
    return {"status": "fault_stopped"}


def _hold_inventory_lock(acquired: threading.Event, errors: list[Exception]):
    connection = engine.connect()
    transaction = connection.begin()
    try:
        connection.execute(text("SELECT sku FROM inventory WHERE sku='SKU-COFFEE' FOR UPDATE"))
        acquired.set()
        while cache.exists("shopeasy:lock_requested"):
            time.sleep(0.25)
    except Exception as exc:
        errors.append(exc)
        acquired.set()
    finally:
        transaction.rollback()
        connection.close()


@app.post("/traffic/start")
def start_traffic(body: Traffic):
    token = str(time.time_ns())
    expires_at = time.time() + body.duration_seconds
    cache.set("shopeasy:traffic_run", json.dumps({"token": token, "expires_at_epoch": expires_at}), ex=86400)
    try:
        response = httpx.post(LOCUST + "/swarm", data={"user_count": body.users, "spawn_rate": body.spawn_rate, "host": "http://shopeasy:8001"}, timeout=3)
        response.raise_for_status()
    except httpx.HTTPError as exc:
        threading.Thread(target=_stop_traffic_at, args=(token, expires_at), daemon=True).start()
        raise HTTPException(503, f"Locust could not start: {type(exc).__name__}") from exc
    threading.Thread(target=_stop_traffic_at, args=(token, expires_at), daemon=True).start()
    return {"status": "running", "users": body.users, "spawn_rate": body.spawn_rate, "duration_seconds": body.duration_seconds}


def _stop_traffic_at(token: str, expires_at: float):
    time.sleep(max(0, expires_at - time.time()))
    try:
        raw = cache.get("shopeasy:traffic_run")
        matches = raw and json.loads(raw).get("token") == token
    except (ValueError, TypeError):
        matches = False
    except redis.RedisError:
        # At expiry, stop Locust even if Redis is unavailable; bounded traffic wins over run preservation.
        matches = True
    if matches:
        try:
            httpx.get(LOCUST + "/stop", timeout=3).raise_for_status()
        except httpx.HTTPError:
            pass
        finally:
            try:
                cache.delete("shopeasy:traffic_run")
            except redis.RedisError:
                pass


@app.post("/traffic/stop")
def stop_traffic():
    cache.delete("shopeasy:traffic_run")
    try:
        httpx.get(LOCUST + "/stop", timeout=3).raise_for_status()
    except httpx.HTTPError as exc:
        raise HTTPException(503, "Locust could not stop") from exc
    return {"status": "stopped"}


@app.post("/reset")
def reset():
    _assert_safe_demo_database("reset")
    cache.delete("shopeasy:traffic_run", "shopeasy:fault_starting")
    try:
        httpx.get(LOCUST + "/stop", timeout=3).raise_for_status()
    except httpx.HTTPError:
        pass
    stop_fault()
    with engine.begin() as db:
        db.execute(text("DELETE FROM inventory_reservations"))
        db.execute(text("DELETE FROM payments"))
        db.execute(text("DELETE FROM orders"))
        db.execute(text("UPDATE inventory SET available=CASE sku WHEN 'SKU-COFFEE' THEN 10000 WHEN 'SKU-MUG' THEN 10000 WHEN 'SKU-TEA' THEN 10000 ELSE available END, description=CASE sku WHEN 'SKU-TEA' THEN 'Loose leaf green tea.' ELSE description END"))
    return {"status": "reset", "reset_at": now()}
