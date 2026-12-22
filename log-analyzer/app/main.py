"""
app/main.py  —  IncidentLens
"""

import os
import threading
import logging
import time
from contextlib import asynccontextmanager
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.exc import SQLAlchemyError

from app.api import (
    routes_auth,
    routes_incidents,
    routes_ingest,
    routes_integrations,
    routes_investigation,
    routes_monitors,
    routes_investigations,
)
from app.control.maintenance import cleanup_all_data
from app.serving.investigation_queue import queue_status
from app.serving.scenario_runner import (
    get_investigation_manager,
    mark_interrupted_investigations,
)
from app.shared.database import SessionLocal, init_db


def _validate_production_config() -> None:
    if os.getenv("APP_ENV", "development").strip().lower() not in {
        "prod",
        "production",
    }:
        return

    required = ("DATABASE_URL", "CORS_ORIGINS", "SECRET_KEY")
    missing = [name for name in required if not os.getenv(name, "").strip()]
    if missing:
        raise RuntimeError(
            "Missing required production configuration: " + ", ".join(missing)
        )
    if os.environ["SECRET_KEY"] == "your-secret-key-change-in-production":
        raise RuntimeError("SECRET_KEY must be changed in production")


load_dotenv()


def _configure_logging() -> None:
    """Ensure background worker lifecycle logs reach container stdout."""
    level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logging.getLogger("uvicorn.access").addFilter(_RedactWebhookQuerySecret())


class _RedactWebhookQuerySecret(logging.Filter):
    """Keep the legacy webhook query credential out of HTTP access logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if not isinstance(args, tuple) or len(args) < 3 or not isinstance(args[2], str):
            return True
        parts = urlsplit(args[2])
        if not parts.query:
            return True
        query = urlencode([
            (key, "[REDACTED]" if key.lower() == "secret" else value)
            for key, value in parse_qsl(parts.query, keep_blank_values=True)
        ])
        safe_path = urlunsplit(
            (parts.scheme, parts.netloc, parts.path, query, parts.fragment)
        )
        record.args = (*args[:2], safe_path, *args[3:])
        return True


_configure_logging()
logger = logging.getLogger(__name__)


def _should_reset_data_on_startup() -> bool:
    value = os.getenv("RESET_DATA_ON_STARTUP", "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _initialize_database_with_retry(max_attempts: int = 5) -> None:
    for attempt in range(1, max_attempts + 1):
        try:
            init_db()
            return
        except SQLAlchemyError as exc:
            if attempt == max_attempts:
                logger.error("[DB] Database initialization failed (%s)", type(exc).__name__)
                raise
            delay = min(2 ** (attempt - 1), 8)
            logger.warning(
                "[DB] Database not ready; retrying initialization (attempt %d, %s)",
                attempt,
                type(exc).__name__,
            )
            time.sleep(delay)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("[MAIN] Starting IncidentLens")
    _validate_production_config()
    _initialize_database_with_retry()
    if _should_reset_data_on_startup():
        cleanup_all_data()
        logger.warning("[MAIN] RESET_DATA_ON_STARTUP enabled; cleared incident-processing data")

    db = SessionLocal()
    try:
        interrupted_count = mark_interrupted_investigations(db)
        if interrupted_count:
            logger.warning(
                "[MAIN] Marked %d stale scenario investigation(s) as interrupted",
                interrupted_count,
            )
    finally:
        db.close()

    # MCP catalogs belong to configured projects. Refresh them asynchronously so
    # remote server availability never delays API startup.
    threading.Thread(
        target=routes_integrations.refresh_all_mcp_tool_catalogs,
        name="mcp-startup-discovery",
        daemon=True,
    ).start()

    logger.info("[MAIN] IncidentLens startup complete (alert-driven & testbed mode)")

    yield
    get_investigation_manager().shutdown(wait=False)
    logger.info("[MAIN] Shutting down")


app = FastAPI(title="IncidentLens", version="1.0.0", lifespan=lifespan)

cors_origins = os.getenv("CORS_ORIGINS", "")
origins = [o.strip() for o in cors_origins.split(",") if o.strip()]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(routes_auth.router, prefix="/api/auth", tags=["auth"])
app.include_router(routes_ingest.router, prefix="/api", tags=["ingest"])
app.include_router(routes_incidents.router, prefix="/api", tags=["incidents"])
app.include_router(routes_investigation.router, prefix="/api", tags=["investigation"])
app.include_router(routes_integrations.router, prefix="/api", tags=["integrations"])
app.include_router(routes_monitors.router, prefix="/api", tags=["monitors-and-rules"])
app.include_router(routes_investigations.router, tags=["scenarios-investigations"])
app.include_router(
    routes_investigations.router,
    prefix="/api",
    tags=["scenarios-investigations"],
    include_in_schema=False,
)


@app.get("/")
def root():
    return {
        "service": "IncidentLens",
        "version": "1.0.0",
        "status": "running",
        "description": "Policy-bound autonomous observability agent",
    }


@app.get("/health")
def health():
    manager = get_investigation_manager()
    return {
        "status": "healthy",
        "worker": {
            "max_workers": manager.max_workers,
            "max_concurrent": manager.max_concurrent,
        },
        "queue": queue_status(),
    }


@app.get("/ready")
def ready():
    """Readiness probe that confirms the external database is reachable."""
    from sqlalchemy import text

    db = SessionLocal()
    try:
        db.execute(text("SELECT 1"))
        return {"status": "ready"}
    except Exception as exc:
        raise HTTPException(status_code=503, detail="database unavailable") from exc
    finally:
        db.close()
