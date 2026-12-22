"""AWS Lambda entrypoints for SQS-driven incident investigations.

Configure your primary SQS event source mapping with:
    Handler: app.serving.lambda_handler.handler
    FunctionResponseTypes: ["ReportBatchItemFailures"]

Optionally configure your Dead Letter Queue (DLQ) event source mapping with:
    Handler: app.serving.lambda_handler.dlq_handler
so permanently failed or timed-out investigations are transitioned to
``status="failed"`` in PostgreSQL instead of remaining stuck on ``queued`` or
``running`` in the UI.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from app.serving.live_incident_runner import (
    execute_queued_incident_investigation,
    mark_investigation_dlq_failed,
)
from app.shared.database import SessionLocal

logger = logging.getLogger(__name__)


def _parse_record(record: dict[str, Any]) -> tuple[str, int, str]:
    """Extract (investigation_id, receive_count, message_id) from an SQS record."""
    message_id = str(record.get("messageId") or "").strip()
    attributes = record.get("attributes") or {}
    try:
        receive_count = max(1, int(attributes.get("ApproximateReceiveCount") or 1))
    except (TypeError, ValueError):
        receive_count = 1

    raw_body = record.get("body")
    if isinstance(raw_body, dict):
        payload = raw_body
    elif isinstance(raw_body, str):
        payload = json.loads(raw_body)
    else:
        raise ValueError("SQS record body must be a JSON string or object")

    investigation_id = str(payload.get("investigation_id") or "").strip()
    if not investigation_id:
        raise ValueError("SQS message payload is missing required 'investigation_id'")

    return investigation_id, receive_count, message_id


def handler(event: dict[str, Any], context: Any = None) -> dict[str, list[dict[str, str]]]:
    """Consume investigation jobs from AWS SQS and persist results to PostgreSQL.

    Uses SQS partial batch failure reporting (``batchItemFailures``) so only
    failed records are retried by SQS and routed to the DLQ after
    ``maxReceiveCount`` attempts.
    """
    records = event.get("Records") or []
    batch_item_failures: list[dict[str, str]] = []

    for record in records:
        message_id = str(record.get("messageId") or "").strip()
        try:
            investigation_id, receive_count, message_id = _parse_record(record)
        except Exception as exc:  # noqa: BLE001 - report malformed message to DLQ
            logger.error(
                "[LAMBDA_WORKER] Invalid SQS record message_id=%s error=%s",
                message_id,
                exc,
            )
            if message_id:
                batch_item_failures.append({"itemIdentifier": message_id})
            continue

        db = SessionLocal()
        try:
            logger.info(
                "[LAMBDA_WORKER] Processing investigation_id=%s message_id=%s receive_count=%d",
                investigation_id,
                message_id,
                receive_count,
            )
            execute_queued_incident_investigation(
                db,
                investigation_id=investigation_id,
                sqs_message_id=message_id or None,
                receive_count=receive_count,
            )
        except Exception:  # noqa: BLE001 - let SQS retry / route to DLQ
            db.rollback()
            logger.exception(
                "[LAMBDA_WORKER] Failed processing investigation_id=%s message_id=%s receive_count=%d",
                investigation_id,
                message_id,
                receive_count,
            )
            if message_id:
                batch_item_failures.append({"itemIdentifier": message_id})
        finally:
            db.close()

    return {"batchItemFailures": batch_item_failures}


def dlq_handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
    """Mark SQS dead-lettered investigations as failed so the UI stops polling."""
    records = event.get("Records") or []
    processed = 0
    failed = 0

    for record in records:
        message_id = str(record.get("messageId") or "").strip()
        try:
            investigation_id, receive_count, message_id = _parse_record(record)
        except Exception as exc:  # noqa: BLE001 - don't loop DLQ endlessly
            logger.error(
                "[LAMBDA_DLQ] Unable to parse DLQ record message_id=%s error=%s",
                message_id,
                exc,
            )
            failed += 1
            continue

        db = SessionLocal()
        try:
            detail = (
                f"Investigation failed after {receive_count} queue delivery attempt(s) "
                "and was moved to the dead-letter queue."
            )
            mark_investigation_dlq_failed(
                db,
                investigation_id=investigation_id,
                error_message=detail,
            )
            logger.warning(
                "[LAMBDA_DLQ] Marked investigation_id=%s as failed (message_id=%s attempts=%d)",
                investigation_id,
                message_id,
                receive_count,
            )
            processed += 1
        except Exception:  # noqa: BLE001 - log and continue batch
            db.rollback()
            logger.exception(
                "[LAMBDA_DLQ] Failed updating investigation_id=%s message_id=%s",
                investigation_id,
                message_id,
            )
            failed += 1
        finally:
            db.close()

    return {"processed": processed, "failed": failed}
