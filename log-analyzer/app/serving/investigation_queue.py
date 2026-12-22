"""AWS SQS producer for asynchronous incident investigations.

The API enqueues lightweight investigation jobs (database record IDs and
routing metadata) to AWS SQS. A separate AWS Lambda consumer reads from the
queue, runs the investigation workflow, and writes progress/results directly
to PostgreSQL. Failed messages exceeding SQS ``maxReceiveCount`` should be
routed by the queue's redrive policy to a Dead Letter Queue (DLQ).
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

logger = logging.getLogger(__name__)

QUEUE_URL_ENV = "SQS_QUEUE_URL"
DLQ_URL_ENV = "SQS_DLQ_URL"
SQS_ENDPOINT_URL_ENV = "SQS_ENDPOINT_URL"
SQS_REGION_ENV = "AWS_REGION"
SQS_DEFAULT_REGION_ENV = "AWS_DEFAULT_REGION"
MESSAGE_VERSION = 1


class QueueNotConfiguredError(RuntimeError):
    """Raised when SQS_QUEUE_URL is not configured."""


class QueuePublishError(RuntimeError):
    """Raised when publishing a message to AWS SQS fails."""


def _clean_env(name: str) -> str:
    return os.getenv(name, "").strip()


def is_sqs_configured() -> bool:
    """Return True when SQS_QUEUE_URL is configured."""
    return bool(_clean_env(QUEUE_URL_ENV))


def get_sqs_queue_url() -> str:
    """Return the configured SQS queue URL or raise QueueNotConfiguredError."""
    queue_url = _clean_env(QUEUE_URL_ENV)
    if not queue_url:
        raise QueueNotConfiguredError(
            "AWS SQS investigation queue is not configured. "
            f"Set {QUEUE_URL_ENV} before triggering investigations."
        )
    return queue_url


def get_sqs_dlq_url() -> str | None:
    """Return the optional configured SQS DLQ URL."""
    return _clean_env(DLQ_URL_ENV) or None


def get_sqs_region() -> str | None:
    """Return the configured AWS region, if explicitly set."""
    return _clean_env(SQS_REGION_ENV) or _clean_env(SQS_DEFAULT_REGION_ENV) or None


def get_sqs_endpoint_url() -> str | None:
    """Return an optional custom SQS endpoint URL (e.g. LocalStack)."""
    return _clean_env(SQS_ENDPOINT_URL_ENV) or None


def queue_status() -> dict[str, Any]:
    """Return safe, non-secret SQS queue configuration status for health checks."""
    return {
        "provider": "aws_sqs",
        "configured": is_sqs_configured(),
        "dlq_configured": bool(get_sqs_dlq_url()),
        "region": get_sqs_region(),
    }


@lru_cache(maxsize=4)
def _cached_sqs_client(region: str | None, endpoint_url: str | None) -> Any:
    try:
        import boto3
    except ImportError as exc:  # pragma: no cover - guarded by requirements.txt
        raise QueuePublishError(
            "boto3 is required to publish investigations to AWS SQS."
        ) from exc

    kwargs: dict[str, Any] = {}
    if region:
        kwargs["region_name"] = region
    if endpoint_url:
        kwargs["endpoint_url"] = endpoint_url
    return boto3.client("sqs", **kwargs)


def get_sqs_client() -> Any:
    """Return a cached boto3 SQS client for the current environment settings."""
    return _cached_sqs_client(get_sqs_region(), get_sqs_endpoint_url())


def build_investigation_message(
    *,
    investigation_id: str,
    incident_id: str,
    project_id: str,
    workflow: str,
    trigger_source: str = "manual",
    enqueued_at: datetime | None = None,
) -> dict[str, Any]:
    """Build the canonical SQS JSON payload for an investigation job."""
    stamp = enqueued_at or datetime.now(timezone.utc)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return {
        "version": MESSAGE_VERSION,
        "investigation_id": investigation_id,
        "incident_id": incident_id,
        "project_id": project_id,
        "workflow": workflow,
        "trigger_source": trigger_source,
        "enqueued_at": stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
    }


def enqueue_investigation_message(
    *,
    investigation_id: str,
    incident_id: str,
    project_id: str,
    workflow: str,
    trigger_source: str = "manual",
    enqueued_at: datetime | None = None,
    client: Any | None = None,
) -> str:
    """Publish an investigation job to AWS SQS and return the SQS MessageId.

    Supports both standard and FIFO SQS queues (automatically attaching
    ``MessageGroupId`` and ``MessageDeduplicationId`` when the queue URL ends
    with ``.fifo``).
    """
    queue_url = get_sqs_queue_url()
    payload = build_investigation_message(
        investigation_id=investigation_id,
        incident_id=incident_id,
        project_id=project_id,
        workflow=workflow,
        trigger_source=trigger_source,
        enqueued_at=enqueued_at,
    )
    sqs = client if client is not None else get_sqs_client()

    send_kwargs: dict[str, Any] = {
        "QueueUrl": queue_url,
        "MessageBody": json.dumps(payload),
        "MessageAttributes": {
            "workflow": {"DataType": "String", "StringValue": str(workflow)},
            "trigger_source": {"DataType": "String", "StringValue": str(trigger_source)},
        },
    }
    if queue_url.endswith(".fifo"):
        send_kwargs["MessageGroupId"] = f"{project_id}:{incident_id}"
        send_kwargs["MessageDeduplicationId"] = investigation_id

    try:
        response = sqs.send_message(**send_kwargs)
    except Exception as exc:
        logger.exception(
            "[SQS_ENQUEUE_FAILED] investigation_id=%s incident_id=%s project_id=%s",
            investigation_id,
            incident_id,
            project_id,
        )
        raise QueuePublishError(
            f"Failed to enqueue investigation to AWS SQS ({type(exc).__name__})."
        ) from exc

    message_id = str((response or {}).get("MessageId") or "").strip()
    if not message_id:
        raise QueuePublishError("AWS SQS did not return a MessageId for the queued investigation.")

    logger.info(
        "[SQS_ENQUEUED] investigation_id=%s incident_id=%s project_id=%s workflow=%s message_id=%s",
        investigation_id,
        incident_id,
        project_id,
        workflow,
        message_id,
    )
    return message_id
