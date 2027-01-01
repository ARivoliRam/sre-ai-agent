"""Signal transport: inline (tests/dev) or SQS (buffers ingress, redrives to a DLQ on repeated failure)."""
from __future__ import annotations

import logging
from typing import Callable

from pydantic import ValidationError

from .core import Engine
from .events import Event

LOG = logging.getLogger("incident_engine")


class InlineBus:
    """Process synchronously; used when no queue is configured."""

    queued = False

    def __init__(self, engine: Engine) -> None:
        self.engine = engine

    def publish(self, event: Event) -> dict:
        result = self.engine.ingest(event)
        return {"queued": False, "incident_id": result.incident_id, "state": result.state, "duplicate": result.duplicate}


class SqsBus:
    queued = True

    def __init__(self, queue_url: str, client) -> None:
        self.queue_url = queue_url
        self.client = client

    def publish(self, event: Event) -> dict:
        self.client.send_message(QueueUrl=self.queue_url, MessageBody=event.model_dump_json())
        return {"queued": True}

    def poll_once(self, handler: Callable[[Event], object], wait_seconds: int = 10, max_messages: int = 10) -> int:
        """Handle one batch. A message is deleted only after it was processed; failures stay for redelivery and the DLQ."""
        response = self.client.receive_message(
            QueueUrl=self.queue_url, MaxNumberOfMessages=max_messages, WaitTimeSeconds=wait_seconds
        )
        handled = 0
        for message in response.get("Messages", []):
            try:
                handler(Event.model_validate_json(message["Body"]))
            except ValidationError:
                LOG.error("signal_rejected_invalid message_id=%s", message.get("MessageId"))
                continue
            except Exception:
                LOG.exception("signal_processing_failed message_id=%s", message.get("MessageId"))
                continue
            self.client.delete_message(QueueUrl=self.queue_url, ReceiptHandle=message["ReceiptHandle"])
            handled += 1
        return handled
