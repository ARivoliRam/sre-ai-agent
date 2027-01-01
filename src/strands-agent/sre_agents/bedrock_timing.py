"""Per-call timing of Bedrock requests: how long a call waited before Bedrock answered, and why an attempt was retried."""

from __future__ import annotations

import threading
import time
from typing import Any

from opentelemetry import trace

from .telemetry import log, telemetry

_STARTED = "sre_call_started"


def instrument(client: Any) -> None:
    """Hook the botocore client so every call reports its attempts and its time to the first response (headers).

    A call that waited on a stale connection shows up as a long time-to-response with a retry reason, while
    Bedrock's own latencyMs stays small.
    """
    events = client.meta.events
    state = {"last_call_done": None}
    lock = threading.Lock()

    def before_call(context: dict[str, Any], **_: Any) -> None:
        now = time.monotonic()
        with lock:
            idle = None if state["last_call_done"] is None else now - state["last_call_done"]
        context[_STARTED] = (now, idle)

    def needs_retry(attempts: int, caught_exception: Any, response: Any, request_dict: dict[str, Any], **_: Any) -> None:
        started = (request_dict.get("context") or {}).get(_STARTED)
        error = (response[1] or {}).get("Error", {}).get("Code") if response and isinstance(response[1], dict) else None
        reason = type(caught_exception).__name__ if caught_exception is not None else error
        if not reason:
            return
        elapsed = time.monotonic() - started[0] if started else 0.0
        log("bedrock_attempt_failed", attempt=attempts, reason=reason, elapsed_ms=int(elapsed * 1000))
        telemetry().bedrock_attempt_failed(reason=str(reason))
        trace.get_current_span().add_event("bedrock.attempt_failed", {"attempt": attempts, "reason": str(reason), "elapsed_ms": int(elapsed * 1000)})

    def after_call(context: dict[str, Any], **_: Any) -> None:
        now = time.monotonic()
        started, idle = context.get(_STARTED, (now, None))
        with lock:
            state["last_call_done"] = now
        attempts = int(((context.get("retries") or {}).get("attempt", 1)))
        elapsed = now - started
        span = trace.get_current_span()
        span.set_attribute("bedrock.time_to_response_ms", int(elapsed * 1000))
        span.set_attribute("bedrock.attempts", attempts)
        if idle is not None:
            span.set_attribute("bedrock.idle_before_call_s", int(idle))
        telemetry().bedrock_call(seconds=elapsed, attempts=attempts)

    # register_first: a retrying attempt's needs-retry result stops later handlers, so ours must run before botocore's.
    events.register_first("before-call.bedrock-runtime.*", before_call)
    events.register_first("needs-retry.bedrock-runtime.*", needs_retry)
    events.register("after-call.bedrock-runtime.*", after_call)
