"""Observability seam: the host app installs real recorders, defaults are no-ops."""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Iterator

from opentelemetry import context as otel_context
from opentelemetry import trace

_tracer = trace.get_tracer("sre_agent")


def log(event_type: str, **fields: Any) -> None:
    print(json.dumps({"type": event_type, **fields}, default=str), flush=True)


@contextmanager
def span(name: str, attributes: dict[str, Any] | None = None, *, new_trace: bool = False) -> Iterator[Any]:
    """Timed span for the request trace in Tempo; records nothing until the host app installs a TracerProvider."""
    parent = otel_context.Context() if new_trace else None
    with _tracer.start_as_current_span(name, context=parent, attributes=attributes) as active:
        yield active


def annotate_span(**attributes: Any) -> None:
    """Attributes on the span that is current; a no-op without a recording span."""
    current = trace.get_current_span()
    for key, value in attributes.items():
        current.set_attribute(key, value)


class Telemetry:
    def agent_result(self, result: Any, *, agent: str, model_id: str, endpoint: str, scope: Any) -> None:
        pass

    def tool_call(self, *, agent: str, tool_name: str, endpoint: str) -> None:
        pass

    def delegation(self, *, caller: str, callee: str, mode: str, outcome: str, duration_ms: int) -> None:
        pass

    def bedrock_call(self, *, seconds: float, attempts: int) -> None:
        pass

    def bedrock_attempt_failed(self, *, reason: str) -> None:
        pass

    def investigation(self, *, status: str, budget_exhausted: bool) -> None:
        pass


_current = Telemetry()


def set_telemetry(telemetry: Telemetry) -> None:
    global _current
    _current = telemetry


def telemetry() -> Telemetry:
    return _current
