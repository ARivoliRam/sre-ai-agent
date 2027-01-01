"""Incident lifecycle states and the only transitions the engine may make."""
from __future__ import annotations

from enum import Enum


class State(str, Enum):
    OBSERVED = "OBSERVED"
    CANDIDATE = "CANDIDATE"
    ACTIVE = "ACTIVE"
    MITIGATING = "MITIGATING"
    VERIFYING = "VERIFYING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"
    TRANSIENT_RESOLVED = "TRANSIENT_RESOLVED"
    SUPPRESSED_MAINTENANCE = "SUPPRESSED_MAINTENANCE"


# States in which the problem is still being reported as unhealthy.
UNHEALTHY_STATES = frozenset(
    {State.OBSERVED, State.CANDIDATE, State.ACTIVE, State.MITIGATING, State.SUPPRESSED_MAINTENANCE}
)

TRANSITIONS: dict[State, frozenset[State]] = {
    State.OBSERVED: frozenset({State.CANDIDATE, State.TRANSIENT_RESOLVED, State.SUPPRESSED_MAINTENANCE}),
    State.CANDIDATE: frozenset({State.ACTIVE, State.VERIFYING, State.SUPPRESSED_MAINTENANCE}),
    State.ACTIVE: frozenset({State.MITIGATING, State.VERIFYING, State.SUPPRESSED_MAINTENANCE}),
    State.MITIGATING: frozenset({State.ACTIVE, State.VERIFYING}),
    State.SUPPRESSED_MAINTENANCE: frozenset({State.OBSERVED, State.CANDIDATE, State.ACTIVE, State.VERIFYING}),
    State.VERIFYING: frozenset({State.RESOLVED, State.ACTIVE, State.CANDIDATE}),
    State.RESOLVED: frozenset({State.CLOSED, State.ACTIVE, State.CANDIDATE}),
    State.TRANSIENT_RESOLVED: frozenset({State.OBSERVED}),
    State.CLOSED: frozenset(),
}


class InvalidTransition(Exception):
    pass


def check_transition(current: str, target: State) -> None:
    if target not in TRANSITIONS[State(current)]:
        raise InvalidTransition(f"{current} -> {target.value}")
