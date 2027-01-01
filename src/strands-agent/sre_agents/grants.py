"""Single-use capability that unlocks the Kubernetes write tools after a human approval."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


class GrantError(PermissionError):
    pass


@dataclass
class RemediationGrant:
    incident_key: str
    namespace: str
    expires_at: float
    _used: bool = field(default=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    @classmethod
    def issue(cls, *, incident_key: str, namespace: str, ttl_seconds: float = 300.0) -> "RemediationGrant":
        if not incident_key or not namespace:
            raise GrantError("a remediation grant needs an incident key and a namespace")
        return cls(incident_key=incident_key, namespace=namespace, expires_at=time.monotonic() + ttl_seconds)

    def ensure_valid(self) -> None:
        with self._lock:
            self._check()

    def consume(self) -> None:
        with self._lock:
            self._check()
            self._used = True

    def _check(self) -> None:
        if self._used:
            raise GrantError("remediation grant was already used")
        if time.monotonic() > self.expires_at:
            raise GrantError("remediation grant expired")
