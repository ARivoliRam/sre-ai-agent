"""Client of the incident engine's runbook API, plus the rule for who may change runbooks from the Ask AI page.

Reads go straight to the engine. Writes carry the shared write token (a Secret only this service and the engine hold) and the signed-in
person's address as the actor, so the engine's history records who changed what. Whoever can open the page is the ALB's Entra group;
RUNBOOK_EDITORS narrows who may write further.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class RunbookError(Exception):
    """An answer to show the person as it is: an HTTP status and the engine's detail (a message, or the list of problems)."""

    def __init__(self, status: int, detail: Any) -> None:
        super().__init__(str(detail))
        self.status, self.detail = status, detail


def _send(method: str, url: str, body: Any, headers: dict[str, str], timeout: float) -> Any:
    request = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - the base URL is service configuration
        return json.load(response)


class RunbookGateway:
    def __init__(
        self,
        base_url: str,
        token: str = "",
        editors: list[str] | None = None,
        *,
        timeout: float = 10.0,
        send: Callable[[str, str, Any, dict[str, str], float], Any] = _send,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.editors = {e.strip().lower() for e in editors or [] if e.strip()}
        self.timeout = timeout
        self._send = send

    def can_edit(self, identity: str) -> bool:
        """Anonymous callers (no SSO, in-cluster calls) never write; an empty editors list means every signed-in person may."""
        if not self.token or not identity or identity == "anonymous":
            return False
        return not self.editors or identity.lower() in self.editors

    def _call(self, method: str, path: str, body: Any = None, *, actor: str = "") -> Any:
        headers = {"Content-Type": "application/json"}
        if actor:
            headers.update({"Authorization": f"Bearer {self.token}", "X-Actor": actor})
        try:
            return self._send(method, f"{self.base_url}{path}", body, headers, self.timeout)
        except urllib.error.HTTPError as exc:
            try:
                detail = json.load(exc).get("detail")
            except Exception:
                detail = None
            if exc.code == 403 and actor:
                raise RunbookError(503, "runbook changes are not enabled in the incident engine") from exc
            if exc.code == 401 and actor:
                raise RunbookError(502, "the incident engine rejected this service's runbook token") from exc
            raise RunbookError(exc.code, detail or f"the incident engine answered {exc.code}") from exc
        except Exception as exc:
            raise RunbookError(502, f"the incident engine is unreachable: {type(exc).__name__}") from exc

    def list(self) -> dict[str, Any]:
        return self._call("GET", "/v1/runbooks")

    def history(self, name: str) -> list[dict[str, Any]]:
        return self._call("GET", f"/v1/runbooks/{urllib.parse.quote(name, safe='')}/history")

    def validate(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._call("POST", "/v1/runbooks/validate", body)

    def save(self, name: str, body: dict[str, Any], actor: str) -> dict[str, Any]:
        return self._call("PUT", f"/v1/runbooks/{urllib.parse.quote(name, safe='')}", body, actor=actor)

    def delete(self, name: str, actor: str, expected_version: int | None) -> dict[str, Any]:
        query = f"?expected_version={int(expected_version)}" if expected_version is not None else ""
        return self._call("DELETE", f"/v1/runbooks/{urllib.parse.quote(name, safe='')}{query}", actor=actor)
