"""Read-side client of the incident engine, shaped like the issue rows the Ask-AI UI, chat and remediation code already use."""
from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

OPEN_STATES = ("CANDIDATE", "ACTIVE", "VERIFYING", "MITIGATING")  # confirmed, not yet resolved; OBSERVED blips stay out of the lists
CLOSED_STATES = ("RESOLVED", "CLOSED")
INCIDENT_ID_PATTERN = r"(?:INC-\d{8}|LEG)-[0-9A-Fa-f]{8,16}"


def issue_row(incident: dict[str, Any]) -> dict[str, Any]:
    """Map an engine incident to the legacy `incident_memory` row shape (incident_key is the engine incident id)."""
    findings = incident.get("findings") or {}
    legacy = findings.get("legacy") or {}
    state = str(incident.get("state") or "")
    sev = incident.get("sev") or ""
    closed = state in CLOSED_STATES
    ado_id = incident.get("ado_id") or None
    ado_url = incident.get("ado_url") or None
    note = legacy.get("review_note") or (
        f"Tracked by the incident engine: {state} ({sev}); {incident.get('observation_count', 0)} observations, "
        f"{incident.get('flap_count', 0)} flaps, {incident.get('reopen_count', 0)} reopens."
    )
    resolved_at = incident.get("resolved_at") or incident.get("closed_at") if closed else None
    return {
        "incident_key": incident["id"],
        "incident_id": incident["id"],
        "cluster": incident.get("cluster") or "",
        "namespace": incident.get("namespace") or None,
        "workload": incident.get("workload") or None,
        "summary": incident.get("summary") or "",
        "last_severity": incident.get("source_severity") or "warning",
        "occurrence_count": int(incident.get("observation_count") or 0),
        "first_seen": incident.get("first_seen") or "",
        "last_seen": incident.get("last_seen") or "",
        "action_taken": legacy.get("action_taken") or state.lower(),
        "resolved": 1 if closed else 0,
        "resolved_at": resolved_at,
        "resolution_reason": legacy.get("resolution_reason") or ("Recovered and stayed healthy for the stability window (incident engine)" if closed else ""),
        "last_review_note": note,
        "recommended_fixes": [str(x) for x in findings.get("recommendations") or [] if str(x).strip()],
        "root_causes": [str(x) for x in findings.get("root_causes") or [] if str(x).strip()],
        "ticket_id": f"engine:{ado_id}" if ado_id else None,
        "ticket_number": str(ado_id) if ado_id else None,
        "ticket_url": ado_url,
        "last_ticket_id": f"engine:{ado_id}" if ado_id else None,
        "last_ticket_number": str(ado_id) if ado_id else None,
        "last_ticket_url": ado_url,
        "last_restart_count": 0,
        "failure_family": incident.get("failure_family") or "",
        "sev": sev,
        "state": state,
    }


def _http_get(url: str, timeout: float) -> Any:
    with urllib.request.urlopen(url, timeout=timeout) as response:
        return json.load(response)


def _http_post(url: str, body: dict[str, Any], timeout: float) -> Any:
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.load(response)


class IncidentDirectory:
    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 5.0,
        fetch: Callable[[str, float], Any] = _http_get,
        post: Callable[[str, dict[str, Any], float], Any] = _http_post,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._fetch = fetch
        self._post = post

    def _list(self, states: tuple[str, ...], limit: int) -> list[dict[str, Any]]:
        query = urllib.parse.urlencode([("state", s) for s in states] + [("limit", max(1, min(limit, 500)))])
        return self._fetch(f"{self.base_url}/v1/incidents?{query}", self.timeout)

    def open_issues(self, limit: int = 100) -> list[dict[str, Any]]:
        return [issue_row(i) for i in self._list(OPEN_STATES, limit)]

    def closed_issues(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = [issue_row(i) for i in self._list(CLOSED_STATES, max(limit, 100))]
        rows.sort(key=lambda r: r.get("resolved_at") or r["last_seen"], reverse=True)
        return rows[: max(1, min(limit, 500))]

    def closed_total(self) -> int:
        """How many incidents are closed in all, not just the page `closed_issues` returns."""
        by_state = self._fetch(f"{self.base_url}/v1/report", self.timeout).get("incidents_by_state") or {}
        return sum(int(by_state.get(state, 0)) for state in CLOSED_STATES)

    def pull_requests(self, limit: int = 10) -> list[dict[str, Any]]:
        """The pull requests the code analyser opened, newest first, each with the incident it is for (engine GET /v1/code-changes)."""
        return self._fetch(f"{self.base_url}/v1/code-changes?limit={max(1, min(limit, 100))}", self.timeout)

    def open_for(self, namespace: str, workload: str) -> list[dict[str, Any]]:
        """The confirmed, unresolved incidents of one workload."""
        return [row for row in self.open_issues(200) if row["namespace"] == namespace and row["workload"] == workload]

    def request_code_change(self, incident_id: str, *, requested_by: str, instruction: str) -> dict[str, Any]:
        """Ask the engine to have the code analyser propose a fix (engine POST /v1/incidents/{id}/code-change)."""
        url = f"{self.base_url}/v1/incidents/{urllib.parse.quote(incident_id, safe='')}/code-change"
        return self._post(url, {"requested_by": requested_by, "instruction": instruction}, 30.0)

    def get(self, incident_id: str) -> dict[str, Any] | None:
        try:
            incident = self._fetch(f"{self.base_url}/v1/incidents/{urllib.parse.quote(incident_id, safe='')}", self.timeout)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise
        return issue_row(incident)
