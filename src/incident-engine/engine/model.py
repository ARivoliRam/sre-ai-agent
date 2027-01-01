"""Persistent incident record shared by every store implementation."""
from __future__ import annotations

from dataclasses import dataclass, field, fields
from datetime import datetime


@dataclass
class Incident:
    id: str
    fingerprint: str
    episode: int
    state: str
    source_severity: str
    sev: str
    environment: str
    cluster: str
    namespace: str
    workload: str
    failure_family: str
    error_template: str
    summary: str
    first_seen: datetime
    last_seen: datetime
    last_unhealthy_at: datetime | None = None
    recovered_at: datetime | None = None
    resolved_at: datetime | None = None
    closed_at: datetime | None = None
    observation_count: int = 0
    flap_count: int = 0
    reopen_count: int = 0
    promoted: bool = False
    # source_key -> {"at": iso timestamp of its last unhealthy signal, "source": emitter name, "nodes": nodes it was seen on}
    active_sources: dict[str, dict] = field(default_factory=dict)
    affected_pods: list[str] = field(default_factory=list)
    legacy_keys: list[str] = field(default_factory=list)
    next_evaluation_at: datetime | None = None
    last_heartbeat_at: datetime | None = None
    # Set the moment the engine decides a ticket is warranted; ado_* are filled in by the outbox worker.
    ticket_requested_at: datetime | None = None
    ado_id: str | None = None
    ado_url: str | None = None
    ado_closed: bool = False
    ado_state: str | None = None
    last_evidence_hash: str | None = None
    investigation_count: int = 0
    last_investigated_at: datetime | None = None
    findings: dict = field(default_factory=dict)
    # The pull request the code analyser opened for this incident: status, branch, pr_id, pr_url, merged_at, verified_at.
    code_change: dict = field(default_factory=dict)
    policy_version: str = ""
    maintenance_id: str | None = None
    owner: str | None = None
    # The shared-cause parent (suspected node disruption) this incident is a child of.
    group_id: str | None = None
    revision: int = 0


INCIDENT_FIELDS = tuple(f.name for f in fields(Incident))
JSON_FIELDS = frozenset({"active_sources", "affected_pods", "legacy_keys", "findings", "code_change"})
# Columns the outbox worker, reconciler and adoption may change without touching the revision counter.
PATCHABLE_FIELDS = frozenset(
    {
        "ado_id",
        "ado_url",
        "ado_state",
        "ado_closed",
        "owner",
        "findings",
        "code_change",
        "last_evidence_hash",
        "investigation_count",
        "last_investigated_at",
        "ticket_requested_at",
        "group_id",
    }
)


def code_change_tracked(inc: Incident) -> bool:
    """A pull request still worth polling: open, or merged and its incident not yet closed (the SQL twin lives in PostgresStore)."""
    status = (inc.code_change or {}).get("status")
    return status == "pr_open" or (status == "merged" and inc.state != "CLOSED")


class ConcurrentUpdate(Exception):
    pass


class DuplicateEpisode(Exception):
    pass


class RunbookConflict(Exception):
    """The runbook changed since the caller read it (or already exists / no longer exists)."""
