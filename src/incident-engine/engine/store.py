"""In-memory store: same contract as PostgresStore, used by unit tests and local development."""
from __future__ import annotations

import copy
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Iterator

from .events import Event
from .model import PATCHABLE_FIELDS, ConcurrentUpdate, DuplicateEpisode, Incident, RunbookConflict, code_change_tracked
from .states import UNHEALTHY_STATES

_UNHEALTHY = frozenset(s.value for s in UNHEALTHY_STATES)


class MemoryStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.meta: dict[str, str] = {}
        self.incidents: dict[str, Incident] = {}
        self.signals: dict[tuple[str, str], dict] = {}
        self._signals_by_id: dict[int, dict] = {}
        self.events: list[dict] = []
        self.outbox: dict[str, dict] = {}
        self.links: list[tuple[str, str, str]] = []
        self.runbooks: dict[str, dict] = {}
        self.runbook_log: list[dict] = []
        self.exception_hit_rows: dict[tuple[str, str, str, str], dict] = {}
        self.vuln_image_rows: dict[tuple[str, str], dict] = {}
        self.vuln_finding_rows: dict[tuple[str, str, str, str, str], dict] = {}
        self.fix_rows: dict[str, dict] = {}
        self.task_rows: dict[tuple[str, str, str], dict] = {}
    @contextmanager
    def transaction(self) -> Iterator["_MemoryTx"]:
        with self._lock:
            yield _MemoryTx(self)

    # ---- read side used by the API and the reconciler
    def list_incidents(self, states: list[str] | None = None, limit: int = 100) -> list[Incident]:
        with self._lock:
            rows = [i for i in self.incidents.values() if not states or i.state in states]
            rows.sort(key=lambda i: i.last_seen, reverse=True)
            return [copy.deepcopy(i) for i in rows[:limit]]

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            found = self.incidents.get(incident_id)
            return copy.deepcopy(found) if found else None

    def incident_events(self, incident_id: str, limit: int = 200) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e["incident_id"] == incident_id][-limit:]

    def list_outbox(self, state: str | None = None, limit: int = 200) -> list[dict]:
        with self._lock:
            rows = [copy.deepcopy(r) for r in self.outbox.values() if not state or r["state"] == state]
            return rows[-limit:]

    def unhealthy_source_keys(self, source: str, cluster: str) -> list[tuple[str, str, str]]:
        """(incident_id, fingerprint, source_key) for every key `source` still reports unhealthy in `cluster`."""
        with self._lock:
            return [
                (i.id, i.fingerprint, key)
                for i in self.incidents.values()
                if i.cluster == cluster and i.state in _UNHEALTHY
                for key, meta in i.active_sources.items()
                if meta.get("source") == source
            ]

    def workload_incidents(self, environment: str, cluster: str, namespace: str, workload: str) -> list[Incident]:
        """Every not-yet-closed incident of one workload, oldest first (correlation candidates)."""
        with self._lock:
            rows = [
                i
                for i in self.incidents.values()
                if i.state != "CLOSED" and (i.environment, i.cluster, i.namespace, i.workload) == (environment, cluster, namespace, workload)
            ]
            rows.sort(key=lambda i: i.first_seen)
            return [copy.deepcopy(i) for i in rows]

    def report(self) -> dict:
        with self._lock:
            by_state: dict[str, int] = {}
            for i in self.incidents.values():
                by_state[i.state] = by_state.get(i.state, 0) + 1
            by_action: dict[str, int] = {}
            for r in self.outbox.values():
                key = f"{r['action']}:{r['state']}"
                by_action[key] = by_action.get(key, 0) + 1
            return {"incidents_by_state": by_state, "outbox_by_action_state": by_action}

    def purge_old_signals(self, before: datetime) -> int:
        with self._lock:
            old = [k for k, v in self.signals.items() if v["received_at"] < before]
            for k in old:
                del self._signals_by_id[self.signals[k]["id"]]
                del self.signals[k]
            return len(old)

    def list_ticketed(self, limit: int = 200) -> list[Incident]:
        with self._lock:
            rows = [i for i in self.incidents.values() if i.ado_id and i.state != "CLOSED"]
            rows.sort(key=lambda i: i.last_seen, reverse=True)
            return [copy.deepcopy(i) for i in rows[:limit]]

    def list_code_changes(self, limit: int = 100) -> list[Incident]:
        with self._lock:
            rows = [i for i in self.incidents.values() if code_change_tracked(i)]
            rows.sort(key=lambda i: i.last_seen, reverse=True)
            return [copy.deepcopy(i) for i in rows[:limit]]

    def list_pull_requests(self, limit: int = 20) -> list[Incident]:
        """Incidents the code analyser opened a pull request for (whatever became of it), newest request first."""
        with self._lock:
            rows = [i for i in self.incidents.values() if (i.code_change or {}).get("pr_id") is not None]
            rows.sort(key=lambda i: str(i.code_change.get("requested_at") or ""), reverse=True)
            return [copy.deepcopy(i) for i in rows[:limit]]

    def ticket_map(self, legacy_keys: list[str]) -> dict[str, dict]:
        """legacy_key -> ticket of the most recently seen incident that carries it."""
        wanted = set(legacy_keys)
        with self._lock:
            out: dict[str, tuple] = {}
            for i in self.incidents.values():
                if not i.ado_id:
                    continue
                for key in wanted.intersection(i.legacy_keys):
                    if key not in out or i.last_seen > out[key][0]:
                        out[key] = (i.last_seen, {"incident_id": i.id, "ado_id": i.ado_id, "ado_url": i.ado_url, "ado_state": i.ado_state, "state": i.state})
            return {k: v[1] for k, v in out.items()}

    def ping(self) -> bool:
        return True

    # ---- runbooks (the code analyser's rules)
    def list_runbooks(self) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(r) for _, r in sorted(self.runbooks.items())]

    def get_runbook(self, name: str) -> dict | None:
        with self._lock:
            found = self.runbooks.get(name)
            return copy.deepcopy(found) if found else None

    def save_runbook(self, spec: dict, actor: str, expected_version: int | None, at: datetime) -> dict:
        """Create (expected_version 0) or update; a stale expected_version raises RunbookConflict. Every save is logged."""
        name = spec["name"]
        with self._lock:
            current = self.runbooks.get(name)
            if current is None:
                if expected_version not in (None, 0):
                    raise RunbookConflict(f"runbook {name} does not exist")
                row = {"name": name, "version": 1, "spec": copy.deepcopy(spec), "created_by": actor, "created_at": at, "updated_by": actor, "updated_at": at}
                action = "create"
            else:
                if expected_version == 0:
                    raise RunbookConflict(f"runbook {name} already exists")
                if expected_version is not None and expected_version != current["version"]:
                    raise RunbookConflict(f"runbook {name} is at version {current['version']}, not {expected_version}")
                row = {**current, "version": current["version"] + 1, "spec": copy.deepcopy(spec), "updated_by": actor, "updated_at": at}
                action = "update"
            self.runbooks[name] = row
            self.runbook_log.append({"name": name, "version": row["version"], "action": action, "spec": copy.deepcopy(spec), "actor": actor, "at": at})
            return copy.deepcopy(row)

    def delete_runbook(self, name: str, actor: str, at: datetime, expected_version: int | None = None) -> bool:
        with self._lock:
            current = self.runbooks.get(name)
            if current is None:
                return False
            if expected_version is not None and expected_version != current["version"]:
                raise RunbookConflict(f"runbook {name} is at version {current['version']}, not {expected_version}")
            del self.runbooks[name]
            self.runbook_log.append({"name": name, "version": current["version"], "action": "delete", "spec": copy.deepcopy(current["spec"]), "actor": actor, "at": at})
            return True

    def runbook_history(self, name: str, limit: int = 50) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(e) for e in reversed(self.runbook_log) if e["name"] == name][:limit]

    # ---- exception runbooks: how often a rule ignored a signal
    def record_exception_hit(self, entry: str, rule: str, namespace: str, workload: str, sample: str, at: datetime) -> None:
        with self._lock:
            key = (entry, rule, namespace, workload)
            row = self.exception_hit_rows.get(key)
            if row is None:
                self.exception_hit_rows[key] = {"entry": entry, "rule": rule, "namespace": namespace, "workload": workload, "hits": 1, "first_seen": at, "last_seen": at, "sample": sample}
            else:
                row.update(hits=row["hits"] + 1, last_seen=at, sample=sample)

    def exception_hits(self) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(r) for _, r in sorted(self.exception_hit_rows.items())]

    # ---- vulnerability register
    def family_incidents(self, family: str, limit: int = 5000) -> list[Incident]:
        with self._lock:
            rows = [i for i in self.incidents.values() if i.failure_family == family]
            rows.sort(key=lambda i: i.last_seen, reverse=True)
            return [copy.deepcopy(i) for i in rows[:limit]]

    def vuln_replace_image(self, cluster: str, image: dict, findings: list[dict], now: datetime) -> dict:
        """Make `findings` the whole set of one image; a finding that stays keeps its first_seen."""
        with self._lock:
            key = image["key"]
            self.vuln_image_rows[(cluster, key)] = {
                "cluster": cluster, "image_key": key, "image_ref": image["ref"], "image_class": image["class"],
                "workloads": copy.deepcopy(image["workloads"]), "severity_counts": dict(image["counts"]),
                "scanned_at": image.get("scanned_at"), "seen_at": now,
            }
            wanted = {(cluster, key, f["cve_id"], f["package"], f["installed"]) for f in findings}
            stale = [k for k in self.vuln_finding_rows if k[:2] == (cluster, key) and k not in wanted]
            for k in stale:
                del self.vuln_finding_rows[k]
            added = 0
            for f in findings:
                k = (cluster, key, f["cve_id"], f["package"], f["installed"])
                known = self.vuln_finding_rows.get(k)
                added += known is None
                self.vuln_finding_rows[k] = {
                    "cluster": cluster, "image_key": key, "cve_id": f["cve_id"], "package": f["package"],
                    "installed_version": f["installed"], "fixed_version": f["fixed"], "severity": f["severity"],
                    "cvss": f["cvss"], "title": f["title"], "url": f["url"], "package_class": f.get("package_class", ""), "ecosystem": f.get("ecosystem", ""),
                    "first_seen": known["first_seen"] if known else now, "last_seen": now,
                }
            return {"added": added, "removed": len(stale), "total": len(findings)}

    def vuln_delete_image(self, cluster: str, image_key: str) -> bool:
        with self._lock:
            for k in [k for k in self.vuln_finding_rows if k[:2] == (cluster, image_key)]:
                del self.vuln_finding_rows[k]
            return self.vuln_image_rows.pop((cluster, image_key), None) is not None

    def vuln_keep_images(self, cluster: str, keep: set[str]) -> int:
        """Drop every image of the cluster that is not in `keep` (it no longer runs); returns how many."""
        with self._lock:
            gone = [k for (c, k) in self.vuln_image_rows if c == cluster and k not in keep]
            for key in gone:
                self.vuln_delete_image(cluster, key)
            return len(gone)

    def vuln_images(self, cluster: str) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(r) for (c, _), r in sorted(self.vuln_image_rows.items()) if c == cluster]

    def vuln_rows(self, cluster: str) -> list[dict]:
        """Every finding of the cluster with the image it was found in."""
        with self._lock:
            out = []
            for k, f in sorted(self.vuln_finding_rows.items()):
                if k[0] != cluster:
                    continue
                image = self.vuln_image_rows[(cluster, k[1])]
                out.append({**copy.deepcopy(f), "image_ref": image["image_ref"], "image_class": image["image_class"], "workloads": copy.deepcopy(image["workloads"])})
            return out

    # ---- fix requests (pull requests asked for one task of an application)
    def fix_insert(self, row: dict) -> None:
        with self._lock:
            self.fix_rows[row["id"]] = copy.deepcopy(row)

    def fix_update(self, fix_id: str, fields: dict, now: datetime) -> None:
        with self._lock:
            if fix_id in self.fix_rows:
                self.fix_rows[fix_id].update(copy.deepcopy(fields), updated_at=now)

    def fix_get(self, fix_id: str) -> dict | None:
        with self._lock:
            return copy.deepcopy(self.fix_rows.get(fix_id))

    def fix_list(self, cluster: str, *, app_key: str | None = None, task_key: str | None = None, status: str | None = None, limit: int = 100) -> list[dict]:
        with self._lock:
            rows = [
                r for r in self.fix_rows.values()
                if r["cluster"] == cluster and (not app_key or r["app_key"] == app_key) and (not task_key or r["task_key"] == task_key) and (not status or r["status"] == status)
            ]
            rows.sort(key=lambda r: r["requested_at"], reverse=True)
            return [copy.deepcopy(r) for r in rows[:limit]]

    # ---- the Task work items of an application's ticket
    def task_list(self, cluster: str, app_key: str | None = None) -> list[dict]:
        with self._lock:
            return [copy.deepcopy(r) for (c, a, _), r in sorted(self.task_rows.items()) if c == cluster and (app_key is None or a == app_key)]

    def task_save(self, row: dict) -> None:
        """Insert or replace one task; `created_at` of a known task is kept."""
        with self._lock:
            key = (row["cluster"], row["app_key"], row["task_key"])
            known = self.task_rows.get(key)
            self.task_rows[key] = {**copy.deepcopy(row), "created_at": known["created_at"] if known else row["created_at"]}


class _MemoryTx:
    def __init__(self, store: MemoryStore) -> None:
        self.s = store

    def lock(self, key: str) -> None:  # the store-wide lock already serializes everything
        return None

    def insert_signal(self, event: Event, fingerprint: str, received_at: datetime) -> int | None:
        key = (event.source, event.source_id)
        if key in self.s.signals:
            return None
        row = {
            "id": max(self.s._signals_by_id, default=0) + 1,
            "incident_id": None,
            "fingerprint": fingerprint,
            "kind": event.kind,
            "observed_at": event.event_time,
            "received_at": received_at,
            "pod": event.pod,
        }
        self.s.signals[key] = row
        self.s._signals_by_id[row["id"]] = row
        return row["id"]

    def set_signal_incident(self, signal_id: int, incident_id: str) -> None:
        self.s._signals_by_id[signal_id]["incident_id"] = incident_id

    def latest_incident(self, fingerprint: str) -> Incident | None:
        rows = [i for i in self.s.incidents.values() if i.fingerprint == fingerprint]
        return copy.deepcopy(max(rows, key=lambda i: i.episode)) if rows else None

    def get_incident(self, incident_id: str) -> Incident | None:
        found = self.s.incidents.get(incident_id)
        return copy.deepcopy(found) if found else None

    def create_incident(self, inc: Incident) -> None:
        if any(i.fingerprint == inc.fingerprint and i.episode == inc.episode for i in self.s.incidents.values()):
            raise DuplicateEpisode(f"{inc.fingerprint}/{inc.episode}")
        inc.revision = 1
        self.s.incidents[inc.id] = copy.deepcopy(inc)

    def save_incident(self, inc: Incident) -> None:
        stored = self.s.incidents[inc.id]
        if stored.revision != inc.revision:
            raise ConcurrentUpdate(inc.id)
        inc.revision += 1
        self.s.incidents[inc.id] = copy.deepcopy(inc)

    def claim_due(self, now: datetime) -> Incident | None:
        due = [i for i in self.s.incidents.values() if i.next_evaluation_at and i.next_evaluation_at <= now]
        return copy.deepcopy(min(due, key=lambda i: i.next_evaluation_at)) if due else None

    def count_recent_episodes(self, fingerprint: str, since: datetime) -> int:
        return sum(1 for i in self.s.incidents.values() if i.fingerprint == fingerprint and i.first_seen >= since)

    def latest_analyzed(self, fingerprint: str, since: datetime) -> Incident | None:
        rows = [
            i
            for i in self.s.incidents.values()
            if i.fingerprint == fingerprint and i.findings and i.last_investigated_at and i.last_investigated_at >= since
        ]
        return copy.deepcopy(max(rows, key=lambda i: i.last_investigated_at)) if rows else None

    def add_event(self, incident_id: str, at: datetime, kind: str, actor: str, evidence: dict) -> None:
        self.s.events.append({"incident_id": incident_id, "at": at, "kind": kind, "actor": actor, "evidence": evidence})

    def enqueue_outbox(self, incident_id: str, action: str, key: str, payload: dict, state: str, now: datetime) -> bool:
        if key in self.s.outbox:
            return False
        self.s.outbox[key] = {
            "id": len(self.s.outbox) + 1,
            "idempotency_key": key,
            "incident_id": incident_id,
            "action": action,
            "payload": copy.deepcopy(payload),
            "state": state,
            "attempts": 0,
            "next_attempt_at": now,
            "last_error": None,
            "created_at": now,
        }
        return True

    def add_link(self, parent_id: str, child_id: str, relation: str) -> None:
        if (parent_id, child_id, relation) not in self.s.links:
            self.s.links.append((parent_id, child_id, relation))

    def parent_ids(self, child_id: str, relation: str) -> list[str]:
        return [p for p, c, r in self.s.links if c == child_id and r == relation]

    # ---- outbox delivery (leases, per-incident ordering)
    def claim_outbox(self, now: datetime, actions: tuple[str, ...], lease_seconds: int) -> dict | None:
        """Lease the oldest deliverable row; a row stays blocked while an earlier row of the same incident is undelivered."""
        open_rows = sorted(
            (r for r in self.s.outbox.values() if r["state"] in ("pending", "failed") and r["action"] in actions),
            key=lambda r: r["id"],
        )
        for row in open_rows:
            if row["next_attempt_at"] > now:
                continue
            if any(p["incident_id"] == row["incident_id"] and p["id"] < row["id"] for p in open_rows):
                continue
            row["attempts"] += 1
            row["next_attempt_at"] = now + timedelta(seconds=lease_seconds)
            return copy.deepcopy(row)
        return None

    def finish_outbox(self, row_id: int, state: str, next_attempt_at: datetime | None, error: str | None) -> None:
        for row in self.s.outbox.values():
            if row["id"] == row_id:
                row["state"] = state
                row["last_error"] = error
                if next_attempt_at is not None:
                    row["next_attempt_at"] = next_attempt_at
                return
        raise KeyError(row_id)

    def supersede_shadow_rows(self) -> int:
        rows = [r for r in self.s.outbox.values() if r["state"] == "shadow"]
        for row in rows:  # rename the key so the real (pending) decision can be enqueued under the original one
            del self.s.outbox[row["idempotency_key"]]
            row["state"] = "superseded"
            row["idempotency_key"] += ":shadow"
            self.s.outbox[row["idempotency_key"]] = row
        return len(rows)

    # ---- targeted incident updates that do not bump the revision (worker, reconciler, adoption)
    def patch_incident(self, incident_id: str, fields: dict) -> None:
        stored = self.s.incidents[incident_id]
        for name, value in fields.items():
            if name not in PATCHABLE_FIELDS:
                raise ValueError(f"field not patchable: {name}")
            setattr(stored, name, copy.deepcopy(value))

    def latest_by_legacy_key(self, key: str) -> Incident | None:
        rows = [i for i in self.s.incidents.values() if key in i.legacy_keys]
        return copy.deepcopy(max(rows, key=lambda i: i.last_seen)) if rows else None

    def open_incidents(self) -> list[Incident]:
        return [copy.deepcopy(i) for i in self.s.incidents.values() if i.state in ("CANDIDATE", "ACTIVE", "MITIGATING")]

    def get_meta(self, key: str) -> str | None:
        return self.s.meta.get(key)

    def set_meta(self, key: str, value: str) -> None:
        self.s.meta[key] = value
