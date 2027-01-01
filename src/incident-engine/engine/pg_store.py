"""PostgreSQL store. One transaction per ingest / evaluation; per-fingerprint advisory locks serialize correlation."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Iterator

from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool

from .events import Event
from .model import INCIDENT_FIELDS, JSON_FIELDS, PATCHABLE_FIELDS, ConcurrentUpdate, DuplicateEpisode, Incident, RunbookConflict
from .states import UNHEALTHY_STATES

_UNHEALTHY = [s.value for s in UNHEALTHY_STATES]
_SETTABLE = [f for f in INCIDENT_FIELDS if f not in ("id", "revision")]


def _params(inc: Incident, columns: list[str]) -> list:
    return [Jsonb(getattr(inc, c)) if c in JSON_FIELDS else getattr(inc, c) for c in columns]


def _incident(row: dict) -> Incident:
    return Incident(**{name: row[name] for name in INCIDENT_FIELDS})


class PostgresStore:
    def __init__(self, conninfo: str, max_size: int = 5) -> None:
        self.pool = ConnectionPool(
            conninfo,
            min_size=1,
            max_size=max_size,
            kwargs={"row_factory": dict_row, "options": "-c timezone=UTC"},
            open=True,
        )

    def close(self) -> None:
        self.pool.close()

    @contextmanager
    def transaction(self) -> Iterator["_PgTx"]:
        with self.pool.connection() as conn:
            with conn.transaction():
                yield _PgTx(conn)

    def ping(self) -> bool:
        with self.pool.connection() as conn:
            return conn.execute("SELECT 1 AS ok").fetchone()["ok"] == 1

    # ---- read side used by the API and the reconciler
    def list_incidents(self, states: list[str] | None = None, limit: int = 100) -> list[Incident]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident WHERE (%s::text[] IS NULL OR state = ANY(%s)) ORDER BY last_seen DESC LIMIT %s",
                (states or None, states or None, limit),
            ).fetchall()
        return [_incident(r) for r in rows]

    def get_incident(self, incident_id: str) -> Incident | None:
        with self.pool.connection() as conn:
            row = conn.execute("SELECT * FROM incident WHERE id = %s", (incident_id,)).fetchone()
        return _incident(row) if row else None

    def incident_events(self, incident_id: str, limit: int = 200) -> list[dict]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT incident_id, at, kind, actor, evidence FROM (SELECT * FROM incident_event WHERE incident_id = %s "
                "ORDER BY id DESC LIMIT %s) t ORDER BY id",
                (incident_id, limit),
            ).fetchall()
        return list(rows)

    def list_outbox(self, state: str | None = None, limit: int = 200) -> list[dict]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM (SELECT * FROM outbox WHERE (%s::text IS NULL OR state = %s) ORDER BY id DESC LIMIT %s) t ORDER BY id",
                (state, state, limit),
            ).fetchall()
        return list(rows)

    def unhealthy_source_keys(self, source: str, cluster: str) -> list[tuple[str, str, str]]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT i.id, i.fingerprint, k.key FROM incident i, jsonb_each(i.active_sources) AS k(key, meta) "
                "WHERE i.cluster = %s AND i.state = ANY(%s) AND k.meta->>'source' = %s",
                (cluster, _UNHEALTHY, source),
            ).fetchall()
        return [(r["id"], r["fingerprint"], r["key"]) for r in rows]

    def workload_incidents(self, environment: str, cluster: str, namespace: str, workload: str) -> list[Incident]:
        """Every not-yet-closed incident of one workload, oldest first (correlation candidates)."""
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident WHERE environment = %s AND cluster = %s AND namespace = %s AND workload = %s "
                "AND state <> 'CLOSED' ORDER BY first_seen",
                (environment, cluster, namespace, workload),
            ).fetchall()
        return [_incident(r) for r in rows]

    def report(self) -> dict:
        with self.pool.connection() as conn:
            states = conn.execute("SELECT state, count(*) AS n FROM incident GROUP BY state").fetchall()
            actions = conn.execute("SELECT action, state, count(*) AS n FROM outbox GROUP BY action, state").fetchall()
        return {
            "incidents_by_state": {r["state"]: r["n"] for r in states},
            "outbox_by_action_state": {f"{r['action']}:{r['state']}": r["n"] for r in actions},
        }

    def purge_old_signals(self, before: datetime) -> int:
        with self.pool.connection() as conn:
            return conn.execute("DELETE FROM signal WHERE received_at < %s", (before,)).rowcount

    def list_ticketed(self, limit: int = 200) -> list[Incident]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident WHERE ado_id IS NOT NULL AND state <> 'CLOSED' ORDER BY last_seen DESC LIMIT %s", (limit,)
            ).fetchall()
        return [_incident(r) for r in rows]

    def list_code_changes(self, limit: int = 100) -> list[Incident]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident WHERE code_change->>'status' = 'pr_open' "
                "OR (code_change->>'status' = 'merged' AND state <> 'CLOSED') ORDER BY last_seen DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return [_incident(r) for r in rows]

    def list_pull_requests(self, limit: int = 20) -> list[Incident]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM incident WHERE code_change->>'pr_id' IS NOT NULL ORDER BY code_change->>'requested_at' DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return [_incident(r) for r in rows]

    def ticket_map(self, legacy_keys: list[str]) -> dict[str, dict]:
        """legacy_key -> ticket of the most recently seen incident that carries it."""
        if not legacy_keys:
            return {}
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT id, legacy_keys, ado_id, ado_url, ado_state, state, last_seen FROM incident "
                "WHERE ado_id IS NOT NULL AND legacy_keys ?| %s ORDER BY last_seen",
                (legacy_keys,),
            ).fetchall()
        wanted = set(legacy_keys)
        out: dict[str, dict] = {}
        for row in rows:  # ascending last_seen, so later rows overwrite earlier ones
            for key in wanted.intersection(row["legacy_keys"]):
                out[key] = {"incident_id": row["id"], "ado_id": row["ado_id"], "ado_url": row["ado_url"], "ado_state": row["ado_state"], "state": row["state"]}
        return out

    # ---- runbooks (the code analyser's rules)
    def list_runbooks(self) -> list[dict]:
        with self.pool.connection() as conn:
            return list(conn.execute("SELECT * FROM runbook ORDER BY name").fetchall())

    def get_runbook(self, name: str) -> dict | None:
        with self.pool.connection() as conn:
            return conn.execute("SELECT * FROM runbook WHERE name = %s", (name,)).fetchone()

    def save_runbook(self, spec: dict, actor: str, expected_version: int | None, at: datetime) -> dict:
        """Create (expected_version 0) or update; a stale expected_version raises RunbookConflict. Every save is logged."""
        name = spec["name"]
        with self.transaction() as tx:
            current = tx.c.execute("SELECT * FROM runbook WHERE name = %s FOR UPDATE", (name,)).fetchone()
            if current is None:
                if expected_version not in (None, 0):
                    raise RunbookConflict(f"runbook {name} does not exist")
                try:
                    with tx.c.transaction():  # savepoint: two creators racing must see a conflict, not a unique violation
                        row = tx.c.execute(
                            "INSERT INTO runbook (name, version, spec, created_by, created_at, updated_by, updated_at) "
                            "VALUES (%s, 1, %s, %s, %s, %s, %s) RETURNING *",
                            (name, Jsonb(spec), actor, at, actor, at),
                        ).fetchone()
                except Exception as exc:
                    if getattr(exc, "sqlstate", "") == "23505":
                        raise RunbookConflict(f"runbook {name} already exists") from exc
                    raise
                action = "create"
            else:
                if expected_version == 0:
                    raise RunbookConflict(f"runbook {name} already exists")
                if expected_version is not None and expected_version != current["version"]:
                    raise RunbookConflict(f"runbook {name} is at version {current['version']}, not {expected_version}")
                row = tx.c.execute(
                    "UPDATE runbook SET version = version + 1, spec = %s, updated_by = %s, updated_at = %s WHERE name = %s RETURNING *",
                    (Jsonb(spec), actor, at, name),
                ).fetchone()
                action = "update"
            tx.c.execute(
                "INSERT INTO runbook_history (name, version, action, spec, actor, at) VALUES (%s, %s, %s, %s, %s, %s)",
                (name, row["version"], action, Jsonb(spec), actor, at),
            )
            return row

    def delete_runbook(self, name: str, actor: str, at: datetime, expected_version: int | None = None) -> bool:
        with self.transaction() as tx:
            current = tx.c.execute("SELECT * FROM runbook WHERE name = %s FOR UPDATE", (name,)).fetchone()
            if current is None:
                return False
            if expected_version is not None and expected_version != current["version"]:
                raise RunbookConflict(f"runbook {name} is at version {current['version']}, not {expected_version}")
            tx.c.execute("DELETE FROM runbook WHERE name = %s", (name,))
            tx.c.execute(
                "INSERT INTO runbook_history (name, version, action, spec, actor, at) VALUES (%s, %s, 'delete', %s, %s, %s)",
                (name, current["version"], Jsonb(current["spec"]), actor, at),
            )
            return True

    def runbook_history(self, name: str, limit: int = 50) -> list[dict]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT name, version, action, spec, actor, at FROM runbook_history WHERE name = %s ORDER BY id DESC LIMIT %s", (name, limit)
            ).fetchall()
        return list(rows)

    # ---- exception runbooks: how often a rule ignored a signal
    def record_exception_hit(self, entry: str, rule: str, namespace: str, workload: str, sample: str, at: datetime) -> None:
        with self.pool.connection() as conn:
            conn.execute(
                "INSERT INTO exception_hit (entry, rule, namespace, workload, hits, first_seen, last_seen, sample) "
                "VALUES (%s, %s, %s, %s, 1, %s, %s, %s) ON CONFLICT (entry, rule, namespace, workload) DO UPDATE "
                "SET hits = exception_hit.hits + 1, last_seen = excluded.last_seen, sample = excluded.sample",
                (entry, rule, namespace, workload, at, at, sample),
            )

    def exception_hits(self) -> list[dict]:
        with self.pool.connection() as conn:
            return list(
                conn.execute(
                    "SELECT entry, rule, namespace, workload, hits, first_seen, last_seen, sample FROM exception_hit "
                    "ORDER BY entry, rule, namespace, workload"
                ).fetchall()
            )

    # ---- vulnerability register
    def family_incidents(self, family: str, limit: int = 5000) -> list[Incident]:
        with self.pool.connection() as conn:
            rows = conn.execute("SELECT * FROM incident WHERE failure_family = %s ORDER BY last_seen DESC LIMIT %s", (family, limit)).fetchall()
        return [_incident(r) for r in rows]

    def vuln_replace_image(self, cluster: str, image: dict, findings: list[dict], now: datetime) -> dict:
        """Make `findings` the whole set of one image; a finding that stays keeps its first_seen."""
        key = image["key"]
        with self.transaction() as tx:
            tx.c.execute(
                "INSERT INTO vuln_image (cluster, image_key, image_ref, image_class, workloads, severity_counts, scanned_at, seen_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (cluster, image_key) DO UPDATE SET image_ref = excluded.image_ref, "
                "image_class = excluded.image_class, workloads = excluded.workloads, severity_counts = excluded.severity_counts, "
                "scanned_at = excluded.scanned_at, seen_at = excluded.seen_at",
                (cluster, key, image["ref"], image["class"], Jsonb(image["workloads"]), Jsonb(image["counts"]), image.get("scanned_at"), now),
            )
            known = {
                (r["cve_id"], r["package"], r["installed_version"])
                for r in tx.c.execute(
                    "SELECT cve_id, package, installed_version FROM vuln_finding WHERE cluster = %s AND image_key = %s", (cluster, key)
                ).fetchall()
            }
            wanted = {(f["cve_id"], f["package"], f["installed"]) for f in findings}
            gone = known - wanted
            for cve_id, package, installed in gone:
                tx.c.execute(
                    "DELETE FROM vuln_finding WHERE cluster = %s AND image_key = %s AND cve_id = %s AND package = %s AND installed_version = %s",
                    (cluster, key, cve_id, package, installed),
                )
            for f in findings:
                tx.c.execute(
                    "INSERT INTO vuln_finding (cluster, image_key, cve_id, package, installed_version, fixed_version, severity, cvss, title, url, "
                    "package_class, ecosystem, first_seen, last_seen) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                    "ON CONFLICT (cluster, image_key, cve_id, package, installed_version) DO UPDATE SET fixed_version = excluded.fixed_version, "
                    "severity = excluded.severity, cvss = excluded.cvss, title = excluded.title, url = excluded.url, "
                    "package_class = excluded.package_class, ecosystem = excluded.ecosystem, last_seen = excluded.last_seen",
                    (cluster, key, f["cve_id"], f["package"], f["installed"], f["fixed"], f["severity"], f["cvss"], f["title"], f["url"], f.get("package_class", ""), f.get("ecosystem", ""), now, now),
                )
            return {"added": len(wanted - known), "removed": len(gone), "total": len(findings)}

    def vuln_delete_image(self, cluster: str, image_key: str) -> bool:
        with self.pool.connection() as conn:
            return conn.execute("DELETE FROM vuln_image WHERE cluster = %s AND image_key = %s", (cluster, image_key)).rowcount > 0

    def vuln_keep_images(self, cluster: str, keep: set[str]) -> int:
        """Drop every image of the cluster that is not in `keep` (it no longer runs); returns how many."""
        with self.pool.connection() as conn:
            return conn.execute("DELETE FROM vuln_image WHERE cluster = %s AND NOT (image_key = ANY(%s))", (cluster, sorted(keep))).rowcount

    def vuln_images(self, cluster: str) -> list[dict]:
        with self.pool.connection() as conn:
            return list(conn.execute("SELECT * FROM vuln_image WHERE cluster = %s ORDER BY image_key", (cluster,)).fetchall())

    def vuln_rows(self, cluster: str) -> list[dict]:
        """Every finding of the cluster with the image it was found in."""
        with self.pool.connection() as conn:
            return list(
                conn.execute(
                    "SELECT f.*, i.image_ref, i.image_class, i.workloads FROM vuln_finding f JOIN vuln_image i "
                    "ON i.cluster = f.cluster AND i.image_key = f.image_key WHERE f.cluster = %s "
                    "ORDER BY f.cve_id, f.image_key, f.package, f.installed_version",
                    (cluster,),
                ).fetchall()
            )

    # ---- fix requests (pull requests asked for one task of an application)
    _FIX_COLUMNS = (
        "id", "cluster", "app_key", "task_key", "image_key", "image_ref", "namespace", "workload", "incident_id", "ado_id", "status", "detail",
        "repository", "branch", "pr_id", "pr_url", "recipe", "requested_by", "source", "requested_at", "updated_at", "proposal", "evidence", "fix_round",
    )

    def fix_insert(self, row: dict) -> None:
        columns = self._FIX_COLUMNS
        with self.pool.connection() as conn:
            conn.execute(
                f"INSERT INTO vuln_fix_request ({', '.join(columns)}) VALUES ({', '.join(['%s'] * len(columns))})",
                [row.get(c) for c in columns],
            )

    def fix_update(self, fix_id: str, fields: dict, now: datetime) -> None:
        for name in fields:
            if name not in self._FIX_COLUMNS or name in ("id", "cluster"):
                raise ValueError(f"field not updatable: {name}")
        assignments = ", ".join([f"{name} = %s" for name in fields] + ["updated_at = %s"])
        with self.pool.connection() as conn:
            conn.execute(f"UPDATE vuln_fix_request SET {assignments} WHERE id = %s", [*fields.values(), now, fix_id])

    def fix_get(self, fix_id: str) -> dict | None:
        with self.pool.connection() as conn:
            return conn.execute("SELECT * FROM vuln_fix_request WHERE id = %s", (fix_id,)).fetchone()

    def fix_list(self, cluster: str, *, app_key: str | None = None, task_key: str | None = None, status: str | None = None, limit: int = 100) -> list[dict]:
        with self.pool.connection() as conn:
            return list(
                conn.execute(
                    "SELECT * FROM vuln_fix_request WHERE cluster = %s AND (%s::text IS NULL OR app_key = %s) AND (%s::text IS NULL OR task_key = %s) "
                    "AND (%s::text IS NULL OR status = %s) ORDER BY requested_at DESC LIMIT %s",
                    (cluster, app_key or None, app_key or None, task_key or None, task_key or None, status or None, status or None, limit),
                ).fetchall()
            )

    # ---- the Task work items of an application's ticket
    _TASK_COLUMNS = ("cluster", "app_key", "task_key", "incident_id", "ado_id", "ado_url", "title", "state", "digest", "created_at", "updated_at")

    def task_list(self, cluster: str, app_key: str | None = None) -> list[dict]:
        with self.pool.connection() as conn:
            return list(
                conn.execute(
                    "SELECT * FROM vuln_task WHERE cluster = %s AND (%s::text IS NULL OR app_key = %s) ORDER BY app_key, task_key",
                    (cluster, app_key, app_key),
                ).fetchall()
            )

    def task_save(self, row: dict) -> None:
        columns = self._TASK_COLUMNS
        updates = ", ".join(f"{c} = excluded.{c}" for c in columns if c not in ("cluster", "app_key", "task_key", "created_at"))
        with self.pool.connection() as conn:
            conn.execute(
                f"INSERT INTO vuln_task ({', '.join(columns)}) VALUES ({', '.join(['%s'] * len(columns))}) "
                f"ON CONFLICT (cluster, app_key, task_key) DO UPDATE SET {updates}",
                [row.get(c) for c in columns],
            )


class _PgTx:
    def __init__(self, conn) -> None:
        self.c = conn

    def lock(self, key: str) -> None:
        self.c.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (key,))

    def insert_signal(self, event: Event, fingerprint: str, received_at: datetime) -> int | None:
        row = self.c.execute(
            "INSERT INTO signal (source, source_id, fingerprint, kind, observed_at, received_at, pod, severity, payload) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT (source, source_id) DO NOTHING RETURNING id",
            (
                event.source,
                event.source_id,
                fingerprint,
                event.kind,
                event.event_time,
                received_at,
                event.pod,
                event.severity,
                Jsonb({"summary": event.summary, "source_key": event.source_key, "evidence_uri": event.evidence_uri}),
            ),
        ).fetchone()
        return row["id"] if row else None

    def set_signal_incident(self, signal_id: int, incident_id: str) -> None:
        self.c.execute("UPDATE signal SET incident_id = %s WHERE id = %s", (incident_id, signal_id))

    def latest_incident(self, fingerprint: str) -> Incident | None:
        row = self.c.execute(
            "SELECT * FROM incident WHERE fingerprint = %s ORDER BY episode DESC LIMIT 1 FOR UPDATE", (fingerprint,)
        ).fetchone()
        return _incident(row) if row else None

    def get_incident(self, incident_id: str) -> Incident | None:
        row = self.c.execute("SELECT * FROM incident WHERE id = %s", (incident_id,)).fetchone()
        return _incident(row) if row else None

    def create_incident(self, inc: Incident) -> None:
        inc.revision = 1
        columns = list(INCIDENT_FIELDS)
        try:
            with self.c.transaction():  # savepoint: a duplicate must not poison the outer transaction
                self.c.execute(
                    f"INSERT INTO incident ({', '.join(columns)}) VALUES ({', '.join(['%s'] * len(columns))})",
                    _params(inc, columns),
                )
        except Exception as exc:
            if getattr(exc, "sqlstate", "") == "23505":
                raise DuplicateEpisode(f"{inc.fingerprint}/{inc.episode}") from exc
            raise

    def save_incident(self, inc: Incident) -> None:
        assignments = ", ".join(f"{c} = %s" for c in _SETTABLE)
        cur = self.c.execute(
            f"UPDATE incident SET {assignments}, revision = revision + 1, updated_at = now() WHERE id = %s AND revision = %s",
            _params(inc, _SETTABLE) + [inc.id, inc.revision],
        )
        if cur.rowcount != 1:
            raise ConcurrentUpdate(inc.id)
        inc.revision += 1

    def claim_due(self, now: datetime) -> Incident | None:
        row = self.c.execute(
            "SELECT * FROM incident WHERE next_evaluation_at IS NOT NULL AND next_evaluation_at <= %s "
            "ORDER BY next_evaluation_at LIMIT 1 FOR UPDATE SKIP LOCKED",
            (now,),
        ).fetchone()
        return _incident(row) if row else None

    def count_recent_episodes(self, fingerprint: str, since: datetime) -> int:
        return self.c.execute(
            "SELECT count(*) AS n FROM incident WHERE fingerprint = %s AND first_seen >= %s", (fingerprint, since)
        ).fetchone()["n"]

    def latest_analyzed(self, fingerprint: str, since: datetime) -> Incident | None:
        row = self.c.execute(
            "SELECT * FROM incident WHERE fingerprint = %s AND last_investigated_at >= %s AND findings <> '{}'::jsonb "
            "ORDER BY last_investigated_at DESC LIMIT 1",
            (fingerprint, since),
        ).fetchone()
        return _incident(row) if row else None

    def add_event(self, incident_id: str, at: datetime, kind: str, actor: str, evidence: dict) -> None:
        self.c.execute(
            "INSERT INTO incident_event (incident_id, at, kind, actor, evidence) VALUES (%s, %s, %s, %s, %s)",
            (incident_id, at, kind, actor, Jsonb(evidence)),
        )

    def enqueue_outbox(self, incident_id: str, action: str, key: str, payload: dict, state: str, now: datetime) -> bool:
        row = self.c.execute(
            "INSERT INTO outbox (idempotency_key, incident_id, action, payload, state, next_attempt_at) "
            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (idempotency_key) DO NOTHING RETURNING id",
            (key, incident_id, action, Jsonb(payload), state, now),
        ).fetchone()
        return row is not None

    def add_link(self, parent_id: str, child_id: str, relation: str) -> None:
        self.c.execute(
            "INSERT INTO incident_link (parent_id, child_id, relation_type) VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
            (parent_id, child_id, relation),
        )

    def parent_ids(self, child_id: str, relation: str) -> list[str]:
        rows = self.c.execute(
            "SELECT parent_id FROM incident_link WHERE child_id = %s AND relation_type = %s", (child_id, relation)
        ).fetchall()
        return [r["parent_id"] for r in rows]

    # ---- outbox delivery (leases, per-incident ordering)
    def claim_outbox(self, now: datetime, actions: tuple[str, ...], lease_seconds: int) -> dict | None:
        """Lease the oldest deliverable row; a row stays blocked while an earlier row of the same incident is undelivered."""
        row = self.c.execute(
            "WITH picked AS ("
            "  SELECT o.id FROM outbox o"
            "  WHERE o.state IN ('pending', 'failed') AND o.next_attempt_at <= %(now)s AND o.action = ANY(%(actions)s)"
            "    AND NOT EXISTS (SELECT 1 FROM outbox p WHERE p.incident_id = o.incident_id AND p.id < o.id"
            "                    AND p.state IN ('pending', 'failed') AND p.action = ANY(%(actions)s))"
            "  ORDER BY o.id FOR UPDATE OF o SKIP LOCKED LIMIT 1) "
            "UPDATE outbox SET attempts = attempts + 1, next_attempt_at = %(lease)s, updated_at = now() "
            "FROM picked WHERE outbox.id = picked.id RETURNING outbox.*",
            {"now": now, "actions": list(actions), "lease": now + timedelta(seconds=lease_seconds)},
        ).fetchone()
        return dict(row) if row else None

    def finish_outbox(self, row_id: int, state: str, next_attempt_at: datetime | None, error: str | None) -> None:
        self.c.execute(
            "UPDATE outbox SET state = %s, last_error = %s, next_attempt_at = COALESCE(%s, next_attempt_at), updated_at = now() "
            "WHERE id = %s",
            (state, error, next_attempt_at, row_id),
        )

    def supersede_shadow_rows(self) -> int:
        # The key is renamed so the real (pending) decision can be enqueued under the original one.
        return self.c.execute(
            "UPDATE outbox SET state = 'superseded', idempotency_key = idempotency_key || ':shadow', updated_at = now() "
            "WHERE state = 'shadow'"
        ).rowcount

    # ---- targeted incident updates that do not bump the revision (worker, reconciler, adoption)
    def patch_incident(self, incident_id: str, fields: dict) -> None:
        for name in fields:
            if name not in PATCHABLE_FIELDS:
                raise ValueError(f"field not patchable: {name}")
        assignments = ", ".join(f"{name} = %s" for name in fields)
        params = [Jsonb(v) if k in JSON_FIELDS else v for k, v in fields.items()]
        self.c.execute(f"UPDATE incident SET {assignments}, updated_at = now() WHERE id = %s", params + [incident_id])

    def latest_by_legacy_key(self, key: str) -> Incident | None:
        row = self.c.execute(
            "SELECT * FROM incident WHERE legacy_keys @> %s ORDER BY last_seen DESC LIMIT 1 FOR UPDATE", (Jsonb([key]),)
        ).fetchone()
        return _incident(row) if row else None

    def open_incidents(self) -> list[Incident]:
        rows = self.c.execute("SELECT * FROM incident WHERE state IN ('CANDIDATE', 'ACTIVE', 'MITIGATING')").fetchall()
        return [_incident(r) for r in rows]

    def get_meta(self, key: str) -> str | None:
        row = self.c.execute("SELECT value FROM engine_meta WHERE key = %s", (key,)).fetchone()
        return row["value"] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self.c.execute(
            "INSERT INTO engine_meta (key, value) VALUES (%s, %s) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now()",
            (key, value),
        )
