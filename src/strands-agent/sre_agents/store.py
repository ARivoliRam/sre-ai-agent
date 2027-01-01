"""Durable state of strands-agent: chat history, the per-query audit log and remediation approvals.

PostgreSQL in the cluster (the engine's RDS instance, a private schema reached through the role's search_path);
an in-memory backend for tests and local runs. Incidents themselves live in the incident engine, not here.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timezone
from typing import Any

LOG = logging.getLogger("strands_store")

MAX_STORED_CHART_BYTES = 600_000
_MIGRATION_LOCK_ID = 727002

_MIGRATIONS = [
    (
        "001_init",
        """
        CREATE TABLE chat_turn (
            id bigserial PRIMARY KEY,
            session_id text NOT NULL,
            role text NOT NULL,
            content text NOT NULL,
            charts jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX chat_turn_session ON chat_turn (session_id, id);

        CREATE TABLE query_log (
            id bigserial PRIMARY KEY,
            created_at timestamptz NOT NULL DEFAULT now(),
            endpoint text NOT NULL,
            asked_by text,
            session_id text,
            question text,
            model_id text,
            input_tokens integer,
            output_tokens integer,
            cost_usd double precision,
            duration_ms integer,
            tools_used text,
            status text,
            agents_used text NOT NULL DEFAULT '',
            trace_id text NOT NULL DEFAULT ''
        );
        CREATE INDEX query_log_created ON query_log (created_at);

        CREATE TABLE remediation (
            incident_id text PRIMARY KEY,
            status text NOT NULL,
            action text NOT NULL DEFAULT '',
            token_hash text,
            result text NOT NULL DEFAULT '',
            applied_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        """,
    ),
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Any) -> str | None:
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)).isoformat()
    return value


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def trim_charts(charts: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
    """Keep as many charts as fit the per-turn size budget, in order."""
    if not charts:
        return None
    kept: list[dict[str, Any]] = []
    size = 0
    for chart in charts:
        size += len(json.dumps(chart, separators=(",", ":")))
        if size > MAX_STORED_CHART_BYTES:
            break
        kept.append(chart)
    return kept or None


def _remediation_view(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "remediation_status": row["status"],
        "remediation_action": row["action"] or "",
        "remediation_result": row["result"] or "",
        "remediation_applied_at": _iso(row["applied_at"]),
    }


class MemoryStore:
    """Same contract as PostgresStore, kept in process memory."""

    backend = "memory"

    def __init__(self, max_query_rows: int = 20000) -> None:
        self._lock = threading.RLock()
        self._turns: list[dict[str, Any]] = []
        self._queries: list[dict[str, Any]] = []
        self._remediation: dict[str, dict[str, Any]] = {}
        self._max_query_rows = max_query_rows

    def close(self) -> None:
        return None

    # ---- chat
    def save_turn(self, session_id: str, role: str, content: str, charts: list[dict[str, Any]] | None = None, created_at: datetime | None = None) -> None:
        with self._lock:
            self._turns.append(
                {"id": len(self._turns) + 1, "session_id": session_id, "role": role, "content": content, "charts": trim_charts(charts), "created_at": created_at or _now()}
            )

    def _ordered(self, session_id: str) -> list[dict[str, Any]]:
        return sorted((t for t in self._turns if t["session_id"] == session_id), key=lambda t: (t["created_at"], t["id"]))

    def recent_turns(self, session_id: str, limit: int = 8) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._ordered(session_id)[-limit:]
            return [{"id": t["id"], "role": t["role"], "content": t["content"], "created_at": _iso(t["created_at"])} for t in rows]

    def history(self, session_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._ordered(session_id)[:limit]
            return [{"role": t["role"], "content": t["content"], "created_at": _iso(t["created_at"]), "charts": t["charts"] or []} for t in rows]

    def import_turns(self, rows: list[dict[str, Any]]) -> int:
        """Add old turns that are not stored yet (same session, role, time and text); returns how many were added."""
        added = 0
        with self._lock:
            for r in rows:
                if any(t["session_id"] == r["session_id"] and t["role"] == r["role"] and t["created_at"] == r["created_at"] and t["content"] == r["content"] for t in self._turns):
                    continue
                self._turns.append({"id": len(self._turns) + 1, "charts": trim_charts(r.get("charts")), **{k: r[k] for k in ("session_id", "role", "content", "created_at")}})
                added += 1
        return added

    # ---- query log
    def record_query(self, row: dict[str, Any], created_at: datetime | None = None) -> None:
        with self._lock:
            self._queries.append({"id": len(self._queries) + 1, "created_at": created_at or _now(), **row})
            del self._queries[: max(0, len(self._queries) - self._max_query_rows)]

    def recent_queries(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return [{**q, "created_at": _iso(q["created_at"])} for q in reversed(self._queries[-limit:])]

    def import_queries(self, rows: list[dict[str, Any]]) -> int:
        """Add old audit rows that are not stored yet (same time, endpoint, session and question)."""
        added = 0
        with self._lock:
            for r in rows:
                if any(q["created_at"] == r["created_at"] and q["endpoint"] == r["endpoint"] and q.get("session_id") == r.get("session_id") and q.get("question") == r.get("question") for q in self._queries):
                    continue
                self._queries.append({"id": len(self._queries) + 1, **r})
                added += 1
            del self._queries[: max(0, len(self._queries) - self._max_query_rows)]
        return added

    # ---- remediation approvals
    def remediation_get(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            return _remediation_view(self._remediation.get(incident_id))

    def remediation_propose(self, incident_id: str, action: str, token: str) -> None:
        with self._lock:
            self._remediation[incident_id] = {"status": "pending_approval", "action": action, "token_hash": hash_token(token), "result": "", "applied_at": None, "updated_at": _now()}

    def remediation_by_token(self, incident_id: str, token: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._remediation.get(incident_id)
            return _remediation_view(row) if row and row["token_hash"] == hash_token(token) else None

    def remediation_result(self, incident_id: str, status: str, result: str) -> None:
        with self._lock:
            row = self._remediation.get(incident_id)
            if row:
                row.update(status=status, result=result[:4000], applied_at=_now() if status == "applied" else None, updated_at=_now())

    def remediation_claim(self, incident_id: str, stale_seconds: int = 900) -> bool:
        """Reserve the right to draft a proposal; a claim abandoned for `stale_seconds` can be taken over."""
        with self._lock:
            row = self._remediation.get(incident_id)
            if row is None:
                self._remediation[incident_id] = {"status": "proposing", "action": "", "token_hash": None, "result": "", "applied_at": None, "updated_at": _now()}
                return True
            if row["status"] == "proposing" and (_now() - row["updated_at"]).total_seconds() > stale_seconds:
                row["updated_at"] = _now()
                return True
            return False

    def remediation_release(self, incident_id: str) -> None:
        with self._lock:
            if (self._remediation.get(incident_id) or {}).get("status") == "proposing":
                del self._remediation[incident_id]

    def remediation_import(self, rows: list[dict[str, Any]]) -> int:
        added = 0
        with self._lock:
            for r in rows:
                if r["incident_id"] not in self._remediation:
                    self._remediation[r["incident_id"]] = {
                        "status": r["status"], "action": r.get("action") or "", "token_hash": None, "result": r.get("result") or "",
                        "applied_at": r.get("applied_at"), "updated_at": _now(),
                    }
                    added += 1
        return added


class PostgresStore:
    backend = "postgres"

    def __init__(self, conninfo: str, max_size: int = 5, max_query_rows: int = 20000, search_path: str | None = None) -> None:
        from psycopg.rows import dict_row
        from psycopg_pool import ConnectionPool

        self._max_query_rows = max_query_rows
        self._options = "-c timezone=UTC" + (f" -c search_path={search_path}" if search_path else "")
        self.pool = ConnectionPool(conninfo, min_size=1, max_size=max_size, kwargs={"row_factory": dict_row, "options": self._options}, open=True)
        self._migrate(conninfo)

    def close(self) -> None:
        self.pool.close()

    def _migrate(self, conninfo: str) -> None:
        import psycopg

        with psycopg.connect(conninfo, options=self._options, autocommit=True) as conn:
            conn.execute("SELECT pg_advisory_lock(%s)", (_MIGRATION_LOCK_ID,))
            try:
                conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
                done = {row[0] for row in conn.execute("SELECT version FROM schema_migrations").fetchall()}
                for version, ddl in _MIGRATIONS:
                    if version in done:
                        continue
                    with conn.transaction():
                        conn.execute(ddl)
                        conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (version,))
                    LOG.info("migration_applied %s", version)
            finally:
                conn.execute("SELECT pg_advisory_unlock(%s)", (_MIGRATION_LOCK_ID,))

    # ---- chat
    def save_turn(self, session_id: str, role: str, content: str, charts: list[dict[str, Any]] | None = None, created_at: datetime | None = None) -> None:
        from psycopg.types.json import Jsonb

        kept = trim_charts(charts)
        with self.pool.connection() as conn:
            conn.execute(
                "INSERT INTO chat_turn (session_id, role, content, charts, created_at) VALUES (%s, %s, %s, %s, COALESCE(%s, now()))",
                (session_id, role, content, Jsonb(kept) if kept else None, created_at),
            )

    def recent_turns(self, session_id: str, limit: int = 8) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            rows = conn.execute("SELECT id, role, content, created_at FROM chat_turn WHERE session_id = %s ORDER BY created_at DESC, id DESC LIMIT %s", (session_id, limit)).fetchall()
        return [{"id": r["id"], "role": r["role"], "content": r["content"], "created_at": _iso(r["created_at"])} for r in reversed(rows)]

    def history(self, session_id: str, limit: int = 200) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            rows = conn.execute("SELECT role, content, created_at, charts FROM chat_turn WHERE session_id = %s ORDER BY created_at, id LIMIT %s", (session_id, limit)).fetchall()
        return [
            {"role": r["role"], "content": r["content"], "created_at": _iso(r["created_at"]), "charts": r["charts"] if isinstance(r["charts"], list) else []}
            for r in rows
        ]

    def import_turns(self, rows: list[dict[str, Any]]) -> int:
        """Add old turns that are not stored yet (same session, role, time and text); returns how many were added."""
        from psycopg.types.json import Jsonb

        added = 0
        with self.pool.connection() as conn:
            for r in rows:
                charts = trim_charts(r.get("charts"))
                added += conn.execute(
                    "INSERT INTO chat_turn (session_id, role, content, charts, created_at) SELECT %s, %s, %s, %s, %s WHERE NOT EXISTS "
                    "(SELECT 1 FROM chat_turn WHERE session_id = %s AND role = %s AND created_at = %s AND content = %s)",
                    (r["session_id"], r["role"], r["content"], Jsonb(charts) if charts else None, r["created_at"], r["session_id"], r["role"], r["created_at"], r["content"]),
                ).rowcount
        return added

    # ---- query log
    def record_query(self, row: dict[str, Any], created_at: datetime | None = None) -> None:
        with self.pool.connection() as conn:
            conn.execute(
                "INSERT INTO query_log (created_at, endpoint, asked_by, session_id, question, model_id, input_tokens, output_tokens, cost_usd, "
                "duration_ms, tools_used, status, agents_used, trace_id) VALUES (COALESCE(%s, now()), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (
                    created_at, row["endpoint"], row.get("user"), row.get("session_id"), row.get("question"), row.get("model_id"),
                    row.get("input_tokens"), row.get("output_tokens"), row.get("cost_usd"), row.get("duration_ms"), row.get("tools_used"),
                    row.get("status"), row.get("agents_used") or "", row.get("trace_id") or "",
                ),
            )
            conn.execute("DELETE FROM query_log WHERE id <= (SELECT max(id) FROM query_log) - %s", (self._max_query_rows,))

    def recent_queries(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.pool.connection() as conn:
            rows = conn.execute(
                "SELECT id, created_at, endpoint, asked_by AS \"user\", session_id, question, model_id, input_tokens, output_tokens, cost_usd, "
                "duration_ms, tools_used, status, agents_used, trace_id FROM query_log ORDER BY id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        return [{**r, "created_at": _iso(r["created_at"])} for r in rows]

    def import_queries(self, rows: list[dict[str, Any]]) -> int:
        """Add old audit rows that are not stored yet (same time, endpoint, session and question)."""
        added = 0
        with self.pool.connection() as conn:
            for r in rows:
                added += conn.execute(
                    "INSERT INTO query_log (created_at, endpoint, asked_by, session_id, question, model_id, input_tokens, output_tokens, cost_usd, duration_ms, "
                    "tools_used, status, agents_used, trace_id) SELECT %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s WHERE NOT EXISTS "
                    "(SELECT 1 FROM query_log WHERE created_at = %s AND endpoint = %s AND session_id IS NOT DISTINCT FROM %s AND question IS NOT DISTINCT FROM %s)",
                    (
                        r["created_at"], r["endpoint"], r.get("user"), r.get("session_id"), r.get("question"), r.get("model_id"), r.get("input_tokens"),
                        r.get("output_tokens"), r.get("cost_usd"), r.get("duration_ms"), r.get("tools_used"), r.get("status"), r.get("agents_used") or "",
                        r.get("trace_id") or "", r["created_at"], r["endpoint"], r.get("session_id"), r.get("question"),
                    ),
                ).rowcount
        return added

    # ---- remediation approvals
    def remediation_get(self, incident_id: str) -> dict[str, Any] | None:
        with self.pool.connection() as conn:
            return _remediation_view(conn.execute("SELECT status, action, result, applied_at FROM remediation WHERE incident_id = %s", (incident_id,)).fetchone())

    def remediation_propose(self, incident_id: str, action: str, token: str) -> None:
        with self.pool.connection() as conn:
            conn.execute(
                "INSERT INTO remediation (incident_id, status, action, token_hash) VALUES (%s, 'pending_approval', %s, %s) "
                "ON CONFLICT (incident_id) DO UPDATE SET status = 'pending_approval', action = EXCLUDED.action, token_hash = EXCLUDED.token_hash, "
                "result = '', applied_at = NULL, updated_at = now()",
                (incident_id, action, hash_token(token)),
            )

    def remediation_by_token(self, incident_id: str, token: str) -> dict[str, Any] | None:
        with self.pool.connection() as conn:
            return _remediation_view(
                conn.execute("SELECT status, action, result, applied_at FROM remediation WHERE incident_id = %s AND token_hash = %s", (incident_id, hash_token(token))).fetchone()
            )

    def remediation_result(self, incident_id: str, status: str, result: str) -> None:
        with self.pool.connection() as conn:
            conn.execute(
                "UPDATE remediation SET status = %s, result = %s, applied_at = CASE WHEN %s = 'applied' THEN now() ELSE NULL END, updated_at = now() WHERE incident_id = %s",
                (status, result[:4000], status, incident_id),
            )

    def remediation_claim(self, incident_id: str, stale_seconds: int = 900) -> bool:
        with self.pool.connection() as conn:
            row = conn.execute(
                "INSERT INTO remediation (incident_id, status) VALUES (%s, 'proposing') ON CONFLICT (incident_id) DO UPDATE SET updated_at = now() "
                "WHERE remediation.status = 'proposing' AND remediation.updated_at < now() - make_interval(secs => %s) RETURNING incident_id",
                (incident_id, stale_seconds),
            ).fetchone()
        return row is not None

    def remediation_release(self, incident_id: str) -> None:
        with self.pool.connection() as conn:
            conn.execute("DELETE FROM remediation WHERE incident_id = %s AND status = 'proposing'", (incident_id,))

    def remediation_import(self, rows: list[dict[str, Any]]) -> int:
        added = 0
        with self.pool.connection() as conn:
            for r in rows:
                added += conn.execute(
                    "INSERT INTO remediation (incident_id, status, action, result, applied_at) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (incident_id) DO NOTHING",
                    (r["incident_id"], r["status"], r.get("action") or "", r.get("result") or "", r.get("applied_at")),
                ).rowcount
        return added


def build_store() -> MemoryStore | PostgresStore:
    """PostgreSQL when DB_HOST is set (always, in the cluster); otherwise an in-memory store that forgets on restart."""
    env = os.environ
    max_rows = int(env.get("QUERY_LOG_MAX_ROWS", "20000"))
    if not env.get("DB_HOST"):
        LOG.warning("DB_HOST not set: chat history, query log and approvals are kept in memory only")
        return MemoryStore(max_query_rows=max_rows)
    from psycopg.conninfo import make_conninfo

    conninfo = make_conninfo(
        host=env["DB_HOST"],
        port=env.get("DB_PORT", "5432"),
        dbname=env.get("DB_NAME", "incidents"),
        user=env["DB_USER"],
        password=env["DB_PASSWORD"],
        sslmode=env.get("DB_SSLMODE", "require"),
        connect_timeout="10",
    )
    return PostgresStore(conninfo, max_size=int(env.get("PG_POOL_MAX", "5")), max_query_rows=max_rows)
