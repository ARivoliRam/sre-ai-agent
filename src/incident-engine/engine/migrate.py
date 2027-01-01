"""Apply migrations/*.sql in order, once each, under an advisory lock so concurrent replicas start safely."""
from __future__ import annotations

import logging
from pathlib import Path

import psycopg

LOG = logging.getLogger("incident_engine")
_LOCK_ID = 727001


def migrate(conninfo: str, directory: str | Path) -> list[str]:
    applied: list[str] = []
    with psycopg.connect(conninfo, autocommit=True) as conn:
        conn.execute("SELECT pg_advisory_lock(%s)", (_LOCK_ID,))
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())")
            done = {row[0] for row in conn.execute("SELECT version FROM schema_migrations").fetchall()}
            for path in sorted(Path(directory).glob("*.sql")):
                if path.name in done:
                    continue
                with conn.transaction():
                    conn.execute(path.read_text(encoding="utf-8"))
                    conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.name,))
                applied.append(path.name)
                LOG.info("migration_applied %s", path.name)
        finally:
            conn.execute("SELECT pg_advisory_unlock(%s)", (_LOCK_ID,))
    return applied
