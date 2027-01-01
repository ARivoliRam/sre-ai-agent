"""Idempotent provisioning of a second database role and schema on the engine's PostgreSQL instance (used by strands-agent)."""
from __future__ import annotations

import logging

import psycopg
from psycopg import sql

LOG = logging.getLogger("incident_engine")


def provision_schema_role(conninfo: str, user: str, password: str, schema: str) -> None:
    """Create or refresh `user`, give it a private `schema` and make that its default search_path.

    The role owns nothing outside its schema and is granted nothing on the engine's tables, so a compromised
    strands-agent can read and change its own tables only.
    """
    with psycopg.connect(conninfo, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (user,)).fetchone() is not None
        verb = sql.SQL("ALTER") if exists else sql.SQL("CREATE")
        conn.execute(sql.SQL("{} ROLE {} WITH LOGIN PASSWORD {}").format(verb, sql.Identifier(user), sql.Literal(password)))
        conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(schema)))
        conn.execute(sql.SQL("GRANT USAGE, CREATE ON SCHEMA {} TO {}").format(sql.Identifier(schema), sql.Identifier(user)))
        conn.execute(sql.SQL("ALTER ROLE {} SET search_path = {}").format(sql.Identifier(user), sql.Identifier(schema)))
    LOG.info("schema_role_provisioned user=%s schema=%s", user, schema)
