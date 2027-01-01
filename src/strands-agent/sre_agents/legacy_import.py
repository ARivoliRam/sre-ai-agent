"""One-off move of the retired strands-agent SQLite database into PostgreSQL and the incident engine.

Run inside the strands-agent pod while the old PVC is still mounted:

    python -m sre_agents.legacy_import /data/strands_memory.db [--dry-run] [--environment staging]

Chat turns, the query log and remediation history go to this service's store; closed incidents go to the engine as
CLOSED history (POST /v1/admin/import-legacy). Open incidents are not copied: k8sengine re-reports live ones to the engine.
Re-running is safe: everything is matched on its natural key and skipped when already present.
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import urllib.request
from datetime import datetime, timezone
from typing import Any

BATCH = 100


def _time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _json_list(value: Any) -> list[str]:
    try:
        parsed = json.loads(value) if isinstance(value, str) and value else []
    except ValueError:
        return []
    return [str(item) for item in parsed if str(item).strip()] if isinstance(parsed, list) else []


def _rows(conn: sqlite3.Connection, query: str) -> list[dict[str, Any]]:
    conn.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in conn.execute(query).fetchall()]
    except sqlite3.OperationalError:  # table missing in a very old database
        return []


def read_turns(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    turns = []
    for row in _rows(conn, "SELECT session_id, role, content, created_at, charts FROM conversation_memory ORDER BY id"):
        created = _time(row["created_at"])
        if created is None:
            continue
        try:
            charts = json.loads(row["charts"]) if row.get("charts") else None
        except ValueError:
            charts = None
        turns.append({"session_id": row["session_id"], "role": row["role"], "content": row["content"], "created_at": created, "charts": charts if isinstance(charts, list) else None})
    return turns


def read_queries(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    queries = []
    for row in _rows(conn, "SELECT * FROM query_log ORDER BY id"):
        created = _time(row["created_at"])
        if created is None:
            continue
        queries.append({**{k: row.get(k) for k in ("endpoint", "user", "session_id", "question", "model_id", "input_tokens", "output_tokens", "cost_usd", "duration_ms", "tools_used", "status")},
                        "agents_used": row.get("agents_used") or "", "trace_id": row.get("trace_id") or "", "created_at": created})
    return queries


def read_closed_incidents(conn: sqlite3.Connection, environment: str) -> list[dict[str, Any]]:
    items = []
    for row in _rows(conn, "SELECT * FROM incident_memory WHERE resolved = 1"):
        items.append(
            {
                "key": row["incident_key"], "incident_id": row.get("incident_id") or "", "cluster": row.get("cluster") or "", "environment": environment,
                "namespace": row.get("namespace") or "", "workload": row.get("workload") or "", "summary": row.get("summary") or "",
                "severity": row.get("last_severity") or "warning", "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen"),
                "resolved_at": row.get("resolved_at"), "occurrence_count": row.get("occurrence_count") or 0,
                "ado_id": row.get("last_ticket_number") or "", "ado_url": row.get("last_ticket_url") or "",
                "root_causes": _json_list(row.get("last_root_causes")), "recommendations": _json_list(row.get("last_review_fixes")),
                "resolution_reason": row.get("resolution_reason") or "", "review_note": row.get("last_review_note") or "", "action_taken": row.get("action_taken") or "",
            }
        )
    return items


def read_remediations(conn: sqlite3.Connection, closed_keys: set[str]) -> list[dict[str, Any]]:
    rows = []
    for row in _rows(conn, "SELECT incident_key, remediation_status, remediation_action, remediation_result, remediation_applied_at FROM incident_memory WHERE remediation_status IS NOT NULL AND remediation_status != ''"):
        if row["incident_key"] in closed_keys and row["remediation_status"] != "pending_approval":
            rows.append({"incident_id": f"LEG-{row['incident_key']}", "status": row["remediation_status"], "action": row["remediation_action"] or "", "result": row["remediation_result"] or "", "applied_at": _time(row["remediation_applied_at"])})
    return rows


def post_engine(base_url: str, items: list[dict[str, Any]]) -> dict[str, int]:
    totals = {"imported": 0, "already_imported": 0, "skipped": 0}
    for start in range(0, len(items), BATCH):
        request = urllib.request.Request(
            f"{base_url}/v1/admin/import-legacy",
            data=json.dumps({"incidents": items[start : start + BATCH]}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=60) as response:
            for key, value in json.load(response).items():
                totals[key] = totals.get(key, 0) + value
    return totals


def run_import(conn: sqlite3.Connection, store: Any, post_incidents: Any, environment: str) -> dict[str, Any]:
    """Copy everything worth keeping; `post_incidents(items)` delivers closed incidents to the engine."""
    incidents = read_closed_incidents(conn, environment)
    return {
        "chat_turns": store.import_turns(read_turns(conn)),
        "queries": store.import_queries(read_queries(conn)),
        "remediations": store.remediation_import(read_remediations(conn, {i["key"] for i in incidents})),
        "engine": post_incidents(incidents) if incidents else {},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("sqlite_path")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--environment", default=os.getenv("UI_ENVIRONMENT_NAME", "").lower())
    args = parser.parse_args(argv)

    conn = sqlite3.connect(f"file:{args.sqlite_path}?mode=ro", uri=True)
    turns, queries = read_turns(conn), read_queries(conn)
    incidents = read_closed_incidents(conn, args.environment)
    remediations = read_remediations(conn, {i["key"] for i in incidents})
    print(json.dumps({"found": {"chat_turns": len(turns), "queries": len(queries), "closed_incidents": len(incidents), "remediations": len(remediations)}}))
    if args.dry_run:
        return 0

    from sre_agents.store import build_store

    store = build_store()
    if store.backend != "postgres":
        print("DB_HOST is not set: refusing to import into an in-memory store", file=sys.stderr)
        return 2
    engine_url = os.getenv("INCIDENT_ENGINE_URL", "").rstrip("/")
    if incidents and not engine_url:
        print("INCIDENT_ENGINE_URL is not set: closed incidents cannot be imported", file=sys.stderr)
        return 2
    result = run_import(conn, store, lambda items: post_engine(engine_url, items), args.environment)
    store.close()
    print(json.dumps({"added": result}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
