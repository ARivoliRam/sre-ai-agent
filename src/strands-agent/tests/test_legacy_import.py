import json
import sqlite3

import pytest

from sre_agents import legacy_import
from sre_agents.store import MemoryStore


@pytest.fixture
def legacy_db(tmp_path):
    path = tmp_path / "strands_memory.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        """
        CREATE TABLE conversation_memory (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, role TEXT NOT NULL,
            content TEXT NOT NULL, created_at TIMESTAMP NOT NULL, charts TEXT, embedding TEXT);
        CREATE TABLE query_log (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TIMESTAMP NOT NULL, endpoint TEXT NOT NULL, user TEXT,
            session_id TEXT, question TEXT, model_id TEXT, input_tokens INTEGER, output_tokens INTEGER, cost_usd REAL, duration_ms INTEGER,
            tools_used TEXT, status TEXT, agents_used TEXT DEFAULT '', trace_id TEXT DEFAULT '');
        CREATE TABLE incident_memory (incident_key TEXT PRIMARY KEY, incident_id TEXT, cluster TEXT, namespace TEXT, workload TEXT, summary TEXT,
            first_seen TIMESTAMP, last_seen TIMESTAMP, occurrence_count INTEGER, last_severity TEXT, action_taken TEXT, last_ticket_number TEXT,
            last_ticket_url TEXT, resolved BOOLEAN DEFAULT 0, resolved_at TIMESTAMP, resolution_reason TEXT, last_review_note TEXT,
            last_review_fixes TEXT, last_root_causes TEXT, remediation_status TEXT, remediation_action TEXT, remediation_result TEXT,
            remediation_applied_at TIMESTAMP);
        """
    )
    conn.execute("INSERT INTO conversation_memory (session_id, role, content, created_at, charts) VALUES ('s1', 'user', 'hello', '2026-08-03T10:38:41.770300+00:00', NULL)")
    conn.execute("INSERT INTO conversation_memory (session_id, role, content, created_at, charts) VALUES ('s1', 'assistant', 'hi <<<CHART:c1>>>', '2026-08-03T10:38:50', ?)", (json.dumps([{"id": "c1"}]),))
    conn.execute("INSERT INTO conversation_memory (session_id, role, content, created_at) VALUES ('s1', 'user', 'bad time', 'not a date')")
    conn.execute(
        "INSERT INTO query_log (created_at, endpoint, user, session_id, question, model_id, input_tokens, output_tokens, cost_usd, duration_ms, tools_used, status) "
        "VALUES ('2026-08-05T10:50:11+00:00', 'ask', 'a@example.com', 's1', 'q', 'm', 10, 5, 0.01, 1200, 'llm_only', 'success')"
    )
    conn.execute(
        "INSERT INTO incident_memory VALUES ('k-closed', 'k8s-1', 'eks-demo', 'oom-test', 'api', 'OOM', '2026-08-01T10:00:00+00:00', '2026-08-01T12:00:00+00:00', 14, 'critical', 'resolve', "
        "'43958', 'https://ado/43958', 1, '2026-08-01T12:30:00+00:00', 'Issue fixed by itself', 'note', ?, ?, 'applied', 'kubectl set resources ...', 'ok', '2026-08-01T12:10:00+00:00')",
        (json.dumps(["kubectl set resources deploy/api"]), json.dumps(["limit too low"])),
    )
    conn.execute(
        "INSERT INTO incident_memory VALUES ('k-open', 'k8s-2', 'eks-demo', 'oom-test', 'web', 'still failing', '2026-10-21T10:00:00+00:00', '2026-10-22T09:00:00+00:00', 3, 'warning', 'update', "
        "NULL, NULL, 0, NULL, '', '', '[]', '[]', 'pending_approval', 'kubectl ...', '', NULL)"
    )
    conn.commit()
    conn.close()
    return path


def test_the_old_database_is_read_without_the_unusable_rows(legacy_db):
    conn = sqlite3.connect(legacy_db)
    turns = legacy_import.read_turns(conn)
    assert [t["content"] for t in turns] == ["hello", "hi <<<CHART:c1>>>"] and turns[1]["charts"] == [{"id": "c1"}]
    assert turns[0]["created_at"].tzinfo is not None and turns[1]["created_at"].tzinfo is not None
    [incident] = legacy_import.read_closed_incidents(conn, "staging")
    assert (incident["key"], incident["ado_id"], incident["root_causes"], incident["recommendations"]) == (
        "k-closed", "43958", ["limit too low"], ["kubectl set resources deploy/api"],
    )
    remediations = legacy_import.read_remediations(conn, {"k-closed", "k-open"})
    assert [(r["incident_id"], r["status"]) for r in remediations] == [("LEG-k-closed", "applied")]  # a pending approval's link is dead after the move


def test_the_import_is_idempotent_and_hands_closed_incidents_to_the_engine(legacy_db):
    store, delivered = MemoryStore(), []
    conn = sqlite3.connect(legacy_db)
    first = legacy_import.run_import(conn, store, lambda items: delivered.append(items) or {"imported": len(items)}, "staging")
    assert (first["chat_turns"], first["queries"], first["remediations"], first["engine"]) == (2, 1, 1, {"imported": 1})
    assert delivered[0][0]["environment"] == "staging"
    again = legacy_import.run_import(conn, store, lambda items: {"imported": 0}, "staging")
    assert (again["chat_turns"], again["queries"], again["remediations"]) == (0, 0, 0)
    assert [t["content"] for t in store.history("s1")] == ["hello", "hi <<<CHART:c1>>>"] and store.history("s1")[1]["charts"] == [{"id": "c1"}]
    assert store.recent_queries()[0]["user"] == "a@example.com"
    assert store.remediation_get("LEG-k-closed")["remediation_status"] == "applied"


def test_dry_run_reports_counts_and_changes_nothing(legacy_db, capsys):
    assert legacy_import.main([str(legacy_db), "--dry-run"]) == 0
    assert json.loads(capsys.readouterr().out)["found"] == {"chat_turns": 2, "queries": 1, "closed_incidents": 1, "remediations": 1}


def test_an_in_memory_store_is_refused(legacy_db, monkeypatch, capsys):
    monkeypatch.delenv("DB_HOST", raising=False)
    assert legacy_import.main([str(legacy_db)]) == 2
    assert "refusing" in capsys.readouterr().err
