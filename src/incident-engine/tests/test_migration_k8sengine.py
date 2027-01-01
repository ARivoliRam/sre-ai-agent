from datetime import datetime, timezone

import pytest
from conftest import ROOT
from psycopg.types.json import Jsonb

AT = datetime(2026, 11, 6, 9, 0, tzinfo=timezone.utc)
SQL = (ROOT / "migrations" / "007_k8sengine_source.sql").read_text()


def test_stored_sources_follow_the_detector_rename(pg_url):
    if not pg_url:
        pytest.skip("TEST_DATABASE_URL not set")
    import psycopg

    held = {
        "key-1": {"at": AT.isoformat(), "source": "kagent", "nodes": ["node-a"]},
        "key-2": {"at": AT.isoformat(), "source": "alertmanager"},
    }
    with psycopg.connect(pg_url, autocommit=True) as conn:
        conn.execute("DELETE FROM incident WHERE id = 'inc-rename'")
        conn.execute(
            "INSERT INTO incident (id, fingerprint, episode, state, source_severity, sev, cluster, failure_family, first_seen, last_seen,"
            " active_sources) VALUES ('inc-rename', 'fp-rename', 1, 'ACTIVE', 'warning', 'SEV3', 'eks-demo', 'oom', %s, %s, %s)",
            (AT, AT, Jsonb(held)),
        )
        conn.execute(
            "INSERT INTO signal (source, source_id, incident_id, fingerprint, kind, observed_at)"
            " VALUES ('kagent', 'sig-rename', 'inc-rename', 'fp-rename', 'unhealthy', %s)",
            (AT,),
        )
        try:
            for _ in range(2):  # a second run changes nothing
                conn.execute(SQL)
                sources = conn.execute("SELECT active_sources FROM incident WHERE id = 'inc-rename'").fetchone()[0]
                assert sources["key-1"] == {"at": AT.isoformat(), "source": "k8sengine", "nodes": ["node-a"]}
                assert sources["key-2"]["source"] == "alertmanager"
                assert conn.execute("SELECT source FROM signal WHERE source_id = 'sig-rename'").fetchone()[0] == "k8sengine"
        finally:
            conn.execute("DELETE FROM incident WHERE id = 'inc-rename'")
