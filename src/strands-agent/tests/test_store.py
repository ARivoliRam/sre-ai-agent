import os
from datetime import datetime, timedelta, timezone

import pytest

from sre_agents.store import MAX_STORED_CHART_BYTES, MemoryStore, PostgresStore

URL = os.getenv("TEST_DATABASE_URL")


@pytest.fixture(params=["memory", "postgres"])
def store(request):
    if request.param == "memory":
        yield MemoryStore(max_query_rows=5)
        return
    if not URL:
        pytest.skip("TEST_DATABASE_URL not set")
    import psycopg

    with psycopg.connect(URL, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS strands_t CASCADE")
        conn.execute("CREATE SCHEMA strands_t")
    pg = PostgresStore(URL, max_size=3, max_query_rows=5, search_path="strands_t")
    yield pg
    pg.close()


def test_recent_turns_are_the_last_n_oldest_first_and_sessions_never_mix(store):
    for n in range(10):
        store.save_turn("a", "user" if n % 2 == 0 else "assistant", f"a{n}")
    store.save_turn("b", "user", "other session")
    assert [t["content"] for t in store.recent_turns("a", limit=3)] == ["a7", "a8", "a9"]
    assert [t["content"] for t in store.recent_turns("b")] == ["other session"]
    assert store.recent_turns("missing") == []
    assert [t["content"] for t in store.history("a", limit=4)] == ["a0", "a1", "a2", "a3"]
    assert store.recent_turns("b")[0]["created_at"].endswith("+00:00")


def test_charts_are_replayed_with_their_turn_and_capped_by_size(store):
    small, big = {"id": "c1", "x": "a"}, {"id": "c2", "x": "b" * (MAX_STORED_CHART_BYTES + 10)}
    store.save_turn("s", "assistant", "kept one <<<CHART:c1>>>", charts=[small, big])
    store.save_turn("s", "assistant", "plain")
    turns = store.history("s")
    assert turns[0]["charts"] == [small] and turns[1]["charts"] == []


def test_the_query_log_is_newest_first_keeps_its_api_keys_and_is_pruned(store):
    for n in range(8):
        store.record_query(
            {"endpoint": "ask", "user": f"u{n}@example.com", "session_id": "s", "question": f"q{n}", "model_id": "m", "input_tokens": n,
             "output_tokens": 1, "cost_usd": 0.5, "duration_ms": 10, "tools_used": "llm_only", "status": "success", "agents_used": "prime", "trace_id": "t"}
        )
    rows = store.recent_queries(limit=100)
    assert [r["question"] for r in rows] == ["q7", "q6", "q5", "q4", "q3", "q2"][: len(rows)] and 5 <= len(rows) <= 6
    assert set(rows[0]) == {
        "id", "created_at", "endpoint", "user", "session_id", "question", "model_id", "input_tokens", "output_tokens",
        "cost_usd", "duration_ms", "tools_used", "status", "agents_used", "trace_id",
    }
    assert rows[0]["user"] == "u7@example.com" and rows[0]["agents_used"] == "prime"


def test_a_remediation_proposal_is_only_reachable_with_its_one_time_token(store):
    assert store.remediation_get("INC-1") is None
    store.remediation_propose("INC-1", "kubectl set resources ...", "tok")
    assert store.remediation_get("INC-1")["remediation_status"] == "pending_approval"
    assert store.remediation_by_token("INC-1", "wrong") is None
    assert store.remediation_by_token("INC-2", "tok") is None
    assert store.remediation_by_token("INC-1", "tok")["remediation_action"] == "kubectl set resources ..."
    store.remediation_result("INC-1", "applied", "changed 128Mi -> 256Mi")
    view = store.remediation_get("INC-1")
    assert view["remediation_status"] == "applied" and view["remediation_result"].startswith("changed") and view["remediation_applied_at"]
    store.remediation_propose("INC-1", "again", "tok2")  # a later proposal starts over
    assert store.remediation_get("INC-1")["remediation_status"] == "pending_approval"
    assert store.remediation_by_token("INC-1", "tok") is None


def test_only_one_replica_claims_an_automatic_proposal_until_the_claim_goes_stale(store):
    assert store.remediation_claim("INC-1") is True
    assert store.remediation_claim("INC-1") is False
    store.remediation_release("INC-1")
    assert store.remediation_claim("INC-1") is True
    store.remediation_propose("INC-1", "fix", "tok")
    store.remediation_release("INC-1")  # a finished proposal is never released
    assert store.remediation_get("INC-1")["remediation_status"] == "pending_approval"
    assert store.remediation_claim("INC-1") is False
    assert store.remediation_claim("INC-2") is True
    assert store.remediation_claim("INC-2", stale_seconds=0) is True  # abandoned claims are taken over


def test_imported_remediation_history_never_overwrites_a_live_row(store):
    store.remediation_propose("LEG-1", "live", "tok")
    applied = datetime(2026, 8, 3, tzinfo=timezone.utc)
    rows = [
        {"incident_id": "LEG-1", "status": "applied", "action": "old", "result": "ok", "applied_at": applied},
        {"incident_id": "LEG-2", "status": "applied", "action": "kubectl ...", "result": "ok", "applied_at": applied},
    ]
    assert store.remediation_import(rows) == 1
    assert store.remediation_get("LEG-1")["remediation_action"] == "live"
    assert store.remediation_get("LEG-2")["remediation_status"] == "applied"
    assert store.remediation_import(rows) == 0


def test_explicit_timestamps_survive_so_old_history_can_be_imported_in_order(store):
    old = datetime.now(timezone.utc) - timedelta(days=30)
    store.save_turn("s", "user", "old question", created_at=old)
    assert store.history("s")[0]["created_at"] == old.isoformat()
