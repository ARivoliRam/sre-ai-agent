import itertools
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from engine.core import Engine  # noqa: E402
from engine.events import Event  # noqa: E402
from engine.policy import Policy  # noqa: E402
from engine.store import MemoryStore  # noqa: E402

T0 = datetime(2026, 10, 21, 9, 0, 0, tzinfo=timezone.utc)


class FakeClock:
    def __init__(self, start: datetime = T0):
        self.now = start

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> datetime:
        self.now += timedelta(seconds=seconds)
        return self.now


_counter = itertools.count(1)


def make_event(clock: FakeClock, **overrides) -> Event:
    base = dict(
        source="k8sengine",
        source_id=f"sig-{next(_counter)}",
        source_key="k8sengine-key-1",
        kind="unhealthy",
        event_time=clock(),
        cluster="eks-demo",
        environment="staging",
        namespace="payments",
        workload="payments-api",
        pod="payments-api-6d4f8b7c9d-abcde",
        failure_family="oom",
        severity="warning",
        summary="Pod payments/payments-api is failing",
    )
    base.update(overrides)
    return Event(**base)


@pytest.fixture(scope="session")
def pg_url():
    url = os.getenv("TEST_DATABASE_URL")
    if url:
        from engine.migrate import migrate

        migrate(url, ROOT / "migrations")
    return url


@pytest.fixture(params=["memory", "postgres"])
def store(request, pg_url):
    if request.param == "memory":
        yield MemoryStore()
        return
    if not pg_url:
        pytest.skip("TEST_DATABASE_URL not set")
    from engine.pg_store import PostgresStore

    pg = PostgresStore(pg_url, max_size=4)
    with pg.pool.connection() as conn:
        conn.execute("TRUNCATE incident, signal, incident_event, outbox, incident_link, engine_meta, runbook, runbook_history, vuln_image, vuln_finding, vuln_fix_request, vuln_task CASCADE")
    yield pg
    pg.close()


@pytest.fixture
def policy():
    return Policy.load(str(ROOT / "policy" / "default.yaml"))


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def engine(store, policy, clock):
    return Engine(store, policy, mode="shadow", clock=clock)


@pytest.fixture
def active_engine(store, policy, clock):
    return Engine(store, policy, mode="active", clock=clock)
