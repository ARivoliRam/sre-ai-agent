import os
from urllib.parse import urlparse

import psycopg
import pytest

from engine.provision import provision_schema_role

URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_DATABASE_URL not set")


def _as(user: str, password: str) -> str:
    parts = urlparse(URL)
    return f"postgresql://{user}:{password}@{parts.hostname}:{parts.port}{parts.path}"


def test_the_provisioned_role_owns_its_schema_and_sees_nothing_of_the_engine(pg_url):
    provision_schema_role(URL, "strands_test", "first-secret", "strands_test")
    provision_schema_role(URL, "strands_test", "second-secret", "strands_test")  # idempotent; rotates the password
    with pytest.raises(psycopg.OperationalError):
        psycopg.connect(_as("strands_test", "first-secret"), connect_timeout=3)
    with psycopg.connect(_as("strands_test", "second-secret"), autocommit=True) as conn:
        assert conn.execute("SHOW search_path").fetchone()[0] == "strands_test"
        conn.execute("CREATE TABLE IF NOT EXISTS probe (id int)")
        assert conn.execute("SELECT count(*) FROM probe").fetchone()[0] == 0
        assert conn.execute("SELECT schemaname FROM pg_tables WHERE tablename = 'probe'").fetchone()[0] == "strands_test"
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("SELECT count(*) FROM public.incident")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("CREATE TABLE public.sneaky (id int)")
