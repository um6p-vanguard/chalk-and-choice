"""Optional second connection: only a disposable loopback service database.

The normal suite uses its own PostgreSQL test database. This additional check
proves the initializer's actual API role cannot perform schema administration.
"""
import os
from urllib.parse import urlsplit

import psycopg
import pytest


@pytest.mark.skipif(not os.environ.get("COMPUTORIUM_RUNTIME_TEST_DATABASE_URL"), reason="Supply the isolated runtime-role validation database URL")
def test_real_runtime_role_has_dml_without_cluster_or_schema_administration():
    url = os.environ["COMPUTORIUM_RUNTIME_TEST_DATABASE_URL"]
    parsed = urlsplit(url)
    assert parsed.hostname in ("127.0.0.1", "localhost") and parsed.path.startswith("/computorium_")
    with psycopg.connect(url, autocommit=True) as conn:
        privileges = conn.execute("SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=current_user").fetchone()
        assert privileges == (False, False, False, False, False)
        assert conn.execute("SELECT count(*) FROM foundation_course").fetchone()[0] >= 0
        for statement in ("CREATE TABLE runtime_must_not_create (id integer)", "CREATE DATABASE runtime_must_not_create", "TRUNCATE foundation_course"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)
