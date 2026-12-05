"""#25 on a long-lived database: db/migrations/25-row-level-security.sql must also put RLS on
tenant tables added after schema.sql was first loaded (email_deliveries, api_tokens, webhooks...).
Otherwise main.py's startup check refuses to start after the 1.1 migrations (found while writing
the 1.1 deploy checklist, #43)."""

from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from scripts._db import split_sql

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "25-row-level-security.sql"


def _apply(conn):
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_25_protects_a_tenant_table_added_later(app_client):
    from api.core.database import owner_engine
    with owner_engine.begin() as c:
        c.execute(sqltext("DROP TABLE IF EXISTS zz_rls_probe"))
        c.execute(sqltext("CREATE TABLE zz_rls_probe (id text PRIMARY KEY, tenant_id text NOT NULL)"))
    try:
        with owner_engine.begin() as c:
            assert c.execute(sqltext(
                "SELECT relrowsecurity FROM pg_class WHERE relname='zz_rls_probe'")).scalar() is False
            _apply(c)
        for _ in range(2):  # and idempotent
            with owner_engine.begin() as c:
                _apply(c)
                assert c.execute(sqltext(
                    "SELECT relrowsecurity FROM pg_class WHERE relname='zz_rls_probe'")).scalar() is True
                assert c.execute(sqltext(
                    "SELECT count(*) FROM pg_policies WHERE tablename='zz_rls_probe' "
                    "AND policyname='tenant_isolation'")).scalar() == 1
                assert c.execute(sqltext(
                    "SELECT relforcerowsecurity FROM pg_class WHERE relname='zz_rls_probe'")).scalar() is False
    finally:
        with owner_engine.begin() as c:
            c.execute(sqltext("DROP TABLE IF EXISTS zz_rls_probe"))


def test_definer_functions_are_not_executable_by_public(app_client):
    from api.core.database import owner_engine
    with owner_engine.begin() as c:
        rows = c.execute(sqltext(
            "SELECT proname, has_function_privilege('public', oid, 'EXECUTE') pub, "
            "has_function_privilege('app_rw', oid, 'EXECUTE') app FROM pg_proc "
            "WHERE proname IN ('auth_memberships','signing_token_tenant','invite_token_tenant',"
            "'api_token_tenant')")).all()
    assert len(rows) == 4
    assert all(r.app and not r.pub for r in rows), rows
