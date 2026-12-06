"""#48 (rehearsal finding B5) — v_evidence_freshness fell behind evidence on long-lived databases.

The view selects `e.*`, which Postgres expands once, at CREATE VIEW. A database created before
evidence.source_task_run_id existed kept the old column list. db/migrations/48 rebuilds the view;
main.py refuses to start while any `*` view lacks a column of its base table.
"""

import re
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext
from sqlalchemy.exc import ProgrammingError

from scripts._db import split_sql

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "48-evidence-freshness-view.sql"
SCHEMA = REPO / "db" / "schema.sql"
COMPUTED = ["days_to_expiry", "is_expired", "is_expiring"]


def _apply(conn) -> list[str]:
    """Run migration 48 on `conn` statement by statement; return the NOTICEs it printed."""
    notices: list[str] = []
    raw = conn.connection.driver_connection

    def handler(diag):
        notices.append(f"{diag.severity}: {diag.message_primary}")

    raw.add_notice_handler(handler)
    try:
        for stmt in split_sql(MIG.read_text()):
            conn.execute(sqltext(stmt))
    finally:
        raw.remove_notice_handler(handler)
    return notices


def _cols(conn, rel: str) -> list[str]:
    return list(conn.execute(sqltext(
        "SELECT attname FROM pg_attribute WHERE attrelid = to_regclass(:r) "
        "AND attnum > 0 AND NOT attisdropped ORDER BY attnum"), {"r": rel}).scalars())


def _state(conn):
    """Owner, ACL and options of the view: what the migration must leave as it found them."""
    return conn.execute(sqltext(
        "SELECT pg_get_userbyid(relowner), relacl::text, reloptions FROM pg_class "
        "WHERE oid = 'public.v_evidence_freshness'::regclass")).one()


def _present(conn) -> set[tuple[str, str]]:
    return {(r[0], r[1]) for r in conn.execute(sqltext(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema = 'public'"))}


def _view_body(sql: str, name: str) -> str:
    m = re.search(rf"CREATE VIEW (?:public\.)?{name} AS(.*?);", sql, re.S)
    assert m, f"no CREATE VIEW {name} found"
    body = re.sub(r"--[^\n]*", "", m.group(1))
    return " ".join(body.split())


def test_fresh_database_view_has_every_evidence_column(app_client):
    from api.core.database import owner_engine
    with owner_engine.connect() as c:
        assert _cols(c, "public.v_evidence_freshness") == _cols(c, "public.evidence") + COMPUTED
        assert "source_task_run_id" in _cols(c, "public.v_evidence_freshness")


def test_migration_view_matches_schema_sql():
    assert _view_body(MIG.read_text(), "v_evidence_freshness") == \
        _view_body(SCHEMA.read_text(), "v_evidence_freshness")


def test_every_star_view_in_schema_sql_is_checked_at_boot():
    from api.main import _STAR_VIEWS
    found = set()
    for stmt in split_sql(SCHEMA.read_text()):
        m = re.match(r"\s*CREATE (?:OR REPLACE )?VIEW (\w+) AS", stmt, re.I)
        if not m:
            continue
        assert not re.search(r"SELECT\s+\*", stmt, re.I), f"{m.group(1)}: name the alias.* source"
        for alias in set(re.findall(r"\b(\w+)\.\*", stmt)):
            base = re.search(rf"\b(?:FROM|JOIN)\s+(\w+)\s+(?:AS\s+)?{alias}\b", stmt, re.I)
            assert base, f"{m.group(1)}: cannot find the table behind {alias}.*"
            found.add((m.group(1), base.group(1)))
    assert found == {(v, b) for v, b, _fix in _STAR_VIEWS}


def test_lagging_star_views_reports_missing_columns_only():
    from api.main import _lagging_star_views
    present = {("evidence", "id"), ("evidence", "source_task_run_id"),
               ("v_evidence_freshness", "id"), ("v_evidence_freshness", "days_to_expiry"),
               ("people", "id"), ("v_people_effective_state", "id")}
    [(view, cols, fix)] = _lagging_star_views(present)
    assert (view, cols) == ("v_evidence_freshness", ["source_task_run_id"])
    assert "48-evidence-freshness-view.sql" in fix
    # Views that are absent (or invisible to the role) are not reported as lagging.
    assert _lagging_star_views({("findings", "id")}) == []


def test_migration_repairs_the_kiam_drift_and_is_rerunnable(app_client):
    """Rebuild the KIAM shape (column added to evidence AFTER the view), all rolled back."""
    from api.core.database import owner_engine
    from api.main import _lagging_star_views
    with owner_engine.connect() as c:
        tx = c.begin()
        try:
            before = _state(c)
            c.execute(sqltext("DROP VIEW v_evidence_freshness"))
            c.execute(sqltext("ALTER TABLE evidence DROP COLUMN source_task_run_id"))
            old_view = re.search(r"CREATE VIEW v_evidence_freshness AS.*?;", SCHEMA.read_text(),
                                 re.S).group(0)
            c.execute(sqltext(old_view))
            c.execute(sqltext("GRANT SELECT, INSERT, UPDATE, DELETE ON v_evidence_freshness TO app_rw"))
            c.execute(sqltext("ALTER TABLE evidence ADD COLUMN source_task_run_id text"))
            assert "source_task_run_id" not in _cols(c, "public.v_evidence_freshness")
            assert [(v, cols) for v, cols, _f in _lagging_star_views(_present(c))] == \
                [("v_evidence_freshness", ["source_task_run_id"])]

            # Why the migration cannot be a bare CREATE OR REPLACE VIEW:
            with pytest.raises(ProgrammingError, match="cannot change name of view column"):
                with c.begin_nested():
                    c.execute(sqltext(old_view.replace("CREATE VIEW", "CREATE OR REPLACE VIEW")))

            for _run in range(2):
                assert _apply(c) == []
                assert _cols(c, "public.v_evidence_freshness") == \
                    _cols(c, "public.evidence") + COMPUTED
                assert _lagging_star_views(_present(c)) == []
                assert _state(c) == before
        finally:
            tx.rollback()


def test_boot_check_refuses_a_lagging_view_until_migration_48_runs(app_client):
    from api.core.database import owner_engine
    from api.main import _check_schema_drift
    with owner_engine.connect() as c:
        before, cols_before = _state(c), _cols(c, "public.v_evidence_freshness")
    with owner_engine.begin() as c:
        c.execute(sqltext("ALTER TABLE evidence ADD COLUMN zz_probe48 text"))
    try:
        with pytest.raises(RuntimeError, match=r"v_evidence_freshness lacks zz_probe48\. "
                                               r"Fix: psql -f db/migrations/48-evidence-freshness-view\.sql"):
            _check_schema_drift()
        with owner_engine.begin() as c:
            assert _apply(c) == []
            assert "zz_probe48" in _cols(c, "public.v_evidence_freshness")
        _check_schema_drift()
    finally:
        with owner_engine.begin() as c:
            # Dropping the view first, then running the migration, also covers the
            # "view missing" path: it must come back exactly as a fresh load makes it.
            c.execute(sqltext("DROP VIEW IF EXISTS v_evidence_freshness"))
            c.execute(sqltext("ALTER TABLE evidence DROP COLUMN IF EXISTS zz_probe48"))
            _apply(c)
    with owner_engine.connect() as c:
        assert _state(c) == before
        assert _cols(c, "public.v_evidence_freshness") == cols_before
    _check_schema_drift()


def test_app_role_reads_the_view_after_the_migration(app_client):
    from api.core.database import engine
    with engine.connect() as c:
        c.execute(sqltext("SELECT source_task_run_id, days_to_expiry FROM v_evidence_freshness "
                          "LIMIT 1")).all()
