"""1.6.0 #91 — db/migrations/91-cyber-calendar-events.sql: builds calendar_events on a database
without it, twice; matches db/schema.sql exactly; is refused as app_rw; gives the table ENABLE +
FORCE RLS, a tenant_isolation policy and app_rw grants; seeds 'calendar_event_category' exactly
once per organisation (and leaves an admin's own value alone); leaves the #67 calendar tables,
role_permissions and v_work_queue untouched; and the boot sentinel names it."""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _signup

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "91-cyber-calendar-events.sql"
TABLE = "calendar_events"
KIND = "calendar_event_category"
UNTOUCHED = ("calendar_activities", "calendar_occurrences", "lookup_values", "people", "tasks")
CATEGORIES = ["Org event", "Change freeze", "Holiday", "Board / management meeting",
              "Training session", "Other"]


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _shape(c) -> dict:
    tl = {"t": [TABLE]}
    q = lambda sql: c.execute(sqltext(sql), tl).all()  # noqa: E731
    return {
        "cols": q("SELECT column_name, data_type, udt_name, domain_name, is_nullable, column_default "
                  "FROM information_schema.columns WHERE table_schema='public' "
                  "AND table_name = ANY(:t) ORDER BY 1"),
        "cons": q("SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
                  "WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1"),
        "idx": q("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname='public' "
                 "AND tablename = ANY(:t) ORDER BY 1"),
        "trg": q("SELECT tgname, pg_get_triggerdef(oid) FROM pg_trigger "
                 "WHERE NOT tgisinternal AND tgrelid::regclass::text = ANY(:t) ORDER BY 1"),
        "rls": q("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                 "WHERE relname = ANY(:t) AND relkind='r'"),
        "pol": q("SELECT policyname, cmd, qual, with_check FROM pg_policies "
                 "WHERE tablename = ANY(:t) ORDER BY 1"),
        "grants": q("SELECT privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee='app_rw' AND table_name = ANY(:t) ORDER BY 1"),
    }


def _untouched(c) -> list:
    return c.execute(sqltext(
        "SELECT table_name, column_name, data_type, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
        "ORDER BY 1, 2"), {"t": list(UNTOUCHED)}).all()


def _work_queue(c) -> str:
    return c.execute(sqltext("SELECT pg_get_viewdef('v_work_queue'::regclass)")).scalar()


def _back_to_1_5_0(c) -> None:
    c.execute(sqltext(f"DROP TABLE {TABLE}"))
    c.execute(sqltext("DELETE FROM lookup_values WHERE kind = :k"), {"k": KIND})
    assert c.execute(sqltext("SELECT to_regclass(:t)"), {"t": f"public.{TABLE}"}).scalar() is None


def test_migration_builds_the_table_twice_and_matches_schema_sql(app_client):
    with _owner().connect() as c:
        expected = _shape(c)
        before_untouched = _untouched(c)
        before_queue = _work_queue(c)
        perms_before = c.execute(sqltext("SELECT role_id, module, action FROM role_permissions "
                                         "ORDER BY 1, 2, 3")).all()
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_5_0(c)
            _apply(c)
            first = _shape(c)
            _apply(c)
            second = _shape(c)
            assert second == first, "a second run changed something"
            assert first == expected, "the migration and db/schema.sql disagree"
            assert _untouched(c) == before_untouched, "an existing table changed shape"
            assert _work_queue(c) == before_queue, "v_work_queue changed"
            assert c.execute(sqltext("SELECT role_id, module, action FROM role_permissions "
                                     "ORDER BY 1, 2, 3")).all() == perms_before
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, :p)"),
                                 {"t": TABLE, "p": priv}).scalar(), priv
        finally:
            tx.rollback()


def test_rls_force_policy_grants_and_indexes(app_client):
    with _owner().connect() as c:
        s = _shape(c)
    assert [tuple(r) for r in s["rls"]] == [(True, True)]
    assert [(r[0], r[1]) for r in s["pol"]] == [("tenant_isolation", "ALL")]
    assert "current_tenant()" in s["pol"][0][2] and "current_tenant()" in s["pol"][0][3]
    assert {r[0] for r in s["grants"]} >= {"SELECT", "INSERT", "UPDATE", "DELETE"}
    assert {r[0] for r in s["idx"]} >= {"ix_calendar_events_range", "ix_calendar_events_owner"}
    assert [r[0] for r in s["trg"]] == ["trg_calendar_events_updated"]
    cons = dict((r[0], r[1]) for r in s["cons"])
    assert re.search(r"ends_on\)?(::text)?\)? >= \(?starts_on", cons["ce_ends_after_start"]), cons
    assert "ON DELETE SET NULL (owner_person_id)" in cons["ce_owner_fk"]


def test_lookup_seed_runs_exactly_once_and_keeps_admin_values(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_5_0(c)
            c.execute(sqltext("INSERT INTO lookup_values (tenant_id, kind, value, sort_order) "
                              "VALUES (:t, :k, 'Holiday', 42)"), {"t": tid, "k": KIND})
            _apply(c)
            n = c.execute(sqltext("SELECT count(*) FROM lookup_values WHERE kind=:k"), {"k": KIND}).scalar()
            _apply(c)
            assert c.execute(sqltext("SELECT count(*) FROM lookup_values WHERE kind=:k"),
                             {"k": KIND}).scalar() == n
            per_tenant = c.execute(sqltext(
                "SELECT t.id, count(lv.id), count(DISTINCT lv.value) FROM tenants t "
                "LEFT JOIN lookup_values lv ON lv.tenant_id=t.id AND lv.kind=:k GROUP BY t.id"),
                {"k": KIND}).all()
            assert per_tenant and all(cnt == 6 and d == 6 for _t, cnt, d in per_tenant)
            assert c.execute(sqltext("SELECT sort_order FROM lookup_values WHERE tenant_id=:t "
                                     "AND kind=:k AND value='Holiday'"), {"t": tid, "k": KIND}).scalar() == 42
        finally:
            tx.rollback()


def test_the_seed_matches_kinds():
    from api.domain.vocabularies import KINDS
    assert list(KINDS[KIND][1]) == CATEGORIES
    sql = MIG.read_text()
    assert all(f"('{v}', {i})" in sql for i, v in enumerate(CATEGORIES))


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_refuses_a_database_older_than_1_5_0(app_client):
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("ALTER TABLE vendor_questionnaires RENAME TO vendor_questionnaires_x"))
            with pytest.raises(Exception, match="1.5.0 database"):
                c.execute(sqltext(guard))
        finally:
            tx.rollback()


def test_migration_header_and_scope():
    from _db import split_sql
    head = MIG.read_text().split("DO $$", 1)[0]
    assert "Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order (96, 91, 86, 85, 87, 93, 97," \
        in head and "95, 92)" in head
    body = "\n".join(split_sql(MIG.read_text())).upper()
    assert not re.search(r"\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?(MATERIALIZED\s+)?VIEW\b", body)
    assert "V_WORK_QUEUE" not in body and "SECURITY DEFINER" not in body
    assert "CREATE FUNCTION" not in body and "ROLE_PERMISSIONS" not in body
    altered = {line.split()[2] for line in body.splitlines() if line.strip().startswith("ALTER TABLE ")}
    assert altered == {"CALENDAR_EVENTS"}, altered
    assert "CALENDAR_ACTIVITIES" not in body and "CALENDAR_OCCURRENCES" not in body.replace(
        "TO_REGCLASS('PUBLIC.CALENDAR_OCCURRENCES')", "")


def test_boot_sentinel_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = [h for tbl, col, h in _REQUIRED_COLUMNS if tbl == TABLE]
    assert hints and all("91-cyber-calendar-events.sql" in h for h in hints)
    assert (TABLE, "all_day") in {(tbl, col) for tbl, col, _h in _REQUIRED_COLUMNS}


def test_boot_check_refuses_a_database_without_the_table(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext(f"ALTER TABLE {TABLE} RENAME COLUMN all_day TO all_day_x"))
    try:
        with pytest.raises(RuntimeError, match="91-cyber-calendar-events.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext(f"ALTER TABLE {TABLE} RENAME COLUMN all_day_x TO all_day"))
    _check_schema_drift()


def test_schema_section_sits_in_its_slot_before_views_and_the_rls_loop():
    schema = (REPO / "db" / "schema.sql").read_text()
    start = schema.index("-- ══ 1.6.0 #91 ══")
    # the section ends at the next section header, whatever it says
    end = schema.index("-- ══ ", start + 1)
    section = schema[start:end]
    assert f"CREATE TABLE {TABLE} (" in section
    assert schema.index("-- ══ 1.6.0 #96 ══") < start < schema.index("-- VIEWS — the dashboard")
    assert start < schema.rindex("CREATE POLICY tenant_isolation ON %I")
    assert schema.count(f"CREATE TABLE {TABLE} (") == 1
    from _db import split_sql
    code = "\n".join(split_sql(section)).upper()
    assert "CREATE VIEW" not in code and "V_WORK_QUEUE" not in code
    assert "FORCE ROW LEVEL SECURITY" in code


def test_people_delete_nulls_the_owner(app_client):
    org, _ = _signup(app_client)
    tid, pid, eid = org["tenant_id"], str(uuid.uuid4()), str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO people (id, tenant_id, full_name, email) VALUES (:p, :t, 'Leaver', 'leaver-' || :p || '@example.com')"),
                  {"p": pid, "t": tid})
        c.execute(sqltext("INSERT INTO calendar_events (id, tenant_id, title, starts_on, ends_on, "
                          "owner_person_id) VALUES (:e, :t, 'Offsite', '2031-06-01', '2031-06-01', :p)"),
                  {"e": eid, "t": tid, "p": pid})
        c.execute(sqltext("DELETE FROM people WHERE id=:p"), {"p": pid})
        assert c.execute(sqltext("SELECT owner_person_id FROM calendar_events WHERE id=:e"),
                         {"e": eid}).scalar() is None
        with pytest.raises(Exception):
            with c.begin_nested():
                c.execute(sqltext("INSERT INTO calendar_events (tenant_id, title, starts_on, ends_on, "
                                  "all_day) VALUES (:t, 'Bad', '2031-06-01T09:00', '2031-06-01T10:00', true)"),
                          {"t": tid})
