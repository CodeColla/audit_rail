"""#85 — db/migrations/85-access-register.sql: builds a 1.5.0 database's missing pieces, twice;
matches db/schema.sql exactly; is refused as app_rw; gives every new table ENABLE + FORCE RLS, a
tenant_isolation policy and app_rw grants (and the events sequence); backfills the
`access_register` module on system roles only and the application_category lookup once; leaves
the access_review_* tables (and v_work_queue) alone; and the boot sentinels name it."""

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _signup

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "85-access-register.sql"
TABLES = ("applications", "application_access_grants", "application_access_events",
          "application_access_review_links")
UNTOUCHED = ("access_review_campaigns", "access_review_sources", "access_review_entries",
             "access_review_entry_flags", "access_review_decisions", "people", "assets",
             "third_parties", "roles", "role_permissions", "lookup_values")
CATEGORIES = ("Business app", "SaaS", "Infrastructure", "Database", "Identity provider",
              "Network/security device", "Other")


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _shape(c) -> dict:
    tl = {"t": list(TABLES)}
    q = lambda sql: c.execute(sqltext(sql), tl).all()  # noqa: E731
    return {
        "cols": q("SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default "
                  "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
                  "ORDER BY 1, 2"),
        "cons": q("SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
                  "WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1, 2"),
        "idx": q("SELECT indexname, indexdef FROM pg_indexes WHERE schemaname='public' "
                 "AND tablename = ANY(:t) ORDER BY 1"),
        "trg": q("SELECT tgrelid::regclass::text, tgname, pg_get_triggerdef(oid) FROM pg_trigger "
                 "WHERE NOT tgisinternal AND tgrelid::regclass::text = ANY(:t) ORDER BY 1, 2"),
        "rls": q("SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                 "WHERE relname = ANY(:t) AND relkind='r' ORDER BY 1"),
        "pol": q("SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies "
                 "WHERE tablename = ANY(:t) ORDER BY 1, 2"),
        "grants": q("SELECT table_name, privilege_type FROM information_schema.role_table_grants "
                    "WHERE grantee='app_rw' AND table_name = ANY(:t) ORDER BY 1, 2"),
        "seq": c.execute(sqltext("SELECT has_sequence_privilege('app_rw', "
                                 "'application_access_events_seq_seq', 'USAGE')")).scalar(),
    }


def _untouched(c) -> dict:
    tl = {"t": list(UNTOUCHED)}
    return {
        "cols": c.execute(sqltext(
            "SELECT table_name, column_name, data_type, is_nullable, column_default "
            "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
            "ORDER BY 1, 2"), tl).all(),
        "cons": c.execute(sqltext(
            "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1, 2"), tl).all(),
        "rls": c.execute(sqltext(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname = ANY(:t) AND relkind='r' ORDER BY 1"), tl).all(),
        "queue": c.execute(sqltext("SELECT pg_get_viewdef('v_work_queue'::regclass)")).scalar(),
    }


def _back_to_1_5_0(c) -> None:
    c.execute(sqltext("DROP TABLE " + ", ".join(TABLES) + " CASCADE"))
    c.execute(sqltext("DELETE FROM role_permissions WHERE module = 'access_register'"))
    c.execute(sqltext("DELETE FROM lookup_values WHERE kind = 'application_category'"))
    for tbl in TABLES:
        assert c.execute(sqltext("SELECT to_regclass(:t)"), {"t": f"public.{tbl}"}).scalar() is None


def test_migration_builds_everything_twice_and_matches_schema_sql(app_client):
    with _owner().connect() as c:
        expected = _shape(c)
        before = _untouched(c)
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
            assert _untouched(c) == before, "an existing table (or v_work_queue) changed"
        finally:
            tx.rollback()


def test_rls_force_policies_grants_indexes_and_triggers(app_client):
    with _owner().connect() as c:
        s = _shape(c)
    assert [tuple(r) for r in s["rls"]] == [(t, True, True) for t in sorted(TABLES)]
    assert {r[0] for r in s["pol"]} == set(TABLES)
    assert all(r[1] == "tenant_isolation" and r[2] == "ALL" and "current_tenant()" in r[3]
               and "current_tenant()" in r[4] for r in s["pol"])
    granted = {(r[0], r[1]) for r in s["grants"]}
    for tbl in TABLES:
        assert {(tbl, p) for p in ("SELECT", "INSERT", "UPDATE", "DELETE")} <= granted, tbl
    assert s["seq"] is True
    assert {"uq_applications_name", "uq_aag_live_account", "ix_aag_person", "ix_aag_expiring",
            "ix_aae_grant", "ix_aae_entry", "ix_aarl_grant"} <= {r[0] for r in s["idx"]}
    assert {(r[0], r[1]) for r in s["trg"]} == {
        ("applications", "trg_applications_updated"), ("application_access_grants", "trg_aag_updated"),
        ("application_access_events", "trg_aae_immutable")}
    cons = {r[1]: r[2] for r in s["cons"]}
    assert "status <> 'REVOKED'" in cons["aag_revoked_has_date"]
    assert "ON DELETE CASCADE" in cons["aarl_entry_fk"] and "ON DELETE CASCADE" in cons["aarl_grant_fk"]
    # SET NULL would be an UPDATE of an append-only row: the entry FK must not do it
    assert "ON DELETE" not in cons["aae_entry_fk"]


def test_access_review_tables_stay_enabled_not_forced(app_client):
    with _owner().connect() as c:
        rows = c.execute(sqltext("SELECT relname, relforcerowsecurity FROM pg_class "
                                 "WHERE relname LIKE 'access_review_%' AND relkind='r' ORDER BY 1")).all()
    forced = {r[0] for r in rows if r[1]}
    assert forced == set(), forced


def test_backfills_system_roles_only_and_seeds_lookups_once(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    custom = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 85')"),
                  {"i": custom, "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='access_register' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})
        c.execute(sqltext("DELETE FROM lookup_values WHERE tenant_id=:t AND kind='application_category' "
                          "AND value <> 'SaaS'"), {"t": tid})
        c.execute(sqltext("UPDATE lookup_values SET sort_order=99, is_active=0 WHERE tenant_id=:t "
                          "AND kind='application_category'"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='access_register'"), {"t": tid})}

    def lookups():
        with _owner().connect() as c:
            return c.execute(sqltext("SELECT value, sort_order, is_active FROM lookup_values "
                                     "WHERE tenant_id=:t AND kind='application_category' ORDER BY value"),
                             {"t": tid}).all()

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply(c)
        assert granted() == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"), ("Admin", "delete"),
                             ("Editor", "view"), ("Editor", "add"), ("Editor", "edit"), ("Viewer", "view")}
        got = lookups()
        assert sorted(v for v, *_ in got) == sorted(CATEGORIES)
        # an admin's own edit of a value is kept
        assert next(r for r in got if r[0] == "SaaS")[1:] == (99, 0)
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM role_permissions WHERE role_id=:r"),
                         {"r": custom}).scalar() == 0


def test_vocabulary_and_migration_seed_the_same_list():
    from api.domain.vocabularies import KINDS
    assert KINDS["application_category"][1] == CATEGORIES
    body = MIG.read_text()
    for i, v in enumerate(CATEGORIES):
        assert f"('{v}', {i})" in body, v


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = next(s for s in split_sql(MIG.read_text()) if "schema owner" in s)
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_adds_no_view_or_function_and_alters_no_existing_table(app_client):
    from _db import split_sql
    body = "\n".join(split_sql(MIG.read_text())).upper()
    assert not re.search(r"\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?(MATERIALIZED\s+)?VIEW\b", body)
    assert "V_WORK_QUEUE" not in body and "SECURITY DEFINER" not in body
    assert "CREATE FUNCTION" not in body and "CREATE OR REPLACE FUNCTION" not in body
    assert not re.search(r"ALTER TABLE (IF EXISTS )?ACCESS_REVIEW_", body)
    assert not re.search(r"ALTER TABLE (?!%I)", body), "only the RLS loop may ALTER (its own tables)"
    schema = (REPO / "db" / "schema.sql").read_text()
    start = schema.index("-- ══ 1.6.0 #85 ══")
    end = schema.index("-- ══ ", schema.index("\n", schema.index("══ 1.6.0 #85 ══ EMPLOYEE")))
    code = "\n".join(split_sql(schema[start:end]))
    assert "CREATE VIEW" not in code and "CREATE FUNCTION" not in code


def test_boot_sentinel_names_the_migration_for_every_table(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {tbl: h for tbl, _col, h in _REQUIRED_COLUMNS if tbl in TABLES}
    assert set(hints) == set(TABLES)
    assert all("85-access-register.sql" in h for h in hints.values())


def test_boot_check_refuses_a_database_without_the_tables(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE application_access_grants RENAME COLUMN privilege_level TO privilege_level_x"))
    try:
        with pytest.raises(RuntimeError, match="85-access-register.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE application_access_grants RENAME COLUMN privilege_level_x TO privilege_level"))
    _check_schema_drift()


def test_star_views_stay_current(app_client):
    """No column on evidence / people / findings (their `*` views are checked at boot)."""
    from api.main import _lagging_star_views
    with _owner().connect() as c:
        present = {(r[0], r[1]) for r in c.execute(sqltext(
            "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema='public'"))}
    assert _lagging_star_views(present) == []


def test_schema_section_sits_in_its_slot_before_views_and_the_rls_loop(app_client):
    schema = (REPO / "db" / "schema.sql").read_text()
    loop = schema.rindex("CREATE POLICY tenant_isolation ON %I")
    for tbl in TABLES:
        assert schema.index(f"CREATE TABLE {tbl} (") < loop, tbl
    order = ["══ 1.5.0 #35 ══", "-- ══ 1.6.0 #86 ══", "-- ══ 1.6.0 #85 ══ (reserved)",
             "-- ══ 1.6.0 #85 ══ EMPLOYEE ACCESS REGISTER", "-- ══ 1.6.0 #87 ══",
             "-- VIEWS — the dashboard"]
    pos = [schema.index(x) for x in order]
    assert pos == sorted(pos), order
    # the section ends at the next header, whatever it says
    sec_start = schema.index("-- ══ 1.6.0 #85 ══ EMPLOYEE ACCESS REGISTER")
    sec_end = schema.index("-- ══ ", sec_start + 10)
    section = schema[sec_start:sec_end]
    for tbl in TABLES:
        assert f"CREATE TABLE {tbl} (" in section, tbl
