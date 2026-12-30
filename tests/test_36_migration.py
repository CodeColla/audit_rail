"""#36 — db/migrations/36-integrations.sql: builds a 1.3.0 database's missing pieces, twice;
is refused as app_rw; gives all eight tables RLS (ENABLE + FORCE), a tenant_isolation policy
and app_rw grants; matches db/schema.sql; and the boot sentinels name it."""

from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _signup

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "36-integrations.sql"
TABLES = ("connectors", "connector_syncs", "connector_sync_errors", "connector_objects",
          "evidence_sources", "connector_evidence_snapshots", "integration_hosts",
          "host_check_results")


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


# #69 widens evidence_sources.source_type (BUNDLED_VAPT) after 36 has run, and 1.6.0 #97 adds
# integration_hosts.host_kind_override, so schema.sql is the shape of "36, then 69, then 97". A
# real upgrade runs all three; comparing 36 alone would always differ.
MIG_69 = REPO / "db" / "migrations" / "69-vulnerability-management.sql"
MIG_97 = REPO / "db" / "migrations" / "97-servers-polish.sql"


def _apply_later(conn):
    from _db import split_sql
    for mig in (MIG_69, MIG_97):
        for stmt in split_sql(mig.read_text()):
            conn.execute(sqltext(stmt))


def _shape(c) -> dict:
    """Everything the migration is supposed to create, as the catalog describes it."""
    cols = c.execute(sqltext(
        "SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
        "ORDER BY 1, 2"), {"t": list(TABLES)}).all()
    cons = c.execute(sqltext(
        "SELECT conrelid::regclass::text, pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1, 2"), {"t": list(TABLES)}).all()
    idx = c.execute(sqltext(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname='public' "
        "AND tablename = ANY(:t) AND indexname NOT IN (SELECT conname FROM pg_constraint) "
        "ORDER BY 1"), {"t": list(TABLES)}).all()
    trg = c.execute(sqltext(
        "SELECT tgrelid::regclass::text, tgname, pg_get_triggerdef(oid) FROM pg_trigger "
        "WHERE NOT tgisinternal AND tgrelid::regclass::text = ANY(:t) ORDER BY 1, 2"),
        {"t": list(TABLES)}).all()
    rls = c.execute(sqltext(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname = ANY(:t) AND relkind='r' ORDER BY 1"), {"t": list(TABLES)}).all()
    pol = c.execute(sqltext(
        "SELECT tablename, policyname, qual, with_check FROM pg_policies "
        "WHERE tablename = ANY(:t) ORDER BY 1"), {"t": list(TABLES)}).all()
    return {"cols": cols, "cons": cons, "idx": idx, "trg": trg, "rls": rls, "pol": pol}


def test_migration_builds_everything_twice_and_matches_schema_sql(app_client):
    """Drop the #36 tables (a 1.3.0 database), run the file twice, compare with the
    schema.sql build, then roll the whole thing back."""
    with _owner().connect() as c:
        expected = _shape(c)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("DROP TABLE " + ", ".join(TABLES) + " CASCADE"))
            c.execute(sqltext("DELETE FROM role_permissions WHERE module='connectors'"))
            assert c.execute(sqltext("SELECT to_regclass('public.connectors')")).scalar() is None
            _apply(c)
            _apply_later(c)
            first = _shape(c)
            _apply(c)
            _apply_later(c)
            assert _shape(c) == first, "a second run changed something"
            assert first == expected, "the migration and db/schema.sql disagree"
            for tbl in TABLES:
                for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, :p)"),
                                     {"t": tbl, "p": priv}).scalar(), (tbl, priv)
        finally:
            tx.rollback()


def test_rls_policies_and_grants_on_all_eight_tables(app_client):
    with _owner().connect() as c:
        s = _shape(c)
        assert [tuple(r) for r in s["rls"]] == [(t, True, True) for t in sorted(TABLES)]
        assert {r[0] for r in s["pol"]} == set(TABLES)
        assert all(r[1] == "tenant_isolation" and "current_tenant()" in r[2]
                   and "current_tenant()" in r[3] for r in s["pol"])
        for tbl in TABLES:
            assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, 'DELETE')"),
                             {"t": tbl}).scalar(), tbl
        trg = {(r[0], r[1]) for r in s["trg"]}
        assert ("connector_evidence_snapshots", "trg_connector_snapshots_immutable") in trg
        assert ("connectors", "trg_connectors_updated") in trg
        idx = {r[0] for r in s["idx"]}
        assert {"uq_connector_sync_running", "uq_evidence_source_key", "ix_connectors_due",
                "ix_integration_hosts_ips"} <= idx


def test_migration_backfills_system_roles_only(app_client):
    import uuid
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 36')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='connectors' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='connectors'"), {"t": tid})}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply(c)
        assert granted() == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"),
                             ("Admin", "delete"), ("Editor", "view"), ("Viewer", "view")}
    # and it is exactly what the code seeds for a new organisation
    from api.core.permissions import SYSTEM_ROLES
    code = {(name, a) for name, spec in SYSTEM_ROLES.items()
            for m, a in spec["permissions"]() if m == "connectors"}
    assert granted() == code


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_boot_sentinel_names_the_migration_for_every_table(app_client):
    from api.main import _REQUIRED_COLUMNS
    # integration_hosts.host_kind_override is 1.6.0 #97's column, named by its own migration.
    hints = {tbl: h for tbl, col, h in _REQUIRED_COLUMNS if tbl in TABLES
             and (tbl, col) != ("integration_hosts", "host_kind_override")}
    assert set(hints) == set(TABLES)
    assert all("36-integrations.sql" in h for h in hints.values())


def test_boot_check_refuses_a_database_without_the_tables(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE evidence_sources RENAME COLUMN evidence_key TO evidence_key_x"))
    try:
        with pytest.raises(RuntimeError, match="36-integrations.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE evidence_sources RENAME COLUMN evidence_key_x TO evidence_key"))
    _check_schema_drift()


def test_evidence_is_untouched_so_the_star_view_stays_current(app_client):
    """No column on `evidence` (v_evidence_freshness is `e.*`, checked at boot) and no view."""
    sql = MIG.read_text()
    assert "ALTER TABLE evidence " not in sql and "CREATE VIEW" not in sql
    schema = (REPO / "db" / "schema.sql").read_text()
    section = schema[schema.index("══ 1.4.0 #36 ══"):schema.index("-- VIEWS — the dashboard")]
    assert "CREATE VIEW" not in section and "ALTER TABLE evidence " not in section
    from api.main import _lagging_star_views
    with _owner().connect() as c:
        present = {(r[0], r[1]) for r in c.execute(sqltext(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema='public'"))}
    assert _lagging_star_views(present) == []


def test_schema_section_sits_before_the_rls_loop(app_client):
    schema = (REPO / "db" / "schema.sql").read_text()
    loop = schema.rindex("CREATE POLICY tenant_isolation ON %I")
    for tbl in TABLES:
        assert schema.index(f"CREATE TABLE {tbl} (") < loop, tbl
