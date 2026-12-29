"""#86 — db/migrations/86-isms-scope-profile.sql: builds a 1.5.0 database's missing pieces, twice;
matches db/schema.sql exactly; is refused as app_rw; gives every new table ENABLE + FORCE RLS, a
tenant_isolation policy and app_rw grants (and the revision sequence); leaves the SoA, controls,
frameworks and v_work_queue alone; adds no permission, view or function; and the boot sentinels
name it."""

import re
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _signup

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "86-isms-scope-profile.sql"
TABLES = ("scope_profiles", "scope_premises", "scope_profile_revisions", "scope_applicability_rules",
          "soa_proposals", "soa_proposal_items", "scope_presets")
UNTOUCHED = ("statements_of_applicability", "applicability_statements", "controls", "frameworks",
             "framework_clauses", "activity_log")
SECTION_START = "-- ══ 1.6.0 #86 ══ (reserved)\n"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _shape(c) -> dict:
    """Everything the migration creates, as the catalog describes it."""
    tl = {"t": list(TABLES)}
    cols = c.execute(sqltext(
        "SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
        "ORDER BY 1, 2"), tl).all()
    cons = c.execute(sqltext(
        "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1, 2"), tl).all()
    idx = c.execute(sqltext(
        "SELECT indexname, indexdef FROM pg_indexes WHERE schemaname='public' "
        "AND tablename = ANY(:t) ORDER BY 1"), tl).all()
    trg = c.execute(sqltext(
        "SELECT tgrelid::regclass::text, tgname, pg_get_triggerdef(oid) FROM pg_trigger "
        "WHERE NOT tgisinternal AND tgrelid::regclass::text = ANY(:t) ORDER BY 1, 2"), tl).all()
    rls = c.execute(sqltext(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
        "WHERE relname = ANY(:t) AND relkind='r' ORDER BY 1"), tl).all()
    pol = c.execute(sqltext(
        "SELECT tablename, policyname, cmd, qual, with_check FROM pg_policies "
        "WHERE tablename = ANY(:t) ORDER BY 1, 2"), tl).all()
    grants = c.execute(sqltext(
        "SELECT table_name, privilege_type FROM information_schema.role_table_grants "
        "WHERE grantee='app_rw' AND table_name = ANY(:t) ORDER BY 1, 2"), tl).all()
    seq = c.execute(sqltext(
        "SELECT has_sequence_privilege('app_rw', 'scope_profile_revisions_seq_seq', 'USAGE')")).scalar()
    return {"cols": cols, "cons": cons, "idx": idx, "trg": trg, "rls": rls, "pol": pol,
            "grants": grants, "seq": seq}


def _untouched(c) -> list:
    return c.execute(sqltext(
        "SELECT table_name, column_name, data_type, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
        "ORDER BY 1, 2"), {"t": list(UNTOUCHED)}).all()


def _work_queue(c) -> str:
    return c.execute(sqltext("SELECT pg_get_viewdef('v_work_queue'::regclass)")).scalar()


def _back_to_1_5_0(c) -> None:
    c.execute(sqltext("DROP TABLE " + ", ".join(TABLES) + " CASCADE"))
    for tbl in TABLES:
        assert c.execute(sqltext("SELECT to_regclass(:t)"), {"t": f"public.{tbl}"}).scalar() is None


def test_migration_builds_everything_twice_and_matches_schema_sql(app_client):
    with _owner().connect() as c:
        expected = _shape(c)
        before_untouched = _untouched(c)
        before_queue = _work_queue(c)
    assert expected["seq"] is True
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
        finally:
            tx.rollback()


def test_rls_policies_grants_and_force_on_every_new_table(app_client):
    with _owner().connect() as c:
        s = _shape(c)
    assert [tuple(r) for r in s["rls"]] == [(t, True, True) for t in sorted(TABLES)]
    assert {r[0] for r in s["pol"]} == set(TABLES)
    assert all(r[1] == "tenant_isolation" and r[2] == "ALL" and "current_tenant()" in r[3]
               and "current_tenant()" in r[4] for r in s["pol"])
    granted = {(r[0], r[1]) for r in s["grants"]}
    for tbl in TABLES:
        assert {(tbl, p) for p in ("SELECT", "INSERT", "UPDATE", "DELETE")} <= granted, tbl
    assert {"ix_scope_premises_profile", "uq_sar_target", "uq_sop_open_per_soa", "ix_sop_tenant",
            "ix_spi_clause", "ix_spi_control", "ix_spi_rule"} <= {r[0] for r in s["idx"]}
    trg = {(r[0], r[1]) for r in s["trg"]}
    assert {("scope_profiles", "trg_scope_profiles_updated"), ("scope_premises", "trg_scope_premises_updated"),
            ("scope_applicability_rules", "trg_sar_updated"), ("soa_proposals", "trg_sop_updated"),
            ("scope_presets", "trg_scope_presets_updated"),
            ("scope_profile_revisions", "trg_spv_append_only")} <= trg
    # every tenant FK is composite: a row can never point at another tenant's parent
    with _owner().connect() as c:
        fks = c.execute(sqltext(
            "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE contype='f' AND conrelid::regclass::text = ANY(:t) "
            "AND confrelid::regclass::text NOT IN ('tenants', 'users')"), {"t": list(TABLES)}).all()
    assert fks and all("tenant_id" in r[2] for r in fks), [r for r in fks if "tenant_id" not in r[2]]


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_header_names_the_1_6_0_order(app_client):
    head = MIG.read_text().split("\nDO $$", 1)[0]
    assert "96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92" in head
    assert "Safe to run more than once" in head and '"1.6.0 #86" section of db/schema.sql' in head


def test_migration_adds_no_permission_view_or_function_and_alters_nothing(app_client):
    from _db import split_sql
    body = "\n".join(split_sql(MIG.read_text())).upper()
    assert not re.search(r"\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?(MATERIALIZED\s+)?VIEW\b", body)
    assert "V_WORK_QUEUE" not in body and "SECURITY DEFINER" not in body
    assert "CREATE FUNCTION" not in body and "CREATE OR REPLACE FUNCTION" not in body
    assert "ROLE_PERMISSIONS" not in body and "LOOKUP_VALUES" not in body
    altered = {line.split()[2] for line in body.splitlines() if line.strip().startswith("ALTER TABLE ")
               and "%I" not in line}
    assert altered == set(), altered
    from api.core.permissions import MODULES
    assert not any(m.startswith("scope") for m in MODULES)


def test_migration_leaves_role_permissions_and_soa_rows_untouched(app_client):
    org, _ = _signup(app_client)

    def snapshot():
        with _owner().connect() as c:
            return (c.execute(sqltext("SELECT role_id, module, action FROM role_permissions ORDER BY 1, 2, 3")).all(),
                    c.execute(sqltext("SELECT id, applicable, justification FROM applicability_statements "
                                      "ORDER BY 1")).all(),
                    c.execute(sqltext("SELECT id, applicability, na_justification FROM controls ORDER BY 1")).all())
    before = snapshot()
    with _owner().begin() as c:
        _apply(c)
    assert snapshot() == before
    assert org["tenant_id"]


def test_boot_sentinel_names_the_migration_for_every_table(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {tbl: h for tbl, _col, h in _REQUIRED_COLUMNS if tbl in TABLES}
    assert set(hints) == set(TABLES)
    assert all("86-isms-scope-profile.sql" in h for h in hints.values())


def test_boot_check_refuses_a_database_without_the_tables(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE soa_proposal_items RENAME COLUMN decision TO decision_x"))
    try:
        with pytest.raises(RuntimeError, match="86-isms-scope-profile.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE soa_proposal_items RENAME COLUMN decision_x TO decision"))
    _check_schema_drift()


def test_star_views_stay_current(app_client):
    from api.main import _lagging_star_views
    with _owner().connect() as c:
        present = {(r[0], r[1]) for r in c.execute(sqltext(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema='public'"))}
    assert _lagging_star_views(present) == []


def test_schema_section_sits_in_its_slot_before_views_and_the_rls_loop(app_client):
    schema = (REPO / "db" / "schema.sql").read_text()
    start = schema.index(SECTION_START)
    # the end anchor is the next `-- ══ ` header that is not #86's own, whatever it says
    end = next(m.start() for m in re.finditer(r"^-- ══ ", schema[start + len(SECTION_START):], re.M)
               if not schema[start + len(SECTION_START) + m.start():].startswith("-- ══ 1.6.0 #86 ══"))
    section = schema[start:start + len(SECTION_START) + end]
    loop = schema.rindex("CREATE POLICY tenant_isolation ON %I")
    for tbl in TABLES:
        assert f"CREATE TABLE {tbl} (" in section, tbl
        assert schema.index(f"CREATE TABLE {tbl} (") < loop, tbl
    assert schema.index("══ 1.5.0 #35 ══") < start < schema.index("-- ══ 1.6.0 #85 ══") \
        < schema.index("-- VIEWS — the dashboard")
    assert "CREATE VIEW" not in section and "v_work_queue" not in section
