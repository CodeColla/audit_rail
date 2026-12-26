"""#35 — db/migrations/35-vendor-assessments.sql: builds a 1.4.0 database's missing pieces, twice;
matches db/schema.sql exactly; is refused as app_rw; gives every new table ENABLE + FORCE RLS, a
tenant_isolation policy and app_rw grants; widens files.purpose with all four values; leaves
third_parties / third_party_assessments / v_work_queue alone; and the boot sentinels name it."""

from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _signup

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "35-vendor-assessments.sql"
TABLES = ("vendor_questionnaire_templates", "vendor_questionnaire_template_items", "vendor_profiles",
          "vendor_questionnaires", "vendor_questionnaire_answers", "vendor_questionnaire_files",
          "vendor_questionnaire_findings", "vendor_assessment_tasks", "vendor_reassessment_marks")
UNTOUCHED = ("third_parties", "third_party_assessments", "files", "findings", "tasks", "evidence")
OLD_PURPOSE = "CHECK (purpose IN ('GENERIC', 'DOC_IMAGE', 'AGENT_PACKAGE'))"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _shape(c) -> dict:
    """Everything the migration creates or changes, as the catalog describes it."""
    tl = {"t": list(TABLES)}
    cols = c.execute(sqltext(
        "SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default, "
        "numeric_precision, numeric_scale FROM information_schema.columns "
        "WHERE table_schema='public' AND table_name = ANY(:t) ORDER BY 1, 2"), tl).all()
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
    files_check = c.execute(sqltext(
        "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid='public.files'::regclass AND conname='files_purpose_check'")).scalar()
    return {"cols": cols, "cons": cons, "idx": idx, "trg": trg, "rls": rls, "pol": pol,
            "grants": grants, "files_check": files_check}


def _untouched(c) -> list:
    return c.execute(sqltext(
        "SELECT table_name, column_name, data_type, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
        "ORDER BY 1, 2"), {"t": list(UNTOUCHED)}).all()


def _work_queue(c) -> str:
    return c.execute(sqltext("SELECT pg_get_viewdef('v_work_queue'::regclass)")).scalar()


def _back_to_1_4_0(c) -> None:
    """Make this database look like 1.4.0: no #35 tables, the three-value purpose CHECK."""
    c.execute(sqltext("DROP TABLE " + ", ".join(TABLES) + " CASCADE"))
    c.execute(sqltext("DELETE FROM files WHERE purpose = 'VENDOR_UPLOAD'"))
    c.execute(sqltext("ALTER TABLE files DROP CONSTRAINT files_purpose_check"))
    c.execute(sqltext(f"ALTER TABLE files ADD CONSTRAINT files_purpose_check {OLD_PURPOSE}"))
    for tbl in TABLES:
        assert c.execute(sqltext("SELECT to_regclass(:t)"), {"t": f"public.{tbl}"}).scalar() is None


def test_migration_builds_everything_twice_and_matches_schema_sql(app_client):
    """Drop the #35 tables (a 1.4.0 database), run the file twice, compare with the
    schema.sql build exactly, then roll the whole thing back."""
    with _owner().connect() as c:
        expected = _shape(c)
        before_untouched = _untouched(c)
        before_queue = _work_queue(c)
    assert "VENDOR_UPLOAD" in expected["files_check"]
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_4_0(c)
            assert "VENDOR_UPLOAD" not in _shape(c)["files_check"]
            _apply(c)
            first = _shape(c)
            _apply(c)
            second = _shape(c)
            assert second == first, "a second run changed something"
            assert first == expected, "the migration and db/schema.sql disagree"
            assert _untouched(c) == before_untouched, "an existing table changed shape"
            assert _work_queue(c) == before_queue, "v_work_queue changed"
            for tbl in TABLES:
                for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, :p)"),
                                     {"t": tbl, "p": priv}).scalar(), (tbl, priv)
        finally:
            tx.rollback()


def test_migration_handles_a_files_table_without_a_purpose_check(app_client):
    """A database that gained `purpose` by hand (the boot hint) may have no CHECK at all."""
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_4_0(c)
            c.execute(sqltext("ALTER TABLE files DROP CONSTRAINT files_purpose_check"))
            _apply(c)
            assert "VENDOR_UPLOAD" in _shape(c)["files_check"]
            assert "AGENT_PACKAGE" in _shape(c)["files_check"]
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
    idx = {r[0] for r in s["idx"]}
    assert {"uq_vq_open_per_assessment", "ix_vq_tp", "ix_vq_status", "ix_vq_live_token",
            "ix_vqti_template", "ix_vqa_vq", "ix_vqf_vq", "ix_vqf_ev", "ix_vqfd_finding", "ix_vat_tp",
            "uq_vat_reassess"} <= idx
    trg = {(r[0], r[1]) for r in s["trg"]}
    assert {("vendor_questionnaire_templates", "trg_vqt_updated"),
            ("vendor_questionnaires", "trg_vq_updated"),
            ("vendor_profiles", "trg_vendor_profiles_updated")} <= trg


def test_every_evidence_reference_is_set_null_or_cascade(app_client):
    """evidence.py's delete nulls only the columns it knows: a new RESTRICT FK would 500 it."""
    with _owner().connect() as c:
        rows = c.execute(sqltext(
            "SELECT conrelid::regclass::text, confdeltype FROM pg_constraint "
            "WHERE contype='f' AND confrelid='public.evidence'::regclass "
            "AND conrelid::regclass::text = ANY(:t)"), {"t": list(TABLES)}).all()
    assert rows and all(r[1] in ("n", "c") for r in rows), rows


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_adds_no_permission_view_or_function_and_alters_nothing_else(app_client):
    from _db import split_sql
    body = "\n".join(split_sql(MIG.read_text())).upper()   # statements only, comments stripped
    import re
    assert not re.search(r"\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?(MATERIALIZED\s+)?VIEW\b", body)
    assert "V_WORK_QUEUE" not in body
    assert "CREATE FUNCTION" not in body and "CREATE OR REPLACE FUNCTION" not in body
    assert "ROLE_PERMISSIONS" not in body and "LOOKUP_VALUES" not in body
    assert "ALTER TABLE THIRD_PART" not in body and "SECURITY DEFINER" not in body
    altered = {line.split()[2] for line in body.splitlines() if line.strip().startswith("ALTER TABLE ")
               and "%I" not in line}
    assert altered == {"FILES"}, altered
    schema = (REPO / "db" / "schema.sql").read_text()
    section = schema[schema.index("══ 1.5.0 #35 ══"):schema.index("-- VIEWS — the dashboard")]
    code = "\n".join(split_sql(section))
    assert "CREATE VIEW" not in code and "v_work_queue" not in code
    from api.core.permissions import MODULES
    assert not any(m.startswith("vendor") for m in MODULES)


def test_migration_leaves_role_permissions_untouched(app_client):
    org, _ = _signup(app_client)

    def snapshot():
        with _owner().connect() as c:
            return c.execute(sqltext("SELECT role_id, module, action FROM role_permissions "
                                     "ORDER BY 1, 2, 3")).all()
    before = snapshot()
    with _owner().begin() as c:
        _apply(c)
    assert snapshot() == before
    assert org["tenant_id"]


def test_boot_sentinel_names_the_migration_for_every_table(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {tbl: h for tbl, _col, h in _REQUIRED_COLUMNS if tbl in TABLES}
    assert set(hints) == set(TABLES)
    assert all("35-vendor-assessments.sql" in h for h in hints.values())


def test_boot_check_refuses_a_database_without_the_tables(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE vendor_questionnaires RENAME COLUMN token_hash TO token_hash_x"))
    try:
        with pytest.raises(RuntimeError, match="35-vendor-assessments.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE vendor_questionnaires RENAME COLUMN token_hash_x TO token_hash"))
    _check_schema_drift()


def test_star_views_stay_current(app_client):
    """No column on evidence / people / findings (their `*` views are checked at boot)."""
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
    assert schema.index("══ 1.4.0 #37 ══") < schema.index("══ 1.5.0 #35 ══") \
        < schema.index("-- VIEWS — the dashboard")
    assert "'AGENT_PACKAGE', 'VENDOR_UPLOAD')), -- [1.5.0 #35 widens]" in schema
