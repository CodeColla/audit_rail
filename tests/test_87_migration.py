"""#87 — db/migrations/87-network-diagrams.sql: turns a 1.5.0 database's documents into the 1.6.0
shape, twice; matches db/schema.sql exactly; widens documents.document_type and
document_versions.content_format by adding 'DIAGRAM' while keeping every old value, whatever the
existing CHECK is called; is refused as app_rw; gives every new table ENABLE + FORCE RLS, a
tenant_isolation policy and app_rw grants; and the boot sentinels name it."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "87-network-diagrams.sql"
TABLES = ("document_version_snapshots", "document_version_labels", "asset_documents",
          "soa_clause_documents")
FUNCTIONS = ("dv_snapshot_freeze", "dv_label_freeze")
UNTOUCHED = ("documents", "document_versions", "files", "assets", "statements_of_applicability",
             "framework_clauses", "evidence", "people", "findings")
OLD_TYPES = ("GOVERNANCE", "POLICY", "PROCEDURE", "PLAN", "REGISTER", "RECORD", "REPORT",
             "TEMPLATE", "SOA")
OLD_FORMATS = ("MARKDOWN", "HTML", "SHEET")
WIDENED = {("documents", "document_type"): OLD_TYPES,
           ("document_versions", "content_format"): OLD_FORMATS}


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _checks(c, table: str, column: str) -> list[tuple[str, str]]:
    return [tuple(r) for r in c.execute(sqltext(
        "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
        "WHERE conrelid = to_regclass(:t) AND contype = 'c' "
        "AND pg_get_constraintdef(oid) LIKE :like ORDER BY 1"),
        {"t": f"public.{table}", "like": f"%({column} = ANY%"}).all()]


def _values(defn: str) -> set[str]:
    return set(re.findall(r"'([A-Z_]+)'::text", defn))


def _shape(c) -> dict:
    """Everything the migration creates or changes, as the catalog describes it."""
    tl = {"t": list(TABLES)}
    q = lambda sql, p=tl: [tuple(r) for r in c.execute(sqltext(sql), p).all()]  # noqa: E731
    return {
        "cols": q("SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default "
                  "FROM information_schema.columns WHERE table_schema='public' "
                  "AND table_name = ANY(:t) ORDER BY 1, 2"),
        "cons": q("SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) "
                  "FROM pg_constraint WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1, 2"),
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
        "fns": q("SELECT proname, prosrc, prosecdef FROM pg_proc "
                 "WHERE pronamespace = 'public'::regnamespace AND proname = ANY(:f) ORDER BY 1",
                 {"f": list(FUNCTIONS)}),
        "checks": {k: _checks(c, *k) for k in WIDENED},
    }


def _untouched(c) -> list:
    return c.execute(sqltext(
        "SELECT table_name, column_name, data_type, is_nullable, column_default "
        "FROM information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
        "ORDER BY 1, 2"), {"t": list(UNTOUCHED)}).all()


def _back_to_1_5_0(c, *, check_names=None) -> None:
    """Make this database look like 1.5.0: no #87 tables or functions, the old CHECKs. The old
    CHECKs get their default names unless `check_names` says otherwise (False = no CHECK). They
    are NOT VALID so diagrams other tests in this session created can stay put."""
    c.execute(sqltext("DROP TABLE " + ", ".join(TABLES) + " CASCADE"))
    for fn in FUNCTIONS:
        c.execute(sqltext(f"DROP FUNCTION {fn}()"))
    names = check_names or {}
    for (table, column), old in WIDENED.items():
        for name, _def in _checks(c, table, column):
            c.execute(sqltext(f'ALTER TABLE {table} DROP CONSTRAINT "{name}"'))
        name = names.get(table, f"{table}_{column}_check") if check_names is not False else None
        if name:
            values = ", ".join(f"'{v}'" for v in old)
            c.execute(sqltext(f'ALTER TABLE {table} ADD CONSTRAINT "{name}" '
                              f"CHECK ({column} IN ({values})) NOT VALID"))


def test_migration_builds_everything_twice_and_matches_schema_sql(app_client):
    with _owner().connect() as c:
        expected = _shape(c)
        before_untouched = _untouched(c)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_5_0(c)
            old = _shape(c)["checks"]
            assert all("DIAGRAM" not in d for k in old for _n, d in old[k])
            _apply(c)
            first = _shape(c)
            _apply(c)
            second = _shape(c)
            assert second == first, "a second run changed something"
            assert first == expected, "the migration and db/schema.sql disagree"
            assert _untouched(c) == before_untouched, "an existing table changed shape"
            for tbl in TABLES:
                for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                    assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, :p)"),
                                     {"t": tbl, "p": priv}).scalar(), (tbl, priv)
        finally:
            tx.rollback()


def test_widened_checks_keep_every_old_value_and_add_only_diagram(app_client):
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_5_0(c)
            _apply(c)
            for (table, column), old in WIDENED.items():
                (name, defn), = _checks(c, table, column)
                assert name == f"{table}_{column}_check"
                assert _values(defn) == set(old) | {"DIAGRAM"}, defn
        finally:
            tx.rollback()
    from api.domain import vocabularies
    assert set(vocabularies.DOCUMENT_TYPES) == set(OLD_TYPES) | {"DIAGRAM"}


@pytest.mark.parametrize("names", [
    {"documents": "doc_type_by_hand", "document_versions": "dv_format_by_hand"},
    False,   # a database that lost both CHECKs gets them back
])
def test_checks_are_found_by_definition_not_by_name(app_client, names):
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_5_0(c, check_names=names)
            _apply(c)
            for (table, column), old in WIDENED.items():
                (name, defn), = _checks(c, table, column)
                assert name == f"{table}_{column}_check"
                assert _values(defn) == set(old) | {"DIAGRAM"}
        finally:
            tx.rollback()


def test_existing_documents_survive_the_widening(app_client):
    from tests.test_34_privacy import _ok, _org, _person
    o = _org(app_client)
    owner = _person(app_client, o["h"])
    doc = _ok(app_client.post("/api/documents", headers=o["h"], json={
        "title": "Kept", "owner_person_id": owner, "content": "# x"}), 201)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_1_5_0(c)
            _apply(c)
            row = c.execute(sqltext("SELECT d.document_type, v.content_format, v.content "
                                    "FROM documents d JOIN document_versions v ON v.document_id=d.id "
                                    "WHERE d.id=:d"), {"d": doc["id"]}).one()
            assert tuple(row) == ("POLICY", "MARKDOWN", "# x")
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
    assert {"ix_dvs_file", "ix_ad_document", "ix_scd_document"} <= {r[0] for r in s["idx"]}
    assert {("document_version_snapshots", "trg_dvs_freeze"),
            ("document_version_labels", "trg_dvl_freeze"),
            ("document_version_labels", "trg_dvl_updated")} <= {(r[0], r[1]) for r in s["trg"]}
    assert [r[0] for r in s["fns"]] == sorted(FUNCTIONS) and not any(r[2] for r in s["fns"])


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_header_names_the_1_6_0_order():
    head = MIG.read_text().split("\n\n", 1)[0]
    assert "96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92" in head


def test_migration_alters_only_the_two_checked_tables_and_adds_no_view_or_permission(app_client):
    from _db import split_sql
    body = "\n".join(split_sql(MIG.read_text())).upper()
    assert not re.search(r"\b(CREATE|ALTER|DROP)\s+(OR\s+REPLACE\s+)?(MATERIALIZED\s+)?VIEW\b", body)
    assert "V_WORK_QUEUE" not in body and "SECURITY DEFINER" not in body
    assert "ROLE_PERMISSIONS" not in body and "LOOKUP_VALUES" not in body
    assert "FILES_PURPOSE_CHECK" not in body and "FREEZE_PUBLISHED_VERSION" not in body
    altered = {line.split()[2] for line in body.splitlines()
               if line.strip().startswith("ALTER TABLE ") and "%I" not in line}
    assert altered == {"DOCUMENTS", "DOCUMENT_VERSIONS"}, altered
    from api.core.permissions import MODULES
    assert not any("diagram" in m for m in MODULES)


def test_boot_sentinel_names_the_migration_for_every_table(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {tbl: h for tbl, _col, h in _REQUIRED_COLUMNS if tbl in TABLES}
    assert set(hints) == set(TABLES)
    assert all("87-network-diagrams.sql" in h for h in hints.values())


def test_boot_check_refuses_a_database_without_the_tables(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE document_version_labels RENAME COLUMN label TO label_x"))
    try:
        with pytest.raises(RuntimeError, match="87-network-diagrams.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE document_version_labels RENAME COLUMN label_x TO label"))
    _check_schema_drift()


def test_schema_section_sits_in_its_slot_before_views_and_the_rls_loop(app_client):
    schema = (REPO / "db" / "schema.sql").read_text()
    start = schema.index("-- ══ 1.6.0 #87 ══")
    # ends at the next section header, whatever it says (the 1.5.0 lesson)
    end = schema.index("\n-- ══ ", schema.index("\n", schema.index("══ 1.6.0 #87 ══ NETWORK")))
    section = schema[start:end]
    for tbl in TABLES:
        assert f"CREATE TABLE {tbl} (" in section, tbl
    for fn in FUNCTIONS:
        assert f"CREATE FUNCTION {fn}()" in section, fn
    assert schema.index("══ 1.5.0 #35 ══") < start < schema.index("-- VIEWS — the dashboard") \
        < schema.rindex("CREATE POLICY tenant_isolation ON %I")
    # the in-place CHECKs carry the tag on its own line above them
    for line in ("'REGISTER', 'RECORD', 'REPORT', 'TEMPLATE', 'SOA',",
                 "CHECK (content_format IN ('MARKDOWN', 'HTML', 'SHEET', 'DIAGRAM')),"):
        i = schema.index(line)
        above = schema[:i].rstrip().rsplit("\n", 3)[-3:]
        assert any(x.strip() == "-- [1.6.0 #87 widens]" for x in above), line
