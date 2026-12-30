"""1.6.0 upgrade: a real 1.5.0 database, holding data in two organisations, upgraded by the 1.6.0
migrations equals a fresh db/schema.sql build, and keeps every existing row.

  • tests/fixtures/schema-1.5.0.sql is db/schema.sql exactly as released in 1.5.0 (commit 0253452),
    pinned by its git blob id so a stray edit cannot quietly move the starting point.
  • Two throwaway databases on the test server, both dropped afterwards: `<test db>_160_upgrade`
    (1.5.0 schema + 25 + 33, data, then MIGRATIONS_160 twice) and `<test db>_160_fresh`
    (db/schema.sql + 25 + 33). Their whole public catalogs must match.
  • No role is created: 25 reuses the cluster-wide app_rw the session fixture already made.

Each 1.6.0 branch appends its file to its own MIGRATIONS_160 slot. A migration that rewrites
existing data on purpose (for instance #97's bundled Fleet interval) lists that table and column in
INTENDED_CHANGES rather than weakening the row comparison.
"""

from __future__ import annotations

import hashlib
import uuid
from collections import Counter
from pathlib import Path

from sqlalchemy import create_engine, text as sqltext
from sqlalchemy.engine import make_url

REPO = Path(__file__).resolve().parent.parent
SCHEMA = REPO / "db" / "schema.sql"
SCHEMA_150 = REPO / "tests" / "fixtures" / "schema-1.5.0.sql"
# `git rev-parse 0253452:db/schema.sql`, recomputed below without git.
SCHEMA_150_BLOB = "f7257e211bb6d98edf04aa3524db4afb90d5b737"
MIGRATIONS = REPO / "db" / "migrations"
BASE_MIGRATIONS = ("25-row-level-security.sql", "33-trust-center.sql")

# In the 1.6.0 order (PLAN.md section 3). Empty in Wave 0.
MIGRATIONS_160: list[str] = [
    # [1.6.0 #96]
    "96-agent-relay-transport.sql",
    # [1.6.0 #91]
    "91-cyber-calendar-events.sql",
    # [1.6.0 #86]
    "86-isms-scope-profile.sql",
    # [1.6.0 #85]
    "85-access-register.sql",
    # [1.6.0 #87]
    "87-network-diagrams.sql",
    # [1.6.0 #93]
    "93-vapt-custom-scope.sql",
    # [1.6.0 #97]
    "97-servers-polish.sql",
    # [1.6.0 #95]
    "95-vapt-context-severity.sql",
    # [1.6.0 #92]
    "92-custom-fleet-checks.sql",
]

# 1.5.0 tables whose existing rows must survive the upgrade. Only the columns the table had in
# 1.5.0 are compared, so a branch that adds a column does not have to touch this list.
TRACKED = ("tenants", "users", "tenant_members", "roles", "role_permissions", "lookup_values",
           "people", "assets", "documents", "document_versions", "frameworks", "framework_clauses",
           "statements_of_applicability", "applicability_statements", "connectors",
           "integration_hosts", "agent_enrollments", "vuln_scan_targets", "vuln_scan_schedules",
           "vuln_scans", "vulnerabilities", "vulnerability_occurrences")

# {table: {column, ...}} that a 1.6.0 migration deliberately rewrites in existing rows.
INTENDED_CHANGES: dict[str, set[str]] = {
    "connectors": {"sync_interval_minutes"},                       # [1.6.0 #97]
}

# Tables a 1.6.0 migration may add rows to (a vocabulary seed for existing organisations, e.g.
# #91's calendar_event_category). Every 1.5.0 row must still be there, unchanged.
ROWS_MAY_BE_ADDED = {"lookup_values"}

# (table, SQL predicate) for rows a 1.6.0 migration deliberately ADDS to an existing table (a
# backfill). Only those rows are left out of the comparison; every 1.5.0 row is still compared.
INTENDED_ADDITIONS: list[tuple[str, str]] = [
    ("role_permissions", "module = 'access_register'"),             # [1.6.0 #85]
    ("lookup_values", "kind = 'application_category'"),             # [1.6.0 #85]
    ("role_permissions", "module = 'control_tests' AND action IN ('add', 'delete')"),  # [1.6.0 #92]
]

NOW = "2026-12-01T00:00:00Z"


def _statements(src: str) -> list[str]:
    from _db import split_sql
    return split_sql(src)


def _run(c, src: str) -> None:
    for stmt in _statements(src):
        c.execute(sqltext(stmt))


def _apply_160(c) -> None:
    for name in MIGRATIONS_160:
        _run(c, (MIGRATIONS / name).read_text())


def _build(engine, schema_sql: str) -> None:
    with engine.begin() as c:
        _run(c, schema_sql)
        for name in BASE_MIGRATIONS:
            _run(c, (MIGRATIONS / name).read_text())


def _catalog(c) -> dict:
    """The whole public catalog, as the server describes it. Database names never appear in it,
    so two databases built the same way compare equal."""
    q = lambda sql: [tuple(r) for r in c.execute(sqltext(sql)).all()]  # noqa: E731
    pub = "JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = 'public'"
    return {
        "relations": q(f"SELECT c.relname, c.relkind, c.reloptions FROM pg_class c {pub} "
                       "WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f') ORDER BY 1"),
        "columns": q("SELECT table_name, column_name, data_type, udt_name, is_nullable, "
                     "column_default, character_maximum_length, numeric_precision, numeric_scale, "
                     "is_identity, is_generated, generation_expression, collation_name "
                     "FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 1, 2"),
        "constraints": q("SELECT conrelid::regclass::text, conname, contype, pg_get_constraintdef(oid) "
                         "FROM pg_constraint WHERE connamespace = 'public'::regnamespace "
                         "ORDER BY 1, 2"),
        "indexes": q("SELECT tablename, indexname, indexdef FROM pg_indexes "
                     "WHERE schemaname = 'public' ORDER BY 1, 2"),
        "triggers": q("SELECT tgrelid::regclass::text, tgname, tgenabled, pg_get_triggerdef(oid) "
                      "FROM pg_trigger WHERE NOT tgisinternal "
                      "AND tgrelid::regclass::text NOT LIKE 'pg_%' ORDER BY 1, 2"),
        "rls": q(f"SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c {pub} "
                 "WHERE c.relkind IN ('r', 'p') ORDER BY 1"),
        "policies": q("SELECT tablename, policyname, permissive, roles::text, cmd, qual, with_check "
                      "FROM pg_policies WHERE schemaname = 'public' ORDER BY 1, 2"),
        "grants": q("SELECT c.relname, "
                    "CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END, "
                    f"a.privilege_type, a.is_grantable FROM pg_class c {pub}, aclexplode(c.relacl) a "
                    "ORDER BY 1, 2, 3"),
        "function_grants": q("SELECT p.proname, pg_get_function_identity_arguments(p.oid), "
                             "CASE a.grantee WHEN 0 THEN 'PUBLIC' ELSE a.grantee::regrole::text END, "
                             "a.privilege_type FROM pg_proc p, aclexplode(p.proacl) a "
                             "WHERE p.pronamespace = 'public'::regnamespace ORDER BY 1, 2, 3, 4"),
        "schema_acl": q("SELECT nspacl::text FROM pg_namespace WHERE nspname = 'public'"),
        "default_acl": q("SELECT defaclrole::regrole::text, defaclobjtype, defaclacl::text "
                         "FROM pg_default_acl ORDER BY 1, 2"),
        "views": q(f"SELECT c.relname, pg_get_viewdef(c.oid, true) FROM pg_class c {pub} "
                   "WHERE c.relkind IN ('v', 'm') ORDER BY 1"),
        "functions": q("SELECT p.proname, pg_get_function_identity_arguments(p.oid), p.prosrc, "
                       "p.prosecdef, p.provolatile, p.proconfig::text FROM pg_proc p "
                       "WHERE p.pronamespace = 'public'::regnamespace ORDER BY 1, 2"),
        "types": q("SELECT t.typname, t.typtype, pg_catalog.format_type(t.typbasetype, t.typtypmod) "
                   "FROM pg_type t WHERE t.typnamespace = 'public'::regnamespace "
                   "AND t.typtype IN ('d', 'e') ORDER BY 1"),
    }


def _seed_1_5_0(c) -> None:
    """1.5.0 data in two organisations, touching every table a 1.6.0 migration alters or reads."""
    for i in range(2):
        tid, uid, mid, pid = (str(uuid.uuid4()) for _ in range(4))
        p = {"t": tid, "u": uid, "m": mid, "p": pid, "now": NOW, "i": i}
        x = lambda sql, **kw: c.execute(sqltext(sql), {**p, **kw})  # noqa: E731
        x("INSERT INTO tenants (id, name, slug, status) VALUES (:t, :n, :s, 'active')",
          n=f"Upgrade Org {i}", s=f"upgrade-org-{i}-{uuid.uuid4().hex[:6]}")
        x("INSERT INTO users (id, email, full_name) VALUES (:u, :e, 'Owner')",
          e=f"owner-{i}-{uuid.uuid4().hex[:6]}@example.com")
        x("INSERT INTO tenant_members (id, tenant_id, user_id, role) VALUES (:m, :t, :u, 'admin')")
        for role in ("Admin", "Editor", "Viewer", "Custom"):
            rid = str(uuid.uuid4())
            x("INSERT INTO roles (id, tenant_id, name, is_system) VALUES (:r, :t, :n, :s)",
              r=rid, n=role, s=0 if role == "Custom" else 1)
            for module, action in (("control_tests", "view"), ("documents", "edit"),
                                   ("vulnerabilities", "approve"), ("access_reviews", "view"),
                                   ("soa", "edit")):
                x("INSERT INTO role_permissions (role_id, module, action) VALUES (:r, :mo, :a)",
                  r=rid, mo=module, a=action)
        x("INSERT INTO lookup_values (tenant_id, kind, value) VALUES "
          "(:t, 'task_category', 'Our own wording'), (:t, 'document_classification', 'Internal')")
        x("INSERT INTO people (id, tenant_id, full_name, email) VALUES (:p, :t, 'Asha', :e)",
          e=f"asha-{i}@example.com")
        aid = str(uuid.uuid4())
        x("INSERT INTO assets (id, tenant_id, name, criticality, owner_person_id) "
          "VALUES (:a, :t, 'Core switch', 'HIGH', :p)", a=aid)
        did = str(uuid.uuid4())
        x("INSERT INTO documents (id, tenant_id, title, document_type, owner_person_id) "
          "VALUES (:d, :t, 'Network security policy', 'POLICY', :p)", d=did)
        x("INSERT INTO document_versions (tenant_id, document_id, major, minor, content, "
          "content_format, status, published_at) VALUES "
          "(:t, :d, 1, 0, '# Network', 'MARKDOWN', 'PUBLISHED', :now), "
          "(:t, :d, 1, 1, '# Network v1.1', 'MARKDOWN', 'DRAFT', NULL)", d=did)
        fid, cid, sid = (str(uuid.uuid4()) for _ in range(3))
        x("INSERT INTO frameworks (id, tenant_id, code, name) VALUES (:f, :t, 'ISO27001-2022', 'ISO')",
          f=fid)
        x("INSERT INTO framework_clauses (id, tenant_id, framework_id, ref, title) "
          "VALUES (:c, :t, :f, 'A.8.20', 'Networks security')", c=cid, f=fid)
        x("INSERT INTO statements_of_applicability (id, tenant_id, name, framework_id) "
          "VALUES (:s, :t, 'SoA', :f)", s=sid, f=fid)
        x("INSERT INTO applicability_statements (tenant_id, soa_id, clause_id, applicable) "
          "VALUES (:t, :s, :c, true)", s=sid, c=cid)
        conn_id, host_id = str(uuid.uuid4()), str(uuid.uuid4())
        x("INSERT INTO connectors (id, tenant_id, connector_type, name) VALUES (:c, :t, 'fleet', 'Fleet')",
          c=conn_id)
        x("INSERT INTO integration_hosts (id, tenant_id, connector_id, source_type, external_id, "
          "hostname, asset_id) VALUES (:h, :t, :c, 'fleet', :e, 'web-01', :a)",
          h=host_id, c=conn_id, e=f"host-{i}", a=aid)
        x("INSERT INTO agent_enrollments (tenant_id, connector_id, label, package_os) "
          "VALUES (:t, :c, 'Branch office', 'DEB')", c=conn_id)
        tgt, sch, scan, vid = (str(uuid.uuid4()) for _ in range(4))
        x("INSERT INTO vuln_scan_targets (id, tenant_id, name, kind, value, approved_by_user_id, "
          "approved_at) VALUES (:g, :t, 'Edge', 'HOST', '192.0.2.10', :u, :now)", g=tgt)
        x("INSERT INTO vuln_scan_schedules (id, tenant_id, name, profile, frequency, next_run_at) "
          "VALUES (:s, :t, 'Monthly edge', 'PORTS', 'MONTHLY', :now)", s=sch)
        x("INSERT INTO vuln_scans (id, tenant_id, name, source, profile, status, scan_date) "
          "VALUES (:s, :t, 'Edge scan', 'BUNDLED_VAPT', 'FULL', 'COMPLETED', :now)", s=scan)
        x("INSERT INTO vulnerabilities (id, tenant_id, fingerprint, title, rule_source, severity, "
          "host, port, first_seen_at, last_seen_at, last_scan_id, integration_host_id) VALUES "
          "(:v, :t, :fp, 'TLS 1.0 enabled', 'nuclei', 'MEDIUM', '192.0.2.10', 443, :now, :now, "
          ":s, :h)", v=vid, fp=f"fp-{i}", s=scan, h=host_id)
        x("INSERT INTO vulnerability_occurrences (tenant_id, vulnerability_id, scan_id, seen_at, "
          "severity) VALUES (:t, :v, :s, :now, 'MEDIUM')", v=vid, s=scan)


def _columns(c, table: str) -> list[str]:
    return list(c.execute(sqltext(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = 'public' "
        "AND table_name = :t ORDER BY ordinal_position"), {"t": table}).scalars())


def _rows(c, table: str, columns: list[str]) -> list[tuple]:
    keep = [col for col in columns if col not in INTENDED_CHANGES.get(table, set())]
    cols = ", ".join(f'"{col}"::text' for col in keep)
    added = [pred for tbl, pred in INTENDED_ADDITIONS if tbl == table]
    where = f" WHERE NOT ({' OR '.join(f'({p})' for p in added)})" if added else ""
    return sorted(tuple(r) for r in c.execute(sqltext(f'SELECT {cols} FROM "{table}"{where}')).all())


def test_the_1_5_0_fixture_is_the_released_schema():
    data = SCHEMA_150.read_bytes()
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
    assert blob == SCHEMA_150_BLOB, "tests/fixtures/schema-1.5.0.sql is not db/schema.sql at 0253452"


def test_migrations_160_are_listed_in_order_and_exist():
    order = ["96", "91", "86", "85", "87", "93", "97", "95", "92"]
    numbers = [name.split("-", 1)[0] for name in MIGRATIONS_160]
    assert numbers == [n for n in order if n in numbers], numbers
    assert all((MIGRATIONS / name).is_file() for name in MIGRATIONS_160)


def test_upgrade_from_a_1_5_0_database(app_client):
    from api.core.database import owner_engine
    from api.main import _REQUIRED_COLUMNS
    url = make_url(owner_engine.url.render_as_string(hide_password=False))
    names = {"up": f"{url.database}_160_upgrade", "fresh": f"{url.database}_160_fresh"}
    assert all("test" in n and n != "sr_auditrail" for n in names.values())
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        for n in names.values():
            c.execute(sqltext(f'DROP DATABASE IF EXISTS "{n}"'))
            c.execute(sqltext(f'CREATE DATABASE "{n}"'))
    up = create_engine(url.set(database=names["up"]))
    fresh = create_engine(url.set(database=names["fresh"]))
    try:
        _build(up, SCHEMA_150.read_text())
        _build(fresh, SCHEMA.read_text())
        with up.begin() as c:
            _seed_1_5_0(c)
            columns = {tbl: _columns(c, tbl) for tbl in TRACKED}
            assert all(columns.values()), [t for t, cols in columns.items() if not cols]
            before = {tbl: _rows(c, tbl, columns[tbl]) for tbl in TRACKED}
            assert all(len(before[t]) >= 2 for t in TRACKED), {t: len(r) for t, r in before.items()}

        with up.begin() as c:
            _apply_160(c)
            first = _catalog(c)
        with up.begin() as c:
            _apply_160(c)
            second = _catalog(c)
        assert second == first, "a second run of the 1.6.0 migrations changed the catalog"

        with up.connect() as c:
            for tbl in TRACKED:
                after = _rows(c, tbl, columns[tbl])
                if tbl in ROWS_MAY_BE_ADDED:
                    missing = Counter(before[tbl]) - Counter(after)
                    assert not missing, f"existing rows of {tbl} changed: {sorted(missing)[:3]}"
                else:
                    assert after == before[tbl], f"existing rows of {tbl} changed"
            present = {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT table_name, column_name FROM information_schema.columns "
                "WHERE table_schema = 'public'"))}
            unprotected = c.execute(sqltext(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'tenant_id' "
                "WHERE n.nspname = 'public' AND c.relkind = 'r' AND NOT c.relrowsecurity"
            )).scalars().all()
        with fresh.connect() as c:
            expected = _catalog(c)
        for key in expected:
            assert second[key] == expected[key], f"upgraded 1.5.0 database differs from schema.sql on {key}"
        # what main.py checks at boot: every sentinel column, RLS on every tenant table
        assert [(t, col) for t, col, _h in _REQUIRED_COLUMNS if (t, col) not in present] == []
        assert unprotected == []
    finally:
        up.dispose()
        fresh.dispose()
        with admin.connect() as c:
            for n in names.values():
                c.execute(sqltext(f'DROP DATABASE IF EXISTS "{n}"'))
        admin.dispose()
