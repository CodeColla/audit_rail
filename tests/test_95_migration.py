"""#95 — the hand migration db/migrations/95-vapt-context-severity.sql, on a real 1.5.0 database
upgraded through the 1.6.0 files that come before it (96, 91, 86, 85, 87, 93):

  • the backfill: `scanner_severity = severity` exactly, for every existing row of every grade,
    with nothing else in `vulnerabilities` or `vulnerability_occurrences` changed;
  • run twice: the second run changes nothing and prints nothing;
  • the four tables it touches match a fresh db/schema.sql build (columns, constraints, indexes,
    triggers, policies, grants, FORCE);
  • vuln_severity_rules has ENABLE + FORCE row-level security, tenant_isolation and app_rw grants;
  • refused as app_rw; header and apply order; no view or function; db/schema.sql section and
    in-place tags; boot sentinels name the file and refuse a database without it.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_93_vapt_custom_scope import _scratch_db
from tests.test_69_vulnerabilities import _owner

ROOT = Path(__file__).resolve().parent.parent
MIG = ROOT / "db" / "migrations" / "95-vapt-context-severity.sql"
TABLES = ("vulnerabilities", "vulnerability_occurrences", "vuln_scan_targets", "vuln_severity_rules")
NOW = "2026-12-01T00:00:00Z"


def _before_95() -> list[str]:
    from tests.test_160_upgrade import MIGRATIONS_160
    return MIGRATIONS_160[:MIGRATIONS_160.index(MIG.name)]


def _only(catalog: dict) -> dict:
    """The catalog limited to the tables #95 touches (constraints and indexes by their table)."""
    def keep(row):
        return bool(row) and str(row[0]).strip('"') in TABLES
    return {k: [r for r in rows if keep(r)] for k, rows in catalog.items()}


def _seed(c) -> dict[str, str]:
    tid, uid, scan = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())
    p = {"t": tid, "u": uid, "s": scan, "now": NOW}
    x = lambda sql, **kw: c.execute(sqltext(sql), {**p, **kw})  # noqa: E731
    x("INSERT INTO tenants (id, name, slug, status) VALUES (:t, 'M95', :sl, 'active')", sl=f"m95-{tid[:8]}")
    x("INSERT INTO users (id, email, full_name) VALUES (:u, :e, 'Owner')", e=f"o-{tid[:8]}@example.com")
    x("INSERT INTO vuln_scan_targets (tenant_id, name, kind, value, approved_by_user_id, approved_at) "
      "VALUES (:t, 'Edge', 'HOST', '198.51.100.46', :u, :now)")
    x("INSERT INTO vuln_scans (id, tenant_id, name, source, status, scan_date) "
      "VALUES (:s, :t, 'Import', 'IMPORT_NUCLEI', 'COMPLETED', :now)")
    want = {}
    for i, sev in enumerate(("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "INFO")):
        vid = str(uuid.uuid4())
        want[vid] = sev
        x("INSERT INTO vulnerabilities (id, tenant_id, fingerprint, title, rule_source, rule_id, "
          "severity, ip_address, port, first_seen_at, last_seen_at, last_scan_id, sla_due_at) VALUES "
          "(:v, :t, :fp, :ti, 'naabu', 'open-port', :sev, '198.51.100.46', :port, :now, :now, :s, :now)",
          v=vid, fp=f"fp95-{i}", ti=f"Finding {i}", sev=sev, port=20 + i)
        x("INSERT INTO vulnerability_occurrences (tenant_id, vulnerability_id, scan_id, seen_at, severity) "
          "VALUES (:t, :v, :s, :now, :sev)", v=vid, sev=sev)
    return want


def _rows(c, table: str, cols: str) -> list[tuple]:
    return sorted(tuple(r) for r in c.execute(sqltext(f"SELECT {cols} FROM {table}")).all())


def test_migration_on_a_1_5_0_database_backfills_twice_silently_and_matches_schema_sql(app_client):
    from tests.test_160_upgrade import MIGRATIONS, SCHEMA, SCHEMA_150, _build, _catalog, _run
    admin, name, eng = _scratch_db("95_mig")
    fresh_admin, fresh_name, fresh = _scratch_db("95_fresh")
    try:
        _build(eng, SCHEMA_150.read_text())
        _build(fresh, SCHEMA.read_text())
        with eng.begin() as c:
            for m in _before_95():
                _run(c, (MIGRATIONS / m).read_text())
            want = _seed(c)
            # updated_at is checked too: the backfill must not fire the updated_at trigger
            c.execute(sqltext("ALTER TABLE vulnerabilities DISABLE TRIGGER trg_vulnerabilities_updated"))
            c.execute(sqltext("UPDATE vulnerabilities SET updated_at = :n"), {"n": NOW})
            c.execute(sqltext("ALTER TABLE vulnerabilities ENABLE TRIGGER trg_vulnerabilities_updated"))
            old_cols = ("id, tenant_id, fingerprint, title, rule_source, rule_id, severity, ip_address, "
                        "port, first_seen_at, last_seen_at, last_scan_id, sla_due_at, status, times_seen, "
                        "updated_at")
            before_v = _rows(c, "vulnerabilities", old_cols)
            before_o = _rows(c, "vulnerability_occurrences", "vulnerability_id, scan_id, seen_at, severity")
            before_t = _rows(c, "vuln_scan_targets", "id, tenant_id, name, kind, value")
            assert c.execute(sqltext("SELECT count(*) FROM information_schema.columns "
                                     "WHERE table_name = 'vulnerabilities' AND column_name = 'scanner_severity'")
                             ).scalar() == 0
        with eng.begin() as c:
            _run(c, MIG.read_text())
        notices: list[str] = []
        with eng.begin() as c:
            first = _catalog(c)
            data_first = (_rows(c, "vulnerabilities", "id, severity, scanner_severity, severity_source, "
                                "severity_rule_id, severity_reason, severity_adjusted_at, rule_tags"),
                          _rows(c, "vulnerability_occurrences", "vulnerability_id, adjusted_severity, "
                                "severity_rule_id, severity_reason"),
                          _rows(c, "vuln_scan_targets", "id, exposure"))
            raw = c.connection.driver_connection
            raw.add_notice_handler(lambda d: notices.append(d.message_primary))
            _run(c, MIG.read_text())
            assert _catalog(c) == first
        assert notices == [], notices                                   # the rerun prints nothing
        with eng.begin() as c:
            # the backfill, exactly, and nothing else moved
            got = dict(c.execute(sqltext("SELECT id, scanner_severity FROM vulnerabilities")).all())
            assert got == want
            assert c.execute(sqltext("SELECT count(*) FROM vulnerabilities WHERE scanner_severity IS DISTINCT "
                                     "FROM severity")).scalar() == 0
            assert set(c.execute(sqltext("SELECT DISTINCT severity_source FROM vulnerabilities")).scalars()) == {"SCANNER"}
            assert c.execute(sqltext("SELECT count(*) FROM vulnerabilities WHERE severity_rule_id IS NOT NULL "
                                     "OR severity_reason IS NOT NULL OR severity_adjusted_at IS NOT NULL "
                                     "OR rule_tags <> '{}'")).scalar() == 0
            assert c.execute(sqltext("SELECT count(*) FROM vulnerability_occurrences WHERE adjusted_severity "
                                     "IS NOT NULL OR severity_rule_id IS NOT NULL")).scalar() == 0
            assert c.execute(sqltext("SELECT count(*) FROM vuln_scan_targets WHERE exposure IS NOT NULL")).scalar() == 0
            assert _rows(c, "vulnerabilities", old_cols) == before_v
            assert c.execute(sqltext("SELECT tgenabled FROM pg_trigger WHERE tgrelid = 'public.vulnerabilities'::regclass "
                                     "AND tgname = 'trg_vulnerabilities_updated'")).scalar() == "O"
            assert _rows(c, "vulnerability_occurrences", "vulnerability_id, scan_id, seen_at, severity") == before_o
            assert _rows(c, "vuln_scan_targets", "id, tenant_id, name, kind, value") == before_t
            assert (_rows(c, "vulnerabilities", "id, severity, scanner_severity, severity_source, "
                          "severity_rule_id, severity_reason, severity_adjusted_at, rule_tags"),
                    _rows(c, "vulnerability_occurrences", "vulnerability_id, adjusted_severity, "
                          "severity_rule_id, severity_reason"),
                    _rows(c, "vuln_scan_targets", "id, exposure")) == data_first
            assert c.execute(sqltext("SELECT count(*) FROM vuln_severity_rules")).scalar() == 0  # seeded lazily
            # the new CHECKs and the composite FK bite
            tid = c.execute(sqltext("SELECT tenant_id FROM vulnerabilities LIMIT 1")).scalar()
            vid = next(iter(want))
            for bad in ("UPDATE vulnerabilities SET severity_source = 'MANUAL' WHERE id = :v",
                        "UPDATE vulnerabilities SET severity_source = 'GUESS' WHERE id = :v",
                        "UPDATE vulnerabilities SET scanner_severity = NULL WHERE id = :v",
                        "UPDATE vulnerabilities SET severity_rule_id = 'no-such-rule' WHERE id = :v",
                        "UPDATE vulnerability_occurrences SET adjusted_severity = 'BAD' WHERE vulnerability_id = :v",
                        "UPDATE vuln_scan_targets SET exposure = 'SPACE'"):
                with pytest.raises(Exception), c.begin_nested():
                    c.execute(sqltext(bad), {"v": vid})
            for bad_rule in ("'SET', 'SEVERE'", "'DOUBLE', 'HIGH'"):
                with pytest.raises(Exception), c.begin_nested():
                    c.execute(sqltext("INSERT INTO vuln_severity_rules (tenant_id, name, action, target_severity) "
                                      f"VALUES (:t, 'x', {bad_rule})"), {"t": tid})
            with pytest.raises(Exception), c.begin_nested():
                c.execute(sqltext("INSERT INTO vuln_severity_rules (tenant_id, name, action, target_severity, "
                                  "is_builtin) VALUES (:t, 'x', 'SET', 'HIGH', true)"), {"t": tid})
            rid = c.execute(sqltext("INSERT INTO vuln_severity_rules (tenant_id, name, action, target_severity, "
                                    "conditions) VALUES (:t, 'ok', 'SET', 'HIGH', '{\"ports\": [22]}') "
                                    "RETURNING id"), {"t": tid}).scalar()
            c.execute(sqltext("UPDATE vulnerabilities SET severity_rule_id = :r, severity_source = 'RULE' "
                              "WHERE id = :v"), {"r": rid, "v": vid})
            c.execute(sqltext("DELETE FROM vuln_severity_rules WHERE id = :r"), {"r": rid})
            assert c.execute(sqltext("SELECT severity_rule_id FROM vulnerabilities WHERE id = :v"),
                             {"v": vid}).scalar() is None                  # SET NULL (severity_rule_id)
            c.execute(sqltext("UPDATE vulnerabilities SET severity_source = 'MANUAL', severity_reason = 'why' "
                              "WHERE id = :v"), {"v": vid})
        with fresh.connect() as c:
            expected = _catalog(c)
        assert _only(first) == _only(expected)
        mine = _only(first)
        assert mine["columns"] and mine["constraints"] and mine["policies"] and mine["indexes"]
        assert ("vuln_severity_rules", True, True) in first["rls"]
    finally:
        eng.dispose()
        fresh.dispose()
        for adm, n in ((admin, name), (fresh_admin, fresh_name)):
            with adm.connect() as c:
                c.execute(sqltext(f'DROP DATABASE IF EXISTS "{n}"'))
            adm.dispose()


def test_the_rules_table_has_force_rls_policy_and_grants(app_client):
    with _owner().connect() as c:
        rel = c.execute(sqltext("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE relname = 'vuln_severity_rules'")).one()
        assert tuple(rel) == (True, True)
        pol = c.execute(sqltext("SELECT qual, with_check FROM pg_policies WHERE tablename = "
                                "'vuln_severity_rules' AND policyname = 'tenant_isolation'")).one()
        assert "current_tenant()" in pol[0] and "current_tenant()" in pol[1]
        for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
            assert c.execute(sqltext(f"SELECT has_table_privilege('app_rw', 'vuln_severity_rules', '{priv}')")).scalar()
        idx = set(c.execute(sqltext("SELECT indexname FROM pg_indexes WHERE tablename IN "
                                    "('vulnerabilities', 'vuln_severity_rules')")).scalars())
        assert {"ix_vuln_scanner_severity", "ix_vuln_severity_rules_order"} <= idx


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from _db import split_sql
    from api.core.database import engine
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_header_order_and_no_view_or_function():
    body = MIG.read_text()
    assert "1.5.0 database" in body and "SCHEMA OWNER" in body
    assert "96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92" in body
    upper = "\n".join(line for line in body.upper().splitlines() if not line.lstrip().startswith("--"))
    for forbidden in ("CREATE VIEW", "CREATE OR REPLACE VIEW", "CREATE FUNCTION", "SECURITY DEFINER",
                      "DROP TABLE", "DROP COLUMN", "DELETE FROM"):
        assert forbidden not in upper, forbidden
    # the only data write is the backfill of the new column
    updates = [line.strip() for line in upper.splitlines() if line.strip().startswith("UPDATE ")]
    assert updates == ["UPDATE VULNERABILITIES SET SCANNER_SEVERITY = SEVERITY WHERE SCANNER_SEVERITY IS NULL;"]


def test_schema_sql_section_and_in_place_tags():
    schema = (ROOT / "db" / "schema.sql").read_text()
    start = schema.index("-- ══ 1.6.0 #95 ══")
    assert schema.index("-- ══ 1.6.0 #97 ══") < start < schema.index("-- ══ 1.6.0 #92 ══") \
        < schema.index("-- VIEWS — the dashboard")
    assert "(reserved)" not in schema[start:schema.index("\n", start)]
    section = schema[start:schema.index("-- ══ 1.6.0 #92 ══")]
    assert "CREATE TABLE vuln_severity_rules" in section and "FORCE ROW LEVEL SECURITY" in section
    assert schema.count("\n    -- [1.6.0 #95 columns]") == 3
    for table, col in (("vuln_scan_targets", "exposure"), ("vulnerabilities", "scanner_severity"),
                       ("vulnerability_occurrences", "adjusted_severity")):
        block = schema[schema.index(f"CREATE TABLE {table} ("):]
        block = block[:block.index("\n);")]
        assert "-- [1.6.0 #95 columns]" in block and f"\n    {col} " in block


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in (("vulnerabilities", "scanner_severity"), ("vuln_severity_rules", "conditions"),
                ("vuln_scan_targets", "exposure")):
        assert MIG.name in hints[key]
    for table, col in (("vuln_severity_rules", "conditions"), ("vuln_scan_targets", "exposure")):
        with _owner().begin() as c:
            c.execute(sqltext(f"ALTER TABLE {table} RENAME COLUMN {col} TO {col}_x"))
        try:
            with pytest.raises(RuntimeError, match=MIG.name):
                _check_schema_drift()
        finally:
            with _owner().begin() as c:
                c.execute(sqltext(f"ALTER TABLE {table} RENAME COLUMN {col}_x TO {col}"))
