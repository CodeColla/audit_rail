"""#34 — db/migrations/34-privacy-ropa-dpia-dsr.sql.

  • On the test database: drop the #34 objects (back to 1.4.0), run the file twice, and the catalog
    (tables, columns, constraints, indexes, triggers, RLS, policies, the two functions and
    v_work_queue) equals the fresh db/schema.sql build; the second run changes nothing.
  • A real upgrade: a separate database built from the 1.4.0 schema (schema.sql minus the #34
    section and view branches), holding 1.4.0 data in two organisations, then 34 twice. No
    existing row changes, the whole public catalog then equals a fresh schema.sql build, and the
    boot checks are satisfied.
  • Refused as app_rw; ENABLE + FORCE + tenant_isolation + grants on all thirteen tables; system
    roles only are backfilled (exactly SYSTEM_ROLES); the six lookup lists equal vocabularies.KINDS
    and are seeded once; boot sentinels name the file; the section sits before the RLS loop;
    v_work_queue keeps its fourteen branches and security_invoker.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text as sqltext
from sqlalchemy.engine import make_url

from tests.test_rbac import _signup

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "34-privacy-ropa-dpia-dsr.sql"
SCHEMA = REPO / "db" / "schema.sql"
TABLES = ("privacy_deadline_policies", "processing_activities", "processing_activity_data_items",
          "processing_activity_third_parties", "dpias", "dpia_answers", "dpia_evidence",
          "dpia_risks", "dpia_findings", "rights_requests", "rights_request_events",
          "rights_request_evidence", "rights_request_deadline_marks")
FUNCTIONS = ("dpia_freeze_decided", "dpia_answers_freeze")
LOOKUP_KINDS = ("privacy_legal_basis", "rights_request_type", "rights_request_channel",
                "data_subject_category", "personal_data_category", "transfer_mechanism")
SECTION_START = "-- ══ 1.5.0 #34 ══ (reserved)\n"
SECTION_END = "-- ══ 1.5.0 #35 ══ (reserved)"
BRANCH_MARK = "  -- [1.5.0 #34 v_work_queue branches]\n"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _statements(path_or_text) -> list[str]:
    from _db import split_sql
    src = path_or_text.read_text() if isinstance(path_or_text, Path) else path_or_text
    return split_sql(src)


def _apply(conn):
    for stmt in _statements(MIG):
        conn.execute(sqltext(stmt))


def _schema_14() -> str:
    """db/schema.sql as it was at 1.4.0: without the #34 section and the three view branches."""
    s = SCHEMA.read_text()
    start, end = s.index(SECTION_START), s.index(SECTION_END)
    s = s[:start + len(SECTION_START)] + "\n\n" + s[end:]
    b = s.index(BRANCH_MARK)
    return s[:b + len(BRANCH_MARK)] + s[s.index(") q;", b):]


def _view_14() -> str:
    s = _schema_14()
    start = s.index("CREATE VIEW v_work_queue")
    return s[start:s.index(") q;", start) + len(") q;")]


def _shape(c, tables=TABLES) -> dict:
    """Everything the migration is supposed to create, as the catalog describes it."""
    t = {"t": list(tables)}
    q = lambda sql: [tuple(r) for r in c.execute(sqltext(sql), t).all()]  # noqa: E731
    return {
        "cols": q("SELECT table_name, column_name, data_type, udt_name, is_nullable, column_default "
                  "FROM information_schema.columns WHERE table_schema='public' "
                  "AND table_name = ANY(:t) ORDER BY 1, 2"),
        "cons": q("SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
                  "WHERE conrelid::regclass::text = ANY(:t) ORDER BY 1, 2, 3"),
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
        "fn": [tuple(r) for r in c.execute(sqltext(
            "SELECT proname, prosrc, prosecdef, provolatile FROM pg_proc "
            "WHERE proname = ANY(:f) ORDER BY 1"), {"f": list(FUNCTIONS)}).all()],
        "view": [tuple(r) for r in c.execute(sqltext(
            "SELECT pg_get_viewdef('v_work_queue'::regclass, true), "
            "(SELECT reloptions FROM pg_class WHERE oid = 'v_work_queue'::regclass), "
            "has_table_privilege('app_rw', 'v_work_queue', 'SELECT')")).all()],
    }


def _back_to_14(c):
    """Turn the session database into a 1.4.0 one inside the caller's transaction."""
    c.execute(sqltext("DROP TABLE " + ", ".join(TABLES) + " CASCADE"))   # takes v_work_queue too
    c.execute(sqltext("DROP FUNCTION dpia_freeze_decided(), dpia_answers_freeze()"))
    c.execute(sqltext(_view_14()))
    c.execute(sqltext("GRANT SELECT ON v_work_queue TO app_rw"))
    c.execute(sqltext("DELETE FROM role_permissions WHERE module='privacy'"))
    c.execute(sqltext("DELETE FROM lookup_values WHERE kind = ANY(:k)"), {"k": list(LOOKUP_KINDS)})
    assert c.execute(sqltext("SELECT to_regclass('public.dpias')")).scalar() is None
    assert "rights_request" not in c.execute(sqltext(
        "SELECT pg_get_viewdef('v_work_queue'::regclass)")).scalar()


def test_migration_builds_everything_twice_and_matches_schema_sql(app_client):
    with _owner().connect() as c:
        expected = _shape(c)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _back_to_14(c)
            _apply(c)
            first = _shape(c)
            _apply(c)
            assert _shape(c) == first, "a second run changed something"
            for key in expected:
                assert first[key] == expected[key], f"the migration and db/schema.sql disagree on {key}"
        finally:
            tx.rollback()


def test_rls_policies_grants_and_triggers_on_all_thirteen_tables(app_client):
    with _owner().connect() as c:
        s = _shape(c)
    assert s["rls"] == [(t, True, True) for t in sorted(TABLES)]
    assert {r[0] for r in s["pol"]} == set(TABLES)
    assert all(r[1] == "tenant_isolation" and "current_tenant()" in r[3]
               and "current_tenant()" in r[4] for r in s["pol"])
    assert {(r[0], r[1]) for r in s["grants"]} == {
        (t, p) for t in TABLES for p in ("DELETE", "INSERT", "SELECT", "UPDATE")}
    trg = {(r[0], r[1]) for r in s["trg"]}
    assert {("dpias", "trg_dpias_freeze"), ("dpias", "trg_dpias_updated"),
            ("dpia_answers", "trg_dpia_answers_freeze"),
            ("rights_request_events", "trg_rre_immutable"),
            ("processing_activities", "trg_processing_activities_updated"),
            ("rights_requests", "trg_rights_requests_updated")} <= trg
    idx = {r[0] for r in s["idx"]}
    assert {"ix_pa_tenant_status", "ix_pa_review", "ix_padi_item", "ix_patp_tp", "ix_dpias_status",
            "ix_dpias_pa", "uq_dpias_successor", "ix_dpe_ev", "ix_dpr_risk", "ix_dpf_finding",
            "ix_rr_open_due", "ix_rr_assignee", "ix_rre_request", "ix_rrev_ev"} <= idx
    # plain plpgsql, never SECURITY DEFINER (FORCE would otherwise have to come off)
    assert [(r[0], r[2]) for r in s["fn"]] == [("dpia_answers_freeze", False),
                                               ("dpia_freeze_decided", False)]


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    guard = _statements(MIG)[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_backfills_system_roles_only_and_matches_the_code(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    custom = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 34')"),
                  {"i": custom, "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='privacy' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='privacy'"), {"t": tid})}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply(c)
        assert granted() == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"),
                             ("Admin", "delete"), ("Admin", "approve"), ("Editor", "view"),
                             ("Editor", "add"), ("Editor", "edit"), ("Viewer", "view")}
    from api.core.permissions import SYSTEM_ROLES
    code = {(name, a) for name, spec in SYSTEM_ROLES.items()
            for m, a in spec["permissions"]() if m == "privacy"}
    assert granted() == code


def test_lookup_seeds_match_vocabularies_and_are_seeded_once(app_client):
    from api.domain import vocabularies
    # the migration's VALUES list, parsed, equals the code's KINDS for the six kinds
    sql = MIG.read_text()
    block = sql[sql.index("INSERT INTO lookup_values"):sql.index("ON CONFLICT (tenant_id, kind, value)")]
    seeded: dict[str, list[tuple[int, str]]] = {}
    for kind, value, order in re.findall(r"\('([a-z_]+)', '((?:[^']|'')+)', (\d+)\)", block):
        seeded.setdefault(kind, []).append((int(order), value.replace("''", "'")))
    assert set(seeded) == set(LOOKUP_KINDS)
    for kind in LOOKUP_KINDS:
        assert [v for _o, v in sorted(seeded[kind])] == list(vocabularies.KINDS[kind][1]), kind

    org, _ = _signup(app_client)
    tid = org["tenant_id"]

    def counts():
        with _owner().connect() as c:
            return dict(c.execute(sqltext(
                "SELECT kind, count(*) FROM lookup_values WHERE tenant_id=:t AND kind = ANY(:k) "
                "GROUP BY kind"), {"t": tid, "k": list(LOOKUP_KINDS)}).all())

    full = {k: len(vocabularies.KINDS[k][1]) for k in LOOKUP_KINDS}
    assert counts() == full                         # a new organisation is seeded by the code
    with _owner().begin() as c:
        c.execute(sqltext("DELETE FROM lookup_values WHERE tenant_id=:t AND kind = ANY(:k)"),
                  {"t": tid, "k": list(LOOKUP_KINDS)})
        c.execute(sqltext("DELETE FROM privacy_deadline_policies WHERE tenant_id=:t"), {"t": tid})
    for _ in range(2):                              # an existing one by the migration, once
        with _owner().begin() as c:
            _apply(c)
        assert counts() == full
    with _owner().connect() as c:
        pol = {r[0]: tuple(r[1:]) for r in c.execute(sqltext(
            "SELECT regime, due_days, max_extension_days, reminder_days_before "
            "FROM privacy_deadline_policies WHERE tenant_id=:t"), {"t": tid})}
    assert pol == {"GDPR": (30, 60, 7), "DPDP": (90, 0, 7)}
    from api.domain.privacy import DEFAULT_POLICIES
    assert pol == {r: (p["due_days"], p["max_extension_days"], p["reminder_days_before"])
                   for r, p in DEFAULT_POLICIES.items()}


def test_boot_sentinels_name_the_migration_for_every_table(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {tbl: h for tbl, _col, h in _REQUIRED_COLUMNS if tbl in TABLES}
    assert set(hints) == set(TABLES)
    assert all("34-privacy-ropa-dpia-dsr.sql" in h for h in hints.values())


def test_boot_check_refuses_a_database_without_the_tables(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE rights_requests RENAME COLUMN extended_due_at TO extended_due_at_x"))
    try:
        with pytest.raises(RuntimeError, match="34-privacy-ropa-dpia-dsr.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE rights_requests RENAME COLUMN extended_due_at_x TO extended_due_at"))
    _check_schema_drift()


def test_schema_section_sits_before_the_rls_loop_and_the_views(app_client):
    schema = SCHEMA.read_text()
    loop = schema.rindex("CREATE POLICY tenant_isolation ON %I")
    views = schema.index("-- VIEWS — the dashboard")
    for tbl in TABLES:
        assert schema.index(f"CREATE TABLE {tbl} (") < views < loop, tbl
    for fn in FUNCTIONS:
        assert schema.index(f"CREATE FUNCTION {fn}()") < views


def test_v_work_queue_keeps_its_branches_and_security_invoker(app_client):
    schema, mig = SCHEMA.read_text(), MIG.read_text()

    def body(src: str, head: str) -> str:
        start = src.index(head)
        return src[start:src.index(") q;", start)]

    s_body = body(schema, "CREATE VIEW v_work_queue")
    m_body = body(mig, "CREATE OR REPLACE VIEW v_work_queue")
    # the same text in both files, after the CREATE keyword
    assert s_body.split(" AS\n", 1)[1] == m_body.split(" AS\n", 1)[1]
    # the first fourteen branches are byte-identical to 1.4.0's
    old = _view_14()
    assert s_body.split(BRANCH_MARK)[0] == old.split(BRANCH_MARK)[0]
    assert old.count("UNION ALL") == 13 and s_body.count("UNION ALL") == 16
    for kind in ("'rights_request_due'", "'dpia_signoff'", "'dpia_review'"):
        assert kind in s_body and kind in m_body
    assert mig.count("CREATE OR REPLACE VIEW") == 1 and "DROP VIEW" not in mig
    with _owner().connect() as c:
        opts = c.execute(sqltext("SELECT reloptions FROM pg_class WHERE relname='v_work_queue'")).scalar()
    assert "security_invoker=true" in opts
    from api.main import _INVOKER_VIEWS
    assert "v_work_queue" in {v for v, _hint in _INVOKER_VIEWS}


def test_no_star_view_table_or_definer_is_touched(app_client):
    sql = MIG.read_text()
    for table in ("evidence", "people", "findings", "third_parties", "third_party_assessments",
                  "data_items"):
        assert f"ALTER TABLE {table} " not in sql, table
    code = "\n".join(line for line in sql.splitlines() if not line.lstrip().startswith("--"))
    assert "SECURITY DEFINER" not in code
    from api.main import _lagging_star_views
    with _owner().connect() as c:
        present = {(r[0], r[1]) for r in c.execute(sqltext(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema='public'"))}
    assert _lagging_star_views(present) == []


# ── a real 1.4.0 → 1.5.0 upgrade, in its own database ───────────────────────────────────

def _full_shape(c) -> dict:
    """The whole public catalog, for "an upgraded database equals a fresh one"."""
    tables = [r[0] for r in c.execute(sqltext(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1"))]
    shape = _shape(c, tables)
    shape["tables"] = tables
    shape["views"] = [tuple(r) for r in c.execute(sqltext(
        "SELECT c.relname, pg_get_viewdef(c.oid, true), c.reloptions FROM pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='v' "
        "ORDER BY 1")).all()]
    shape["functions"] = [tuple(r) for r in c.execute(sqltext(
        "SELECT p.proname, pg_get_function_identity_arguments(p.oid), p.prosrc, p.prosecdef "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public' "
        "ORDER BY 1, 2")).all()]
    return shape


def _rows(c, sql) -> list[tuple]:
    return sorted(tuple(r) for r in c.execute(sqltext(sql)).all())


def test_upgrade_from_a_1_4_0_database(app_client):
    from api.core.database import owner_engine
    from api.main import _REQUIRED_COLUMNS
    url = make_url(str(owner_engine.url.render_as_string(hide_password=False)))
    name = f"{url.database}_34_upgrade"
    assert "test" in name and name != "sr_auditrail"
    admin = create_engine(url.set(database="postgres"), isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(sqltext(f'DROP DATABASE IF EXISTS "{name}"'))
        c.execute(sqltext(f'CREATE DATABASE "{name}"'))
    up = create_engine(url.set(database=name))
    try:
        with up.begin() as c:
            for stmt in _statements(_schema_14()):
                c.execute(sqltext(stmt))
            for mig in ("25-row-level-security.sql", "33-trust-center.sql"):
                for stmt in _statements(REPO / "db" / "migrations" / mig):
                    c.execute(sqltext(stmt))
            assert c.execute(sqltext("SELECT to_regclass('public.dpias')")).scalar() is None

            # 1.4.0 data in two organisations: system + custom roles, lookups, data, vendors
            for i in range(2):
                tid = str(uuid.uuid4())
                c.execute(sqltext("INSERT INTO tenants (id,name,slug,status) VALUES (:i,:n,:s,'active')"),
                          {"i": tid, "n": f"Org {i}", "s": f"org-{i}-{uuid.uuid4().hex[:6]}"})
                for role in ("Admin", "Editor", "Viewer", "Custom"):
                    rid = str(uuid.uuid4())
                    c.execute(sqltext("INSERT INTO roles (id,tenant_id,name,is_system) "
                                      "VALUES (:i,:t,:n,:s)"),
                              {"i": rid, "t": tid, "n": role, "s": 0 if role == "Custom" else 1})
                    for module, action in (("data", "view"), ("audits", "view"), ("risks", "edit")):
                        c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) "
                                          "VALUES (:r,:m,:a)"), {"r": rid, "m": module, "a": action})
                c.execute(sqltext("INSERT INTO lookup_values (tenant_id,kind,value,sort_order,is_active) "
                                  "VALUES (:t,'data_type','CRM',0,1), "
                                  "(:t,'rights_request_type','Our own wording',0,1)"), {"t": tid})
                c.execute(sqltext("INSERT INTO data_items (tenant_id,name,classification) "
                                  "VALUES (:t,'Customer PII','CONFIDENTIAL')"), {"t": tid})
                c.execute(sqltext("INSERT INTO third_parties (tenant_id,name) VALUES (:t,'Mailer')"),
                          {"t": tid})
            before = {
                "rp": _rows(c, "SELECT role_id, module, action FROM role_permissions"),
                "lv": _rows(c, "SELECT id, tenant_id, kind, value, sort_order, is_active, created_at "
                               "FROM lookup_values"),
                "di": _rows(c, "SELECT * FROM data_items"),
                "tp": _rows(c, "SELECT * FROM third_parties"),
                "tpa": _rows(c, "SELECT * FROM third_party_assessments"),
            }

        for _ in range(2):
            with up.begin() as c:
                _apply(c)

        with up.connect() as c:
            assert _rows(c, "SELECT role_id, module, action FROM role_permissions "
                            "WHERE module <> 'privacy'") == before["rp"]
            privacy = {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM role_permissions rp JOIN roles r ON r.id=rp.role_id "
                "WHERE rp.module='privacy'"))}
            assert ("Custom", "view") not in {(n, a) for n, a in privacy}
            assert {n for n, _a in privacy} == {"Admin", "Editor", "Viewer"}
            assert c.execute(sqltext("SELECT count(*) FROM role_permissions WHERE module='privacy'")
                             ).scalar() == 2 * 9
            lv_after = _rows(c, "SELECT id, tenant_id, kind, value, sort_order, is_active, created_at "
                                "FROM lookup_values")
            assert set(before["lv"]) <= set(lv_after)            # nothing existing changed
            from api.domain import vocabularies
            per_tenant = sum(len(vocabularies.KINDS[k][1]) for k in LOOKUP_KINDS)
            assert len(lv_after) - len(before["lv"]) == 2 * per_tenant
            assert _rows(c, "SELECT * FROM data_items") == before["di"]
            assert _rows(c, "SELECT * FROM third_parties") == before["tp"]
            assert _rows(c, "SELECT * FROM third_party_assessments") == before["tpa"]
            assert c.execute(sqltext("SELECT count(*) FROM privacy_deadline_policies")).scalar() == 4
            upgraded = _full_shape(c)
            present = {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT table_name, column_name FROM information_schema.columns "
                "WHERE table_schema='public'"))}
            unprotected = c.execute(sqltext(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname='tenant_id' "
                "WHERE n.nspname='public' AND c.relkind='r' AND NOT c.relrowsecurity")).scalars().all()
        with owner_engine.connect() as c:
            fresh = _full_shape(c)
        for key in fresh:
            assert upgraded[key] == fresh[key], f"upgraded 1.4.0 database differs from schema.sql on {key}"
        # what main.py checks at boot: every sentinel column, RLS on every tenant table
        assert [(t, col) for t, col, _h in _REQUIRED_COLUMNS if (t, col) not in present] == []
        assert unprotected == []
    finally:
        up.dispose()
        with admin.connect() as c:
            c.execute(sqltext(f'DROP DATABASE IF EXISTS "{name}"'))
        admin.dispose()
