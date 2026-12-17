"""#55 — every view in db/schema.sql is `security_invoker`, so RLS applies through it.

A plain view reads its tables as the view's OWNER, who is exempt from row-level security, so
app_rw saw every tenant's rows through it, even with no tenant set. 1.2.0 fixed
v_evidence_freshness (#48); db/migrations/55 fixes the other 10 with ALTER VIEW, and
api/main.py refuses to boot while any listed view lacks the option.
"""

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext
from sqlalchemy.exc import DBAPIError

from scripts._db import split_sql

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "55-view-security-invoker.sql"
SCHEMA = REPO / "db" / "schema.sql"
INVOKER = ["security_invoker=true"]
VIEWS_55 = ["v_activity_chain_breaks", "v_people_effective_state", "v_evidence_gaps",
            "v_document_expected_signers", "v_document_coverage",
            "v_document_missing_signature_rows", "v_generated_document_drift",
            "v_soa_reason_for_inclusion", "v_assessment_findings", "v_work_queue"]
ALL_VIEWS = sorted(VIEWS_55 + ["v_evidence_freshness"])


# ── helpers ──────────────────────────────────────────────────────────────────────────────

def _apply(conn, sql: str | None = None) -> list[str]:
    """Run migration 55 (or `sql`) on `conn` statement by statement; return its NOTICEs."""
    notices: list[str] = []
    raw = conn.connection.driver_connection

    def handler(diag):
        notices.append(f"{diag.severity}: {diag.message_primary}")

    raw.add_notice_handler(handler)
    try:
        for stmt in split_sql(sql if sql is not None else MIG.read_text()):
            conn.execute(sqltext(stmt))
    finally:
        raw.remove_notice_handler(handler)
    return notices


def _schema_views() -> list[str]:
    names = []
    for stmt in split_sql(SCHEMA.read_text()):
        m = re.match(r"\s*CREATE (?:OR REPLACE )?VIEW (?:public\.)?(\w+)\b", stmt, re.I)
        if m:
            names.append(m.group(1))
    return names


def _options(conn) -> dict[str, list[str] | None]:
    return dict(conn.execute(sqltext(
        "SELECT c.relname, c.reloptions FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'public' AND c.relkind = 'v'")).all())


def _snapshot(conn) -> dict:
    """What the migration must leave as a fresh load makes it, per view."""
    out = {}
    for v in ALL_VIEWS:
        owner, acl, opts, viewdef = conn.execute(sqltext(
            "SELECT pg_get_userbyid(relowner), relacl::text, reloptions, pg_get_viewdef(oid) "
            "FROM pg_class WHERE oid = to_regclass(:v)"), {"v": f"public.{v}"}).one()
        cols = conn.execute(sqltext(
            "SELECT attname, format_type(atttypid, atttypmod) FROM pg_attribute "
            "WHERE attrelid = to_regclass(:v) AND attnum > 0 AND NOT attisdropped "
            "ORDER BY attnum"), {"v": f"public.{v}"}).all()
        dependents = conn.execute(sqltext(
            "SELECT DISTINCT dep.relname FROM pg_depend d "
            "JOIN pg_rewrite r ON r.oid = d.objid JOIN pg_class dep ON dep.oid = r.ev_class "
            "WHERE d.refobjid = to_regclass(:v) AND dep.oid <> d.refobjid ORDER BY 1"),
            {"v": f"public.{v}"}).scalars().all()
        out[v] = {"owner": owner, "acl": acl, "options": opts, "def": viewdef,
                  "cols": [tuple(c) for c in cols], "dependents": dependents}
    return out


def _reset(conn, views) -> None:
    """Put views back in their pre-1.3.0 state: plain, owner-rights views."""
    for v in views:
        conn.execute(sqltext(f"ALTER VIEW {v} RESET (security_invoker)"))


def _app_rows(view: str, tenant_id: str | None) -> list[str]:
    """Tenant ids app_rw reads through `view` in `tenant_id`'s scope (None = no scope)."""
    from api.core.database import engine, tenant_scope
    with tenant_scope(tenant_id), engine.begin() as c:
        return c.execute(sqltext(f"SELECT tenant_id FROM {view}")).scalars().all()


def _owner_count(view: str, tenant_id: str) -> int:
    """What the view returned for this tenant before #55: owner rights, filtered by hand."""
    from api.core.database import owner_engine
    with owner_engine.connect() as c:
        return c.execute(sqltext(f"SELECT count(*) FROM {view} WHERE tenant_id = :t"),
                         {"t": tenant_id}).scalar()


# ── fixtures: two organisations with at least one row in every view ──────────────────────

def _seed_tenant(c, tid: str) -> dict:
    """Owner-side inserts that make each of the 10 views return rows for `tid`."""
    ids = {k: str(uuid.uuid4()) for k in (
        "person", "doc", "dv", "gen", "gv", "domain", "control", "req", "fw", "clause", "soa",
        "tpl", "asmt", "finding", "ev")}
    tag = ids["person"][:8]
    p = {**ids, "t": tid}
    c.execute(sqltext(
        "INSERT INTO people (id, tenant_id, full_name, email, department) "
        "VALUES (:person, :t, 'View Probe', :e, 'Ops')"), {**p, "e": f"probe-{tag}@example.com"})
    # A published policy whose audience is everyone, with no signature rows yet.
    c.execute(sqltext(
        "INSERT INTO documents (id, tenant_id, title, owner_person_id) "
        "VALUES (:doc, :t, 'Probe policy', :person)"), p)
    c.execute(sqltext(
        "INSERT INTO document_versions (id, tenant_id, document_id, major, minor, status, published_at) "
        "VALUES (:dv, :t, :doc, 1, 0, 'PUBLISHED', now_iso())"), p)
    c.execute(sqltext("UPDATE documents SET current_published_version_id = :dv WHERE id = :doc"), p)
    c.execute(sqltext(
        "INSERT INTO document_audiences (tenant_id, document_id, rule) "
        "VALUES (:t, :doc, 'ALL_EMPLOYEES')"), p)
    # A generated register document (drift view).
    c.execute(sqltext(
        "INSERT INTO documents (id, tenant_id, title, owner_person_id, write_mode, generator_key) "
        "VALUES (:gen, :t, 'Probe risk list', :person, 'GENERATED', 'risk_list')"), p)
    c.execute(sqltext(
        "INSERT INTO document_versions (id, tenant_id, document_id, major, minor, status, "
        "published_at, source_row_count) VALUES (:gv, :t, :gen, 1, 0, 'PUBLISHED', now_iso(), 0)"), p)
    c.execute(sqltext("UPDATE documents SET current_published_version_id = :gv WHERE id = :gen"), p)
    # A control requirement with no evidence (gap view).
    c.execute(sqltext(
        "INSERT INTO domains (id, tenant_id, code, name) VALUES (:domain, :t, 'ZZ55', 'Probe')"), p)
    c.execute(sqltext(
        "INSERT INTO controls (id, tenant_id, domain_id, code, statement, lifecycle) "
        "VALUES (:control, :t, :domain, 'ZZ55-1', 'Probe control', 'one_time')"), p)
    c.execute(sqltext(
        "INSERT INTO control_evidence_requirements (id, tenant_id, control_id, evidence_type) "
        "VALUES (:req, :t, :control, 'report')"), p)
    # A Statement of Applicability over a one-clause framework.
    c.execute(sqltext(
        "INSERT INTO frameworks (id, tenant_id, code, name) VALUES (:fw, :t, 'ZZ55', 'Probe FW')"), p)
    c.execute(sqltext(
        "INSERT INTO framework_clauses (id, tenant_id, framework_id, ref, title) "
        "VALUES (:clause, :t, :fw, 'A.1', 'Probe clause')"), p)
    c.execute(sqltext(
        "INSERT INTO statements_of_applicability (id, tenant_id, name, framework_id) "
        "VALUES (:soa, :t, 'Probe SoA', :fw)"), p)
    # A finding raised in an assessment.
    c.execute(sqltext(
        "INSERT INTO templates (id, tenant_id, bank_name, title, status) "
        "VALUES (:tpl, :t, 'Probe Bank', 'Probe questionnaire', 'active')"), p)
    c.execute(sqltext(
        "INSERT INTO assessments (id, tenant_id, template_id, title) "
        "VALUES (:asmt, :t, :tpl, 'Probe audit')"), p)
    c.execute(sqltext(
        "INSERT INTO findings (id, tenant_id, title) VALUES (:finding, :t, 'Probe finding')"), p)
    c.execute(sqltext(
        "INSERT INTO finding_assessments (tenant_id, finding_id, assessment_id) "
        "VALUES (:t, :finding, :asmt)"), p)
    # Requested evidence (work queue).
    c.execute(sqltext(
        "INSERT INTO evidence (id, tenant_id, title, evidence_type, state, due_at) "
        "VALUES (:ev, :t, 'Probe request', 'report', 'REQUESTED', '2027-01-31')"), p)
    # Two activity rows; the first is tampered below so the chain-break view reports it.
    for action in ("probe.first", "probe.second"):
        c.execute(sqltext("INSERT INTO activity_log (tenant_id, action, detail) "
                          "VALUES (:t, :a, '{}')"), {"t": tid, "a": action})
    return ids


def _tamper(c, tids: list[str], detail: str) -> None:
    """Rewrite the probe rows' detail behind the seal (the immutability trigger is the owner's
    to switch off, inside this one transaction)."""
    c.execute(sqltext("ALTER TABLE activity_log DISABLE TRIGGER trg_activity_immutable"))
    c.execute(sqltext("UPDATE activity_log SET detail = :d "
                      "WHERE tenant_id = ANY(:t) AND action = 'probe.first'"),
              {"d": detail, "t": tids})
    c.execute(sqltext("ALTER TABLE activity_log ENABLE TRIGGER trg_activity_immutable"))


@pytest.fixture(scope="module")
def two_orgs(app_client):
    from api.core.database import owner_engine
    from tests.test_rbac import _signup
    a, b = (_signup(app_client)[0]["tenant_id"] for _ in range(2))
    with owner_engine.begin() as c:
        for tid in (a, b):
            _seed_tenant(c, tid)
        _tamper(c, [a, b], '{"tampered": true}')
    yield a, b
    with owner_engine.begin() as c:
        _tamper(c, [a, b], "{}")


# ── the list in main.py covers every view ────────────────────────────────────────────────

def test_every_view_in_schema_sql_is_checked_at_boot():
    """A new view that is not in _INVOKER_VIEWS would silently bypass RLS: fail here."""
    from api.main import _INVOKER_VIEWS
    in_schema = _schema_views()
    listed = [v for v, _fix in _INVOKER_VIEWS]
    assert len(listed) == len(set(listed)), "duplicate in _INVOKER_VIEWS"
    assert sorted(in_schema) == sorted(listed) == ALL_VIEWS


def test_every_view_in_schema_sql_is_created_security_invoker():
    for stmt in split_sql(SCHEMA.read_text()):
        m = re.match(r"\s*CREATE (?:OR REPLACE )?VIEW (?:public\.)?(\w+)\s+(.*?)\bAS\b", stmt,
                     re.I | re.S)
        if m:
            assert re.fullmatch(r"WITH \(security_invoker = true\)\s*", m.group(2)), m.group(1)


def test_migration_lists_exactly_the_ten_views_and_main_points_at_it():
    from api.main import _INVOKER_VIEWS
    body = MIG.read_text().split("DO $$", 1)[1]
    assert sorted(re.findall(r"'(v_\w+)'", body)) == sorted(VIEWS_55)
    fixes = dict(_INVOKER_VIEWS)
    assert all("55-view-security-invoker.sql" in fixes[v] for v in VIEWS_55)
    assert "48-evidence-freshness-view.sql" in fixes["v_evidence_freshness"]


def test_fresh_database_has_every_view_security_invoker(app_client):
    from api.core.database import owner_engine
    with owner_engine.connect() as c:
        assert _options(c) == {v: INVOKER for v in ALL_VIEWS}


# ── per-view isolation as app_rw ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("view", VIEWS_55)
def test_app_role_sees_only_its_own_tenant_through_each_view(two_orgs, view):
    a, b = two_orgs
    for tid in (a, b):
        rows = _app_rows(view, tid)
        assert rows, f"{view}: fixture gave tenant no rows"
        assert set(rows) == {tid}
        # Same answer a correctly scoped request got before #55 (owner rights + WHERE tenant).
        assert len(rows) == _owner_count(view, tid)
    assert _app_rows(view, None) == []


def test_document_coverage_counts_only_the_tenants_own_people(two_orgs):
    """The view the coverage screen reads: B's people never count towards A's audience."""
    from api.core.database import engine, owner_engine, tenant_scope
    a, _b = two_orgs
    with owner_engine.connect() as c:
        active = c.execute(sqltext("SELECT count(*) FROM v_people_effective_state "
                                   "WHERE tenant_id = :t AND effective_state = 'ACTIVE'"),
                           {"t": a}).scalar()
    with tenant_scope(a), engine.begin() as c:
        rows = c.execute(sqltext("SELECT expected, signed, outstanding FROM v_document_coverage "
                                 "WHERE tenant_id = :t"), {"t": a}).all()
    # Two published versions in A (policy + generated doc), but only the policy has an audience.
    assert [tuple(r) for r in rows] == [(active, 0, active)]


# ── the leak, the boot check and the migration ───────────────────────────────────────────

def test_leak_reproduced_then_closed_by_migration_55(two_orgs):
    """Pre-1.3.0 state on a committed database: every view leaks, boot refuses; the migration
    (run twice) closes all of them and the boot check passes again."""
    from api.core.database import owner_engine
    from api.main import _check_rls_posture
    a, b = two_orgs
    with owner_engine.begin() as c:
        before = _snapshot(c)
        _reset(c, VIEWS_55)
    try:
        for view in VIEWS_55:
            assert {a, b} <= set(_app_rows(view, None)), f"{view}: leak not reproduced"
        with pytest.raises(RuntimeError) as e:
            _check_rls_posture()
        msg = str(e.value)
        assert "row-level security does not apply" in msg
        assert "visible through them: " + ", ".join(sorted(VIEWS_55)) + ".\n" in msg
        assert msg.count("55-view-security-invoker.sql") == 1        # grouped, not 10 lines
        assert "v_evidence_freshness" not in msg
    finally:
        for _run in range(2):
            with owner_engine.begin() as c:
                assert _apply(c) == []
    with owner_engine.connect() as c:
        assert _snapshot(c) == before
    _check_rls_posture()
    for view in VIEWS_55:
        assert _app_rows(view, None) == []
        assert set(_app_rows(view, a)) == {a}


@pytest.mark.parametrize("view", ALL_VIEWS)
def test_boot_refuses_when_any_one_view_lacks_the_option(app_client, view):
    from api.core.database import owner_engine
    from api.main import _check_rls_posture, _INVOKER_VIEWS
    with owner_engine.begin() as c:
        _reset(c, [view])
    try:
        with pytest.raises(RuntimeError) as e:
            _check_rls_posture()
        msg = str(e.value)
        assert f"visible through them: {view}.\n  {view}: {dict(_INVOKER_VIEWS)[view]}" in msg
    finally:
        with owner_engine.begin() as c:
            c.execute(sqltext(f"ALTER VIEW {view} SET (security_invoker = true)"))
    _check_rls_posture()


def test_upgraded_schema_matches_a_fresh_one(app_client):
    """Fresh load vs pre-1.3.0 database + migration 55: same columns, types, definitions,
    owners, grants, options and dependent views."""
    from api.core.database import owner_engine
    with owner_engine.connect() as c:
        tx = c.begin()
        try:
            fresh = _snapshot(c)
            _reset(c, VIEWS_55)
            old = _snapshot(c)
            assert all(old[v]["options"] is None for v in VIEWS_55)
            # Before the migration, only the option differs from a fresh load.
            assert {v: {**old[v], "options": None} for v in ALL_VIEWS} == \
                {v: {**fresh[v], "options": None} for v in ALL_VIEWS}
            assert _apply(c) == []
            assert _snapshot(c) == fresh
            assert _apply(c) == []                                     # second run: no-op
            assert _snapshot(c) == fresh
        finally:
            tx.rollback()
    assert fresh["v_people_effective_state"]["dependents"] == ["v_document_expected_signers"]
    assert fresh["v_document_expected_signers"]["dependents"] == \
        ["v_document_coverage", "v_document_missing_signature_rows"]


def test_migration_keeps_other_view_options(app_client):
    from api.core.database import owner_engine
    with owner_engine.connect() as c:
        tx = c.begin()
        try:
            _reset(c, VIEWS_55)
            c.execute(sqltext("ALTER VIEW v_work_queue SET (security_barrier = true)"))
            assert _apply(c) == []
            assert sorted(_options(c)["v_work_queue"]) == \
                ["security_barrier=true", "security_invoker=true"]
        finally:
            tx.rollback()


def test_migration_refuses_on_postgres_older_than_15_and_changes_nothing(app_client):
    from api.core.database import owner_engine
    sql = MIG.read_text()
    assert sql.count("< 150000") == 1
    # The server here is 15+, so pretend it is too old by raising the threshold.
    too_old = sql.replace("< 150000", "< 99999999")
    with owner_engine.connect() as c:
        tx = c.begin()
        try:
            _reset(c, VIEWS_55)
            with pytest.raises(DBAPIError, match="migration 55 needs PostgreSQL 15 or later"):
                with c.begin_nested():
                    _apply(c, too_old)
            assert all(_options(c)[v] is None for v in VIEWS_55)
        finally:
            tx.rollback()


def test_migration_refuses_when_a_view_is_missing_and_changes_nothing(app_client):
    from api.core.database import owner_engine
    with owner_engine.connect() as c:
        tx = c.begin()
        try:
            _reset(c, VIEWS_55)
            c.execute(sqltext("DROP VIEW v_work_queue"))
            c.execute(sqltext("DROP VIEW v_soa_reason_for_inclusion"))
            with pytest.raises(DBAPIError, match=r"these views are missing: "
                                                 r"v_soa_reason_for_inclusion, v_work_queue\. "
                                                 r"Create them from db/schema\.sql first"):
                with c.begin_nested():
                    _apply(c)
            opts = _options(c)
            assert all(opts[v] is None for v in VIEWS_55
                       if v not in ("v_work_queue", "v_soa_reason_for_inclusion"))
        finally:
            tx.rollback()


def test_app_role_reads_every_view_without_a_permission_error(two_orgs):
    """security_invoker checks the caller's rights on every table and function a view uses
    (activity_entry_hash, sha256 helpers...): app_rw must hold them all."""
    a, _b = two_orgs
    for view in ALL_VIEWS:
        _app_rows(view, a)
