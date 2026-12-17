"""#29 — policy template library: the built-in catalogue, seeding, browse/filter, preview, use,
save-as-template, independence of derived documents, RBAC, RLS and the hand migration."""

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "29-policy-templates.sql"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _h(org):
    return {"Authorization": f"Bearer {org['access_token']}"}


def _list(client, h, **params):
    r = client.get("/api/policy-templates", headers=h, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _by_key(client, h):
    return {x["template_source_key"]: x for x in _list(client, h)["templates"]
            if x["template_source_key"]}


def _frameworks(client, h):
    return {f["code"]: f for f in client.get("/api/frameworks", headers=h).json()}


def _activity(entity_id):
    with _owner().connect() as c:
        return [r[0] for r in c.execute(sqltext(
            "SELECT action FROM activity_log WHERE entity_id=:e ORDER BY seq"), {"e": entity_id})]


def _person(client, h):
    return client.get("/api/people", headers=h).json()[0]["id"]


def _publish(client, h, doc_id):
    """Submit the open draft to a one-person round, approve, publish."""
    d = client.get(f"/api/documents/{doc_id}", headers=h).json()
    vid, approver = d["open_version"]["id"], _person(client, h)
    sub = client.post(f"/api/documents/{doc_id}/versions/{vid}/submit", headers=h,
                      json={"threshold_required": 1, "approver_person_ids": [approver]})
    assert sub.status_code == 201, sub.text
    r = client.post(f"/api/documents/approvals/{sub.json()['approval_id']}/decide", headers=h,
                    json={"approver_person_id": approver, "state": "APPROVED"})
    assert r.status_code == 200, r.text
    r = client.post(f"/api/documents/{doc_id}/versions/{vid}/publish", headers=h)
    assert r.status_code == 200, r.text


# ─────────────────────────────────────────────────────────────── the catalogue (no database)

def test_catalogue_is_the_decided_starter_set():
    from api.domain.frameworks import BASELINE
    from api.domain.policy_templates import CATALOGUE
    assert 12 <= len(CATALOGUE) <= 15
    assert len({b.key for b in CATALOGUE}) == len(CATALOGUE)
    titles = " ".join(b.title.lower() for b in CATALOGUE)
    for topic in ("information security", "access control", "password", "backup", "incident",
                  "continuity", "vendor", "acceptable use", "retention", "change", "cryptography",
                  "logging", "development", "hr", "physical"):
        assert topic in titles, topic
    refs = {(code, ref) for code, (_n, _v, clauses) in BASELINE.items() for ref, _t in clauses}
    for b in CATALOGUE:
        assert b.tags, b.key
        for tag in b.tags:
            assert tag in refs, f"{b.key} is tagged to {tag}, which is not seeded"
        codes = {c for c, _r in b.tags}
        assert codes & {"ISO27001-2022", "SOC2", "RBI-ITO"}
        html = b.html()
        assert "<h2>1. " in html and "[Organisation name]" in html


def test_catalogue_text_quotes_no_standard_clause_titles():
    """Original wording only: no seeded clause title is reproduced inside a template body."""
    from api.domain.frameworks import BASELINE
    from api.domain.policy_templates import CATALOGUE
    long_titles = {t.lower() for _c, (_n, _v, cl) in BASELINE.items() for _r, t in cl
                   if len(t.split()) >= 6}
    for b in CATALOGUE:
        body = re.sub(r"<[^>]+>", " ", b.html()).lower()
        for t in long_titles:
            assert t not in body, f"{b.key} repeats {t!r}"


# ─────────────────────────────────────────────────────────────── seeding

def test_signup_seeds_the_starter_set_tagged_to_frameworks(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    data = _list(app_client, h)
    from api.domain.policy_templates import CATALOGUE
    assert data["counts"]["all"] == len(CATALOGUE) == data["builtins_total"]
    assert data["builtins_missing"] == 0
    assert data["counts"]["organisation"] == 0
    labels = {f["label"]: f["count"] for f in data["counts"]["frameworks"]}
    assert set(labels) == {"ISO 27001", "SOC 2", "RBI-IT"}
    acp = _by_key(app_client, h)["access-control-policy"]
    assert acp["source"] == "BUILT_IN" and acp["usage"]["status"] == "missing"
    assert {f["label"] for f in acp["frameworks"]} == {"ISO 27001", "SOC 2"}
    assert {"A.5.15", "A.5.18", "CC6.1"} <= {c["ref"] for c in acp["clauses"]}


def test_load_builtins_is_idempotent_and_restores_a_deleted_one(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    r = app_client.post("/api/policy-templates/load-builtins", headers=h)
    assert r.status_code == 200 and r.json()["created"] == 0, r.text
    bkp = _by_key(app_client, h)["backup-recovery-policy"]
    assert app_client.delete(f"/api/documents/{bkp['id']}", headers=h).status_code == 200
    assert _list(app_client, h)["builtins_missing"] == 1
    r = app_client.post("/api/policy-templates/load-builtins", headers=h)
    assert r.json()["created"] == 1
    r = app_client.post("/api/policy-templates/load-builtins", headers=h)
    assert r.json()["created"] == 0
    with _owner().connect() as c:
        n = c.execute(sqltext("SELECT count(*) FROM documents WHERE tenant_id=:t AND "
                              "template_source_key='backup-recovery-policy'"),
                      {"t": org["tenant_id"]}).scalar()
    assert n == 1


def test_a_tag_to_a_removed_framework_is_skipped_not_recreated(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fws = _frameworks(app_client, h)
    assert app_client.delete(f"/api/frameworks/{fws['RBI-ITO']['id']}", headers=h).status_code == 200
    vendor = _by_key(app_client, h)["vendor-security-policy"]
    assert "RBI-IT" not in {f["label"] for f in vendor["frameworks"]}
    app_client.delete(f"/api/documents/{vendor['id']}", headers=h)
    app_client.post("/api/policy-templates/load-builtins", headers=h)
    vendor = _by_key(app_client, h)["vendor-security-policy"]
    assert {f["label"] for f in vendor["frameworks"]} == {"ISO 27001", "SOC 2"}


# ─────────────────────────────────────────────────────────────── browse

def test_filter_by_framework_search_and_documents_list_hides_templates(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fws = _frameworks(app_client, h)
    rbi = _list(app_client, h, framework=fws["RBI-ITO"]["id"])["templates"]
    assert rbi and all("RBI-IT" in {f["label"] for f in x["frameworks"]} for x in rbi)
    assert "password-authentication-standard" not in {x["template_source_key"] for x in rbi}
    hits = _list(app_client, h, q="backup")["templates"]
    assert [x["template_source_key"] for x in hits] == ["backup-recovery-policy"]
    # chip counts ignore the filter
    assert _list(app_client, h, q="backup")["counts"]["all"] == 15

    assert app_client.get("/api/documents", headers=h).json() == []
    assert len(app_client.get("/api/documents?document_type=TEMPLATE", headers=h).json()) == 15
    assert len(app_client.get("/api/documents?include_templates=true", headers=h).json()) == 15


def test_preview_returns_sanitised_html_and_metadata(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tpl = _by_key(app_client, h)["access-control-policy"]
    r = app_client.get(f"/api/policy-templates/{tpl['id']}", headers=h)
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["content_format"] == "HTML" and d["version_label"] == "1.0"
    assert "<h2>1. Purpose</h2>" in d["content_html"]
    assert "[Role: Security owner]" in d["content_html"]
    assert d["documents"] == []
    # a normal document is not a template
    doc = app_client.post("/api/documents", headers=h, json={
        "title": "Plain", "owner_person_id": _person(app_client, h)}).json()
    assert app_client.get(f"/api/policy-templates/{doc['id']}", headers=h).status_code == 404


# ─────────────────────────────────────────────────────────────── use

def test_use_template_creates_an_editable_policy_draft_with_a_pointer(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tpl = _by_key(app_client, h)["access-control-policy"]
    r = app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=h, json={})
    assert r.status_code == 201, r.text
    doc_id = r.json()["id"]
    d = app_client.get(f"/api/documents/{doc_id}", headers=h).json()
    assert d["document_type"] == "POLICY" and d["title"] == "Access Control Policy"
    assert d["created_from_document_id"] == tpl["id"]
    assert d["open_version"]["version_label"] == "1.0" and d["open_version"]["status"] == "DRAFT"
    body = d["open_version"]["content"]
    assert "[Organisation name]" not in body
    with _owner().connect() as c:
        org_name = c.execute(sqltext("SELECT name FROM tenants WHERE id=:t"),
                             {"t": org["tenant_id"]}).scalar()
    assert org_name in body
    assert "[Role: Security owner]" in body, "other placeholders are left for the author"
    assert "policy_template.used" in _activity(doc_id)

    # it is a normal draft: editable, and publish still needs approval
    vid = d["open_version"]["id"]
    assert app_client.patch(f"/api/documents/{doc_id}/versions/{vid}", headers=h,
                            json={"content": body + "<p>Edited.</p>",
                                  "content_format": "HTML"}).status_code == 200
    r = app_client.post(f"/api/documents/{doc_id}/versions/{vid}/publish", headers=h)
    assert r.status_code == 409, "publishing a template draft follows the approval rules"

    listed = _by_key(app_client, h)["access-control-policy"]
    assert listed["usage"] == {"status": "draft", "document_id": doc_id,
                               "document_title": "Access Control Policy"}
    _publish(app_client, h, doc_id)
    assert _by_key(app_client, h)["access-control-policy"]["usage"]["status"] == "in_use"
    detail = app_client.get(f"/api/policy-templates/{tpl['id']}", headers=h).json()
    assert detail["documents"] == [{"id": doc_id, "title": "Access Control Policy",
                                    "status": "ACTIVE", "published_version": "1.0"}]


def test_use_template_with_title_and_owner_and_validation(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tpl = _by_key(app_client, h)["cryptography-policy"]
    pid = _person(app_client, h)
    r = app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=h,
                        json={"title": "  Encryption Policy ", "owner_person_id": pid})
    assert r.status_code == 201
    d = app_client.get(f"/api/documents/{r.json()['id']}", headers=h).json()
    assert d["title"] == "Encryption Policy" and d["owner_person_id"] == pid
    assert app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=h,
                           json={"owner_person_id": "nobody"}).status_code == 400
    assert app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=h,
                           json={"bogus": 1}).status_code == 422
    assert app_client.post(f"/api/policy-templates/{uuid.uuid4()}/use", headers=h).status_code == 404
    app_client.patch(f"/api/documents/{tpl['id']}", headers=h, json={"status": "ARCHIVED"})
    assert app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=h).status_code == 409


def test_editing_or_deleting_a_template_never_changes_derived_documents(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tpl = _by_key(app_client, h)["logging-monitoring-standard"]
    doc_id = app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=h).json()["id"]
    before = app_client.get(f"/api/documents/{doc_id}", headers=h).json()["open_version"]["content"]

    tdoc = app_client.get(f"/api/documents/{tpl['id']}", headers=h).json()
    r = app_client.patch(f"/api/documents/{tpl['id']}/versions/{tdoc['open_version']['id']}",
                         headers=h, json={"content": "<p>Rewritten template.</p>",
                                          "content_format": "HTML"})
    assert r.status_code == 200
    assert "Rewritten template." in app_client.get(
        f"/api/policy-templates/{tpl['id']}", headers=h).json()["content_html"]
    assert app_client.get(f"/api/documents/{doc_id}", headers=h).json()["open_version"]["content"] == before

    assert app_client.delete(f"/api/documents/{tpl['id']}", headers=h).status_code == 200
    after = app_client.get(f"/api/documents/{doc_id}", headers=h).json()
    assert after["open_version"]["content"] == before
    assert after["created_from_document_id"] is None


# ─────────────────────────────────────────────────────────────── save as template

def test_save_a_published_policy_as_a_template_with_derived_tags(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    pid = _person(app_client, h)
    doc = app_client.post("/api/documents", headers=h, json={
        "title": "Remote Access Standard", "owner_person_id": pid,
        "content": "<p>Use the VPN.</p>", "content_format": "HTML"}).json()
    r = app_client.post(f"/api/documents/{doc['id']}/save-as-template", headers=h)
    assert r.status_code == 409, "an unpublished document cannot be saved as a template"
    _publish(app_client, h, doc["id"])

    control = next(c for c in app_client.get("/api/library/controls", headers=h).json()
                   if c["code"] == "AM 3.a")
    fws = _frameworks(app_client, h)
    a85 = next(c for c in app_client.get(f"/api/frameworks/{fws['ISO27001-2022']['id']}/clauses",
                                         headers=h).json() if c["ref"] == "A.8.5")
    app_client.post(f"/api/library/controls/{control['id']}/clauses", headers=h,
                    json={"clause_id": a85["id"]})
    app_client.post(f"/api/library/controls/{control['id']}/documents", headers=h,
                    json={"document_id": doc["id"]})

    r = app_client.post(f"/api/documents/{doc['id']}/save-as-template", headers=h,
                        json={"title": "Remote access (ours)"})
    assert r.status_code == 201, r.text
    tid = r.json()["id"]
    d = app_client.get(f"/api/policy-templates/{tid}", headers=h).json()
    assert d["source"] == "ORGANISATION" and d["title"] == "Remote access (ours)"
    assert "Use the VPN." in d["content_html"]
    assert [c["ref"] for c in d["clauses"]] == ["A.8.5"]
    assert _list(app_client, h)["counts"]["organisation"] == 1
    assert [x["id"] for x in _list(app_client, h, framework="organisation")["templates"]] == [tid]
    assert "policy_template.saved_from_document" in _activity(tid)
    # a template cannot be saved as a template again
    assert app_client.post(f"/api/documents/{tid}/save-as-template", headers=h).status_code == 400


# ─────────────────────────────────────────────────────────────── RBAC

def test_viewer_browses_but_cannot_use_load_or_save(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tpl = _by_key(app_client, h)["access-control-policy"]
    vh, _ = _member_with_role(app_client, org["tenant_id"], "Viewer")
    assert app_client.get("/api/policy-templates", headers=vh).status_code == 200
    assert app_client.get(f"/api/policy-templates/{tpl['id']}", headers=vh).status_code == 200
    assert app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=vh).status_code == 403
    assert app_client.post("/api/policy-templates/load-builtins", headers=vh).status_code == 403
    doc = app_client.post("/api/documents", headers=h, json={
        "title": "X", "owner_person_id": _person(app_client, h)}).json()
    assert app_client.post(f"/api/documents/{doc['id']}/save-as-template",
                           headers=vh).status_code == 403


def test_editor_can_use_and_a_member_without_documents_cannot_see_templates(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tpl = _by_key(app_client, h)["incident-response-plan"]
    eh, _ = _member_with_role(app_client, org["tenant_id"], "Editor")
    r = app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=eh,
                        json={"owner_person_id": _person(app_client, h)})
    assert r.status_code == 201, r.text
    with _owner().begin() as c:     # a custom role with no documents permission at all
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'No docs')"),
                  {"i": rid, "t": org["tenant_id"]})
        c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) "
                          "VALUES (:r,'dashboard','view')"), {"r": rid})
    nh, _ = _member_with_role(app_client, org["tenant_id"], "No docs")
    assert app_client.get("/api/policy-templates", headers=nh).status_code == 403
    assert app_client.get(f"/api/policy-templates/{tpl['id']}", headers=nh).status_code == 403


def test_api_token_with_documents_scopes(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    r = app_client.post("/api/api-tokens", headers=h, json={
        "name": "ci", "permissions": ["documents.view"]})
    assert r.status_code == 201, r.text
    th = {"Authorization": f"Bearer {r.json()['token']}"}
    assert app_client.get("/api/policy-templates", headers=th).status_code == 200
    tpl = _by_key(app_client, h)["backup-recovery-policy"]
    assert app_client.post(f"/api/policy-templates/{tpl['id']}/use", headers=th).status_code == 403


# ─────────────────────────────────────────────────────────────── tenant isolation

def test_templates_do_not_leak_between_organisations(app_client):
    a, _ = _signup(app_client)
    b, _ = _signup(app_client)
    tpl_a = _by_key(app_client, _h(a))["access-control-policy"]
    ids_b = {x["id"] for x in _list(app_client, _h(b))["templates"]}
    assert tpl_a["id"] not in ids_b
    for call in (lambda: app_client.get(f"/api/policy-templates/{tpl_a['id']}", headers=_h(b)),
                 lambda: app_client.post(f"/api/policy-templates/{tpl_a['id']}/use", headers=_h(b))):
        assert call().status_code == 404


def test_policy_template_clauses_is_under_rls_as_app_rw(app_client):
    from api.core.database import engine
    a, _ = _signup(app_client)
    b, _ = _signup(app_client)
    with engine.connect() as c:
        c.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, false)"),
                  {"t": a["tenant_id"]})
        seen = {r[0] for r in c.execute(sqltext(
            "SELECT DISTINCT tenant_id FROM policy_template_clauses"))}
        c.execute(sqltext("SELECT set_config('audit_rail.tenant_id', '', false)"))
        none = c.execute(sqltext("SELECT count(*) FROM policy_template_clauses")).scalar()
    assert seen == {a["tenant_id"]}
    assert none == 0
    with _owner().connect() as c:
        row = c.execute(sqltext("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE relname='policy_template_clauses'")).one()
        assert tuple(row) == (True, False)
        assert c.execute(sqltext("SELECT count(*) FROM pg_policies WHERE "
                                 "tablename='policy_template_clauses' AND "
                                 "policyname='tenant_isolation'")).scalar() == 1


# ─────────────────────────────────────────────────────────────── the hand migration

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_creates_everything_on_a_1_2_database(app_client):
    """Drop the #29 objects (what a 1.2.0 database looks like), run the file twice, check, and
    roll the whole thing back so the shared test database is left as it was."""
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("DROP TABLE policy_template_clauses"))
            c.execute(sqltext("DROP INDEX uq_documents_template_source, idx_documents_created_from, "
                              "uq_soa_framework"))
            c.execute(sqltext("ALTER TABLE documents DROP COLUMN created_from_document_id, "
                              "DROP COLUMN template_source_key"))
            c.execute(sqltext("ALTER TABLE applicability_statements DROP COLUMN "
                              "implementation_status, DROP COLUMN updated_at, "
                              "DROP COLUMN updated_by_user_id"))
            c.execute(sqltext("ALTER TABLE statements_of_applicability DROP COLUMN "
                              "last_exported_at, DROP COLUMN last_exported_by_user_id"))
            c.execute(sqltext("DROP INDEX uq_one_generator_doc"))
            c.execute(sqltext("CREATE UNIQUE INDEX uq_one_generator_doc ON documents "
                              "(tenant_id, generator_key) WHERE generator_key IS NOT NULL "
                              "AND status = 'ACTIVE'"))
            _apply_migration(c)
            _apply_migration(c)
            cols = {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT table_name, column_name FROM information_schema.columns "
                "WHERE table_schema='public'"))}
            from api.main import _REQUIRED_COLUMNS
            for tbl, col, hint in _REQUIRED_COLUMNS:
                if "29-policy-templates.sql" in hint:
                    assert (tbl, col) in cols, (tbl, col)
            assert c.execute(sqltext("SELECT relrowsecurity AND NOT relforcerowsecurity FROM "
                                     "pg_class WHERE relname='policy_template_clauses'")).scalar()
            assert c.execute(sqltext(
                "SELECT has_table_privilege('app_rw','policy_template_clauses','INSERT')")).scalar()
            for name in ("documents_created_from_fk", "ptc_document_fk",
                         "applicability_statements_implementation_status_check"):
                assert c.execute(sqltext("SELECT count(*) FROM pg_constraint WHERE conname=:n"),
                                 {"n": name}).scalar() == 1, name
            assert "<> 'soa'" in c.execute(sqltext(
                "SELECT indexdef FROM pg_indexes WHERE indexname='uq_one_generator_doc'")).scalar()
            assert c.execute(sqltext("SELECT count(*) FROM pg_indexes WHERE indexname IN "
                                     "('uq_soa_framework','uq_documents_template_source')")).scalar() == 2
        finally:
            tx.rollback()


def test_migration_backfills_soa_on_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 29')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='soa' AND role_id IN "
                          "(SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='soa'"), {"t": tid})}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", "view"), ("Admin", "edit"), ("Editor", "view"),
                             ("Editor", "edit"), ("Viewer", "view")}


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_stops_on_duplicate_soas(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fid = _frameworks(app_client, h)["SOC2"]["id"]
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("DROP INDEX uq_soa_framework"))
            for _ in range(2):
                c.execute(sqltext("INSERT INTO statements_of_applicability (id,tenant_id,name,"
                                  "framework_id) VALUES (:i,:t,'dup',:f)"),
                          {"i": str(uuid.uuid4()), "t": org["tenant_id"], "f": fid})
            with pytest.raises(Exception, match="more than one SoA"):
                _apply_migration(c)
        finally:
            tx.rollback()


def test_boot_guard_names_the_migration():
    from api.main import _REQUIRED_COLUMNS
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in [("documents", "template_source_key"), ("documents", "created_from_document_id"),
                ("policy_template_clauses", "document_id"),
                ("applicability_statements", "implementation_status"),
                ("statements_of_applicability", "last_exported_at")]:
        assert "29-policy-templates.sql" in hints[key]


def test_schema_and_migration_agree_on_the_new_columns():
    schema = (MIG.parent.parent / "schema.sql").read_text()
    mig = MIG.read_text()
    for col in ("template_source_key", "created_from_document_id", "implementation_status",
                "last_exported_at", "last_exported_by_user_id", "updated_by_user_id"):
        assert col in schema and col in mig, col
    assert "CREATE TABLE policy_template_clauses" in schema
    assert "CREATE TABLE IF NOT EXISTS policy_template_clauses" in mig
