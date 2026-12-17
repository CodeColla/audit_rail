"""#33 — public trust page with an optional NDA gate: staff settings and queue, document
visibility, the unauthenticated routes, the NDA signature through the signing engine, grants
with expiry, RBAC (`trust_center` module), cross-tenant isolation, RLS, email, webhooks and the
hand migration.

Every test signs up its own organisation(s), so nothing depends on another test's rows. The app
runs as app_rw (see conftest.py); direct row checks use the owner engine.
"""

import re
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "33-trust-center.sql"
UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _owner():
    from api.core.database import owner_engine
    return owner_engine


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    """Mail off and fresh rate-limit windows for every test (the env file may name an SMTP host)."""
    from api.core import mailer
    from api.core.config import settings
    from api.routers import trust_center
    monkeypatch.setattr(settings, "smtp_host", "")
    mailer.set_adapter(None)
    trust_center.reset_rate_limits()
    yield
    mailer.set_adapter(None)
    trust_center.reset_rate_limits()


# ── fixtures-as-functions ────────────────────────────────────────────────────────────────

class Org:
    def __init__(self, client):
        body, self.email = _signup(client)
        self.tid = body["tenant_id"]
        self.h = {"Authorization": f"Bearer {body['access_token']}"}
        self.c = client
        r = client.post("/api/people", headers=self.h, json={
            "full_name": "Doc Owner", "email": f"docowner-{uuid.uuid4().hex[:8]}@example.com"})
        assert r.status_code == 201, r.text
        self.person = r.json()["id"]
        self.slug = f"org-{uuid.uuid4().hex[:10]}"

    def doc(self, title, visibility="NONE", publish=True, content=None):
        c, h = self.c, self.h
        r = c.post("/api/documents", headers=h, json={
            "title": title, "owner_person_id": self.person, "document_type": "POLICY",
            "content": content or f"# {title}\n\nBody of {title}."})
        assert r.status_code == 201, r.text
        doc_id, vid = r.json()["id"], r.json()["version_id"]
        if publish:
            self.publish_version(doc_id, vid)
        if visibility != "NONE":
            p = c.patch(f"/api/documents/{doc_id}", headers=h, json={"trust_visibility": visibility})
            assert p.status_code == 200, p.text
        return doc_id

    def publish_version(self, doc_id, vid):
        c, h = self.c, self.h
        sub = c.post(f"/api/documents/{doc_id}/versions/{vid}/submit", headers=h,
                     json={"threshold_required": 1, "approver_person_ids": [self.person]})
        assert sub.status_code == 201, sub.text
        c.post(f"/api/documents/approvals/{sub.json()['approval_id']}/decide", headers=h,
               json={"approver_person_id": self.person, "state": "APPROVED"})
        p = c.post(f"/api/documents/{doc_id}/versions/{vid}/publish", headers=h)
        assert p.status_code == 200, p.text

    def settings(self, **over):
        body = {"slug": self.slug, "headline": "Security at Example", "intro_markdown": "We care.",
                "nda_document_id": None, "is_published": True, "show_certifications": True}
        body.update(over)
        r = self.c.put("/api/org/trust", headers=self.h, json=body)
        assert r.status_code == 200, r.text
        return r.json()

    def page(self):
        r = self.c.get(f"/api/trust/{self.slug}")
        assert r.status_code == 200, r.text
        return r.json()

    def ref(self, title):
        p = self.page()
        for d in p["public_documents"] + p["private_documents"]:
            if d["title"] == title:
                return d["ref"]
        raise AssertionError(f"{title} not on the page")

    def ask(self, title, email=None, name="Jordan Visitor", company="Example Bank Ltd"):
        email = email or f"visitor-{uuid.uuid4().hex[:8]}@bank.example"
        r = self.c.post(f"/api/trust/{self.slug}/requests", json={
            "document_ref": self.ref(title), "name": name, "company": company, "email": email})
        assert r.status_code == 202, r.text
        return self.request_for(email)

    def request_for(self, email):
        rows = self.c.get("/api/org/trust/requests", headers=self.h).json()["requests"]
        hit = [r for r in rows if r["requester_email"] == email]
        # newest decision first: an open request beats an older closed one made the same second
        hit.sort(key=lambda r: r["status"] != "REQUESTED")
        assert hit, f"no request for {email}"
        return hit[0]


def _activity(entity_id):
    with _owner().connect() as c:
        return [r[0] for r in c.execute(sqltext(
            "SELECT action FROM activity_log WHERE entity_id=:e ORDER BY seq"), {"e": entity_id})]


def _tcda(request_id):
    with _owner().connect() as c:
        return dict(c.execute(sqltext("SELECT * FROM trust_center_document_access WHERE id=:i"),
                              {"i": request_id}).mappings().first())


def _token_from(path):
    return path.rsplit("/", 1)[1]


# ═══════════════════════════════════════════════════════════════════ staff settings

def test_settings_defaults_then_save_and_publish(app_client):
    o = Org(app_client)
    got = app_client.get("/api/org/trust", headers=o.h).json()
    assert got["exists"] is False and got["is_published"] is False
    assert got["headline"].startswith("Security and compliance at ")
    assert got["documents"] == [] and got["waiting"] == 0

    saved = o.settings(is_published=False)
    assert saved["public_path"] == f"/trust/{o.slug}"
    assert app_client.get(f"/api/trust/{o.slug}").status_code == 404       # not yet published
    o.settings(is_published=True)
    page = o.page()
    assert page["headline"] == "Security at Example" and page["intro_markdown"] == "We care."
    acts = _activity(o.tid)
    assert "trust.settings_updated" in acts and "trust.published" in acts
    o.settings(is_published=False)
    assert "trust.unpublished" in _activity(o.tid)


def test_slug_rules_reserved_words_and_uniqueness(app_client):
    a, b = Org(app_client), Org(app_client)
    a.settings()
    for bad in ["ab", "-abc", "abc-", "Has Caps", "under_score", "a" * 61, "émile"]:
        r = app_client.put("/api/org/trust", headers=b.h, json={"slug": bad})
        assert r.status_code in (400, 422), (bad, r.status_code)
    assert app_client.put("/api/org/trust", headers=b.h, json={"slug": "admin"}).status_code == 400
    taken = app_client.put("/api/org/trust", headers=b.h, json={"slug": a.slug})
    assert taken.status_code == 409 and "taken" in taken.json()["detail"]
    assert app_client.put("/api/org/trust", headers=b.h,
                          json={"slug": a.slug, "is_published": False}).status_code == 409
    assert app_client.put("/api/org/trust", headers=b.h,
                          json={"slug": "x", "intro_markdown": "y" * 5001}).status_code == 422


def test_nda_document_must_be_own_active_and_published(app_client):
    a, b = Org(app_client), Org(app_client)
    draft = a.doc("Draft NDA", publish=False)
    foreign = b.doc("Their NDA")
    for nda in (draft, foreign, str(uuid.uuid4())):
        r = app_client.put("/api/org/trust", headers=a.h, json={"slug": a.slug, "nda_document_id": nda})
        assert r.status_code == 400, r.text
    ok = a.doc("Mutual NDA")
    a.settings(nda_document_id=ok)
    got = app_client.get("/api/org/trust", headers=a.h).json()
    assert got["nda_document_id"] == ok and got["nda_problem"] is None
    assert any(d["id"] == ok for d in got["nda_candidates"])


# ═══════════════════════════════════════════════════════════════════ RBAC

def test_roles_viewer_reads_editor_works_queue_admin_configures(app_client):
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings()
    req = o.ask("SOC 2 summary")
    viewer, _ = _member_with_role(app_client, o.tid, "Viewer")
    editor, _ = _member_with_role(app_client, o.tid, "Editor")
    admin, _ = _member_with_role(app_client, o.tid, "Admin")

    assert app_client.get("/api/org/trust", headers=viewer).status_code == 200
    assert app_client.get("/api/org/trust/requests", headers=viewer).status_code == 200
    assert app_client.put("/api/org/trust", headers=viewer, json={"slug": o.slug}).status_code == 403
    for action in ("grant", "revoke", "nda-link", "access-link"):
        assert app_client.post(f"/api/org/trust/requests/{req['id']}/{action}", headers=viewer,
                               json={}).status_code == 403, action
    assert app_client.post(f"/api/org/trust/requests/{req['id']}/reject", headers=viewer,
                           json={"reason": "x"}).status_code == 403

    assert app_client.put("/api/org/trust", headers=editor, json={"slug": o.slug}).status_code == 403
    g = app_client.post(f"/api/org/trust/requests/{req['id']}/grant", headers=editor, json={})
    assert g.status_code == 200, g.text

    r = app_client.put("/api/org/trust", headers=admin, json={
        "slug": o.slug, "headline": "By admin", "is_published": True})
    assert r.status_code == 200, r.text
    assert o.page()["headline"] == "By admin"

    me = app_client.get("/api/auth/me", headers=editor).json()
    assert "trust_center.approve" in me["permissions"] and "trust_center.edit" not in me["permissions"]


def test_custom_role_without_module_is_refused_and_tokens_take_the_scope(app_client):
    o = Org(app_client)
    r = app_client.post("/api/roles", headers=o.h, json={
        "name": "Docs only", "permissions": ["documents.view", "documents.edit"]})
    assert r.status_code == 201, r.text
    from api.domain.passwords import set_password
    h, _ = _member_with_role(app_client, o.tid, "Docs only")
    assert app_client.get("/api/org/trust", headers=h).status_code == 403

    tok = app_client.post("/api/api-tokens", headers=o.h, json={
        "name": "trust reader", "permissions": ["trust_center.view"]})
    assert tok.status_code == 201, tok.text
    th = {"Authorization": f"Bearer {tok.json()['token']}"}
    assert app_client.get("/api/org/trust/requests", headers=th).status_code == 200
    assert app_client.put("/api/org/trust", headers=th, json={"slug": o.slug}).status_code == 403


# ═══════════════════════════════════════════════════════════════════ document visibility

def test_document_visibility_defaults_none_and_public_needs_publish(app_client):
    o = Org(app_client)
    doc = o.doc("Visibility doc")
    detail = app_client.get(f"/api/documents/{doc}", headers=o.h).json()
    assert detail["trust_visibility"] == "NONE"
    listed = [d for d in app_client.get("/api/documents", headers=o.h).json() if d["id"] == doc]
    assert listed[0]["trust_visibility"] == "NONE"
    assert app_client.patch(f"/api/documents/{doc}", headers=o.h,
                            json={"trust_visibility": "SECRET"}).status_code == 400

    app_client.post("/api/roles", headers=o.h, json={
        "name": "Doc editor", "permissions": ["documents.view", "documents.edit", "documents.add"]})
    h, _ = _member_with_role(app_client, o.tid, "Doc editor")
    assert app_client.patch(f"/api/documents/{doc}", headers=h,
                            json={"trust_visibility": "PRIVATE"}).status_code == 200
    r = app_client.patch(f"/api/documents/{doc}", headers=h, json={"trust_visibility": "PUBLIC"})
    assert r.status_code == 403 and "publish" in r.json()["detail"]
    created = app_client.post("/api/documents", headers=h, json={
        "title": "x", "owner_person_id": o.person, "trust_visibility": "PUBLIC"})
    assert created.status_code == 403
    editor, _ = _member_with_role(app_client, o.tid, "Editor")
    assert app_client.patch(f"/api/documents/{doc}", headers=editor,
                            json={"trust_visibility": "PUBLIC"}).status_code == 200
    assert app_client.get(f"/api/documents/{doc}", headers=o.h).json()["trust_visibility"] == "PUBLIC"
    # The details form sends the visibility back unchanged: that must not need documents.publish,
    # or someone without it could never edit a public document's other details.
    unchanged = app_client.patch(f"/api/documents/{doc}", headers=h,
                                 json={"trust_visibility": "PUBLIC", "review_cadence_months": 6})
    assert unchanged.status_code == 200, unchanged.text
    # Taking a document off the public page needs only documents.edit.
    assert app_client.patch(f"/api/documents/{doc}", headers=h,
                            json={"trust_visibility": "PRIVATE"}).status_code == 200


# ═══════════════════════════════════════════════════════════════════ public page

def test_unknown_and_unpublished_slugs_are_the_same_404(app_client):
    o = Org(app_client)
    o.settings(is_published=False)
    a = app_client.get(f"/api/trust/{o.slug}")
    b = app_client.get(f"/api/trust/no-such-page-{uuid.uuid4().hex[:6]}")
    c = app_client.get("/api/trust/..%2F..%2Fetc")
    assert a.status_code == b.status_code == c.status_code == 404
    assert a.json() == b.json()
    assert app_client.post(f"/api/trust/{o.slug}/requests", json={
        "document_ref": "x", "name": "n", "email": "a@b.example"}).status_code == 404


def test_page_shows_only_shared_published_active_documents_and_no_ids(app_client):
    o = Org(app_client)
    o.doc("Info Sec Policy", "PUBLIC")
    o.doc("Pen test summary", "PRIVATE")
    o.doc("Internal only", "NONE")
    o.doc("Draft public", "PUBLIC", publish=False)
    archived = o.doc("Archived public", "PUBLIC")
    app_client.patch(f"/api/documents/{archived}", headers=o.h, json={"status": "ARCHIVED"})
    o.settings()
    r = app_client.get(f"/api/trust/{o.slug}")
    page = r.json()
    assert [d["title"] for d in page["public_documents"]] == ["Info Sec Policy"]
    assert [d["title"] for d in page["private_documents"]] == ["Pen test summary"]
    assert set(page["private_documents"][0]) == {"ref", "title", "document_type"}
    assert page["public_documents"][0]["version_label"] == "1.0"
    assert not UUID_RE.search(r.text), "a database id leaked onto the public page"
    assert o.tid not in r.text and "Body of" not in r.text


def test_certifications_summary_is_names_and_status_only_and_can_be_hidden(app_client):
    o = Org(app_client)
    o.settings(show_certifications=True)
    certs = o.page()["certifications"]
    for c in certs:
        assert set(c) == {"name", "status"} and c["status"] in ("Ready", "In progress")
    o.settings(show_certifications=False)
    assert o.page()["certifications"] == []


def test_public_download_serves_public_only(app_client):
    o = Org(app_client)
    pub = o.doc("Info Sec Policy", "PUBLIC")
    o.doc("Pen test summary", "PRIVATE")
    o.settings()
    r = app_client.get(f"/api/trust/{o.slug}/documents/{o.ref('Info Sec Policy')}/download")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert "attachment" in r.headers["content-disposition"]
    assert "trust.document_downloaded" in _activity(pub)
    assert app_client.get(f"/api/trust/{o.slug}/documents/{o.ref('Pen test summary')}/download"
                          ).status_code == 404
    assert app_client.get(f"/api/trust/{o.slug}/documents/{pub}/download").status_code == 404
    assert app_client.get(f"/api/trust/{o.slug}/documents/deadbeef/download").status_code == 404


# ═══════════════════════════════════════════════════════════════════ access requests

def test_request_access_validates_and_never_duplicates(app_client):
    o = Org(app_client)
    o.doc("Pen test summary", "PRIVATE")
    o.doc("Info Sec Policy", "PUBLIC")
    o.settings()
    ref = o.ref("Pen test summary")
    url = f"/api/trust/{o.slug}/requests"
    ok = {"document_ref": ref, "name": "Jordan", "company": "Bank", "email": "Jordan@Bank.example"}
    r1 = app_client.post(url, json=ok)
    r2 = app_client.post(url, json=ok)
    assert r1.status_code == r2.status_code == 202 and r1.json() == r2.json()
    rows = app_client.get("/api/org/trust/requests", headers=o.h).json()["requests"]
    assert [r["requester_email"] for r in rows] == ["jordan@bank.example"]
    assert rows[0]["status"] == "REQUESTED" and rows[0]["nda_state"] == "not_required"
    assert "trust.access_requested" in _activity(rows[0]["id"])

    assert app_client.post(url, json={**ok, "email": "not-an-email"}).status_code == 400
    assert app_client.post(url, json={**ok, "name": "  "}).status_code == 400
    assert app_client.post(url, json={**ok, "document_ref": o.ref("Info Sec Policy")}).status_code == 404
    assert app_client.post(url, json={**ok, "document_ref": "nope"}).status_code == 404
    assert app_client.post(url, json={**ok, "status": "GRANTED"}).status_code == 422
    assert app_client.post(url, json={**ok, "name": "x" * 121}).status_code == 422
    # control characters are stripped, not stored
    app_client.post(url, json={**ok, "email": "ctl@bank.example", "name": "Ctl\x00Name\x07"})
    assert o.request_for("ctl@bank.example")["requester_name"] == "CtlName"


def test_request_endpoint_is_rate_limited_per_ip_and_per_page(app_client, monkeypatch):
    from api.routers import trust_center
    o = Org(app_client)
    o.doc("Pen test summary", "PRIVATE")
    o.settings()
    ref = o.ref("Pen test summary")
    monkeypatch.setattr(trust_center, "REQUEST_LIMIT_PER_IP", (3, 600))
    url = f"/api/trust/{o.slug}/requests"
    codes = [app_client.post(url, json={"document_ref": ref, "name": "n",
                                        "email": f"r{i}@bank.example"}).status_code for i in range(4)]
    assert codes == [202, 202, 202, 429]
    trust_center.reset_rate_limits()
    monkeypatch.setattr(trust_center, "REQUEST_LIMIT_PER_IP", (100, 600))
    monkeypatch.setattr(trust_center, "REQUEST_LIMIT_PER_PAGE", (1, 3600))
    assert app_client.post(url, json={"document_ref": ref, "name": "n",
                                      "email": "p1@bank.example"}).status_code == 202
    r = app_client.post(url, json={"document_ref": ref, "name": "n", "email": "p2@bank.example"})
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0


def test_open_requests_per_page_are_capped(app_client, monkeypatch):
    from api.routers import trust_center
    o = Org(app_client)
    o.doc("Pen test summary", "PRIVATE")
    o.settings()
    monkeypatch.setattr(trust_center, "MAX_PENDING_PER_PAGE", 2)
    for i in range(2):
        o.ask("Pen test summary", email=f"c{i}@bank.example")
    r = app_client.post(f"/api/trust/{o.slug}/requests", json={
        "document_ref": o.ref("Pen test summary"), "name": "n", "email": "c9@bank.example"})
    assert r.status_code == 429


def test_public_reads_are_rate_limited(app_client, monkeypatch):
    from api.routers import trust_center
    o = Org(app_client)
    o.settings()
    monkeypatch.setattr(trust_center, "READ_LIMIT_PER_IP", (2, 60))
    codes = [app_client.get(f"/api/trust/{o.slug}").status_code for _ in range(3)]
    assert codes == [200, 200, 429]


# ═══════════════════════════════════════════════════════════════════ NDA gate

def test_nda_flow_sign_then_grant_then_download(app_client):
    o = Org(app_client)
    nda = o.doc("Mutual NDA", content="# Mutual NDA\n\nKeep it secret.")
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=nda)
    assert o.page()["nda_required"] is True
    req = o.ask("SOC 2 summary", email="sam@bank.example", company="Example Payments")
    assert req["nda_state"] == "not_signed" and req["nda_link_live"] is False   # mail is off

    blocked = app_client.post(f"/api/org/trust/requests/{req['id']}/grant", headers=o.h, json={})
    assert blocked.status_code == 409 and "NDA" in blocked.json()["detail"]

    link = app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link", headers=o.h)
    assert link.status_code == 200, link.text
    assert link.json()["mailed"] is False
    raw = _token_from(link.json()["sign_path"])
    page = app_client.get(f"/api/sign/{raw}").json()
    assert page["kind"] == "NDA" and page["document_title"] == "Mutual NDA"
    assert page["signer_email"] == "sam@bank.example" and page["requested_document"] == "SOC 2 summary"
    assert "on behalf of Example Payments" in page["consent_text"]
    assert "Keep it secret" in page["content"]

    assert app_client.post(f"/api/sign/{raw}", json={"signer_name": "", "agree": True}).status_code == 400
    s = app_client.post(f"/api/sign/{raw}", json={"signer_name": "Sam Patel", "agree": True})
    assert s.status_code == 200 and s.json()["kind"] == "NDA", s.text
    assert app_client.post(f"/api/sign/{raw}", json={"signer_name": "Sam", "agree": True}).status_code == 410

    row = _tcda(req["id"])
    with _owner().connect() as c:
        sig = c.execute(sqltext("SELECT * FROM electronic_signatures WHERE id=:i"),
                        {"i": row["nda_signature_id"]}).mappings().first()
        sha = c.execute(sqltext(
            "SELECT v.content_sha256 FROM documents d JOIN document_versions v "
            "ON v.id = d.current_published_version_id WHERE d.id=:d"), {"d": nda}).scalar()
    assert sig["signer_person_id"] is None and sig["signer_label"] == "sam@bank.example"
    assert sig["signer_name"] == "Sam Patel" and sig["file_sha256"] == sha
    assert "trust.nda_signed" in _activity(req["id"])
    assert o.request_for("sam@bank.example")["nda_state"] == "signed"

    g = app_client.post(f"/api/org/trust/requests/{req['id']}/grant", headers=o.h,
                        json={"expires_on": "2099-12-31"})
    assert g.status_code == 200, g.text
    assert g.json()["expires_at"] == "2099-12-31T23:59:59Z"
    tok = _token_from(g.json()["access_path"])
    assert g.json()["access_path"] == f"/trust/{o.slug}/access/{tok}"
    info = app_client.get(f"/api/trust/access/{tok}").json()
    assert info["document_title"] == "SOC 2 summary" and info["organisation"]
    d = app_client.get(f"/api/trust/access/{tok}/download")
    assert d.status_code == 200 and d.content.startswith(b"%PDF")
    row = _tcda(req["id"])
    assert row["download_count"] == 1 and row["granted_by_person_id"] is not None
    assert row["access_token_hash"] != tok and len(row["access_token_hash"]) == 64


def test_db_trigger_refuses_an_unsigned_grant_when_an_nda_is_configured(app_client):
    from api.core.database import engine, tenant_scope
    o = Org(app_client)
    nda = o.doc("Mutual NDA")
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=nda)
    req = o.ask("SOC 2 summary")
    with tenant_scope(o.tid), pytest.raises(Exception, match="signed NDA"):
        with engine.begin() as c:
            c.execute(sqltext("UPDATE trust_center_document_access SET status='GRANTED', "
                              "granted_at=now_iso() WHERE id=:i"), {"i": req["id"]})
    # with no tenant scope app_rw cannot even see the row, and the gate does not fail open
    with tenant_scope(None), engine.begin() as c:
        n = c.execute(sqltext("UPDATE trust_center_document_access SET status='GRANTED', "
                              "granted_at=now_iso() WHERE id=:i"), {"i": req["id"]}).rowcount
    assert n == 0
    with pytest.raises(Exception, match="signed NDA"):
        with _owner().begin() as c:
            c.execute(sqltext("UPDATE trust_center_document_access SET status='GRANTED', "
                              "granted_at=now_iso() WHERE id=:i"), {"i": req["id"]})


def test_without_an_nda_a_grant_needs_no_signature(app_client):
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=None)
    req = o.ask("SOC 2 summary")
    g = app_client.post(f"/api/org/trust/requests/{req['id']}/grant", headers=o.h, json={})
    assert g.status_code == 200, g.text
    assert g.json()["expires_at"] is None
    row = _tcda(req["id"])
    assert row["status"] == "GRANTED" and row["nda_signature_id"] is None and row["granted_at"]
    # granted_at is still required by the CHECK that replaced the old one
    with pytest.raises(Exception, match="tcda_grant_needs_ts"):
        with _owner().begin() as c:
            c.execute(sqltext("UPDATE trust_center_document_access SET granted_at=NULL "
                              "WHERE id=:i"), {"i": req["id"]})
    assert app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link",
                           headers=o.h).status_code == 400


def test_existing_grant_keeps_working_after_an_nda_is_added(app_client):
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings()
    req = o.ask("SOC 2 summary")
    tok = _token_from(app_client.post(f"/api/org/trust/requests/{req['id']}/grant",
                                      headers=o.h, json={}).json()["access_path"])
    o.settings(nda_document_id=o.doc("Mutual NDA"))
    assert app_client.get(f"/api/trust/access/{tok}/download").status_code == 200
    # download counting is an UPDATE of a GRANTED row: the gate must not re-check it
    assert _tcda(req["id"])["download_count"] == 1


def test_changing_or_republishing_the_nda_revokes_live_nda_links(app_client):
    o = Org(app_client)
    nda = o.doc("Mutual NDA")
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=nda)
    req = o.ask("SOC 2 summary")
    raw = _token_from(app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link",
                                      headers=o.h).json()["sign_path"])
    # a fresh link revokes the previous one
    raw2 = _token_from(app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link",
                                       headers=o.h).json()["sign_path"])
    assert app_client.get(f"/api/sign/{raw}").status_code == 410
    assert app_client.get(f"/api/sign/{raw2}").status_code == 200
    # publishing a new NDA version revokes it
    nv = app_client.post(f"/api/documents/{nda}/versions", headers=o.h, json={"bump": "minor"})
    assert nv.status_code == 201, nv.text
    o.publish_version(nda, nv.json()["version_id"])
    assert app_client.get(f"/api/sign/{raw2}").status_code == 410
    raw3 = _token_from(app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link",
                                       headers=o.h).json()["sign_path"])
    assert app_client.get(f"/api/sign/{raw3}").json()["version_label"] == "1.1"
    # choosing another NDA revokes it too
    o.settings(nda_document_id=o.doc("Other NDA"))
    assert app_client.get(f"/api/sign/{raw3}").status_code == 410


def test_nda_link_is_dead_once_the_request_is_decided(app_client):
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=o.doc("Mutual NDA"))
    req = o.ask("SOC 2 summary")
    raw = _token_from(app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link",
                                      headers=o.h).json()["sign_path"])
    assert app_client.post(f"/api/org/trust/requests/{req['id']}/reject", headers=o.h,
                           json={"reason": "Not a customer"}).status_code == 200
    assert app_client.get(f"/api/sign/{raw}").status_code == 410
    assert app_client.post(f"/api/sign/{raw}", json={"signer_name": "x", "agree": True}).status_code == 410


# ═══════════════════════════════════════════════════════════════════ access links

def _granted(o, title="SOC 2 summary", **grant):
    o.doc(title, "PRIVATE")
    o.settings()
    req = o.ask(title)
    g = o.c.post(f"/api/org/trust/requests/{req['id']}/grant", headers=o.h, json=grant)
    assert g.status_code == 200, g.text
    return req, _token_from(g.json()["access_path"])


def test_revoked_access_stops_downloads(app_client):
    o = Org(app_client)
    req, tok = _granted(o)
    assert app_client.post(f"/api/org/trust/requests/{req['id']}/revoke", headers=o.h).status_code == 200
    for path in (f"/api/trust/access/{tok}", f"/api/trust/access/{tok}/download"):
        r = app_client.get(path)
        assert r.status_code == 410 and "withdrawn" in r.json()["detail"]
    assert "trust.access_revoked" in _activity(req["id"])
    assert app_client.post(f"/api/org/trust/requests/{req['id']}/access-link",
                           headers=o.h).status_code == 409


def test_expired_grant_stops_working(app_client):
    o = Org(app_client)
    req, tok = _granted(o, expires_on="2099-01-01")
    assert app_client.get(f"/api/trust/access/{tok}/download").status_code == 200
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE trust_center_document_access SET expires_at='2020-01-01T23:59:59Z' "
                          "WHERE id=:i"), {"i": req["id"]})
    for path in (f"/api/trust/access/{tok}", f"/api/trust/access/{tok}/download"):
        r = app_client.get(path)
        assert r.status_code == 410 and "expired" in r.json()["detail"]
    assert o.request_for(req["requester_email"])["expired"] is True
    assert app_client.post(f"/api/org/trust/requests/{req['id']}/access-link",
                           headers=o.h).status_code == 409


def test_rotating_the_link_kills_the_old_one(app_client):
    o = Org(app_client)
    req, old = _granted(o)
    r = app_client.post(f"/api/org/trust/requests/{req['id']}/access-link", headers=o.h)
    assert r.status_code == 200
    new = _token_from(r.json()["access_path"])
    assert app_client.get(f"/api/trust/access/{old}").status_code == 404
    assert app_client.get(f"/api/trust/access/{new}").status_code == 200
    assert "trust.access_link_rotated" in _activity(req["id"])


def test_unpublishing_the_page_or_unsharing_the_document_stops_access(app_client):
    o = Org(app_client)
    req, tok = _granted(o)
    o.settings(is_published=False)
    assert app_client.get(f"/api/trust/access/{tok}").status_code == 404
    o.settings(is_published=True)
    assert app_client.get(f"/api/trust/access/{tok}").status_code == 200
    app_client.patch(f"/api/documents/{req['document_id']}", headers=o.h, json={"trust_visibility": "NONE"})
    assert app_client.get(f"/api/trust/access/{tok}/download").status_code == 410
    app_client.patch(f"/api/documents/{req['document_id']}", headers=o.h, json={"trust_visibility": "PRIVATE"})
    app_client.patch(f"/api/documents/{req['document_id']}", headers=o.h, json={"status": "ARCHIVED"})
    assert app_client.get(f"/api/trust/access/{tok}/download").status_code == 410
    assert app_client.get("/api/trust/access/not-a-real-token").status_code == 404


def test_state_machine_guards(app_client):
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings()
    req = o.ask("SOC 2 summary")
    base = f"/api/org/trust/requests/{req['id']}"
    assert app_client.post(f"{base}/grant", headers=o.h, json={"expires_on": "2020-01-01"}).status_code == 400
    assert app_client.post(f"{base}/grant", headers=o.h, json={"expires_on": "garbage"}).status_code == 422
    assert app_client.post(f"{base}/revoke", headers=o.h).status_code == 409
    assert app_client.post(f"{base}/reject", headers=o.h, json={"reason": "   "}).status_code == 400
    assert app_client.post(f"{base}/reject", headers=o.h, json={}).status_code == 422
    assert app_client.post(f"{base}/reject", headers=o.h, json={"reason": "No NDA on file"}).status_code == 200
    row = _tcda(req["id"])
    assert row["status"] == "REJECTED" and row["rejected_reason"] == "No NDA on file"
    assert app_client.post(f"{base}/grant", headers=o.h, json={}).status_code == 409
    assert app_client.post(f"{base}/reject", headers=o.h, json={"reason": "again"}).status_code == 409
    # a rejected requester may ask again (the live-request index is partial)
    again = o.ask("SOC 2 summary", email=req["requester_email"])
    assert again["id"] != req["id"] and again["status"] == "REQUESTED"
    filt = app_client.get("/api/org/trust/requests?status=REJECTED", headers=o.h).json()
    assert [r["id"] for r in filt["requests"]] == [req["id"]]
    assert filt["counts"] == {"REJECTED": 1, "REQUESTED": 1}
    assert app_client.get("/api/org/trust/requests?status=BOGUS", headers=o.h).status_code == 422


# ═══════════════════════════════════════════════════════════════════ isolation

def test_cross_tenant_isolation(app_client):
    a, b = Org(app_client), Org(app_client)
    a.doc("A private", "PRIVATE")
    a.doc("A public", "PUBLIC")
    b.doc("B public", "PUBLIC")
    a.settings()
    b.settings()
    req = a.ask("A private")
    a_pub_ref = a.ref("A public")

    assert [d["title"] for d in b.page()["public_documents"]] == ["B public"]
    assert app_client.get(f"/api/trust/{b.slug}/documents/{a_pub_ref}/download").status_code == 404
    assert app_client.post(f"/api/trust/{b.slug}/requests", json={
        "document_ref": a.ref("A private"), "name": "x", "email": "x@bank.example"}).status_code == 404
    assert app_client.get("/api/org/trust/requests", headers=b.h).json()["requests"] == []
    for action, body in (("grant", {}), ("reject", {"reason": "x"}), ("revoke", {}),
                         ("nda-link", {}), ("access-link", {})):
        assert app_client.post(f"/api/org/trust/requests/{req['id']}/{action}", headers=b.h,
                               json=body).status_code in (400, 404), action
    assert _tcda(req["id"])["status"] == "REQUESTED"
    # B cannot point its NDA at A's document, nor show A's document via visibility
    assert app_client.put("/api/org/trust", headers=b.h, json={
        "slug": b.slug, "nda_document_id": req["document_id"]}).status_code == 400
    assert app_client.patch(f"/api/documents/{req['document_id']}", headers=b.h,
                            json={"trust_visibility": "PUBLIC"}).status_code == 404
    # refs differ per tenant even for the same document id shape
    from api.routers.trust_center import doc_ref
    assert doc_ref(a.tid, req["document_id"]) != doc_ref(b.tid, req["document_id"])


def test_rls_and_definer_functions(app_client):
    from api.core.database import engine, tenant_scope
    a = Org(app_client)
    a.doc("A private", "PRIVATE")
    a.settings()
    a.ask("A private")
    with tenant_scope(None), engine.connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM trust_center")).scalar() == 0
        assert c.execute(sqltext("SELECT count(*) FROM trust_center_document_access")).scalar() == 0
        assert c.execute(sqltext("SELECT trust_center_tenant(:s)"), {"s": a.slug}).scalar() == a.tid
    a.settings(is_published=False)
    with tenant_scope(None), engine.connect() as c:
        assert c.execute(sqltext("SELECT trust_center_tenant(:s)"), {"s": a.slug}).scalar() is None
        assert c.execute(sqltext("SELECT trust_access_tenant('nope')")).scalar() is None
    with _owner().connect() as c:
        for fn in ("trust_center_tenant(text)", "trust_access_tenant(text)",
                   "trust_center_any_published()"):
            assert c.execute(sqltext("SELECT has_function_privilege('app_rw', :f, 'EXECUTE')"),
                             {"f": fn}).scalar()
            acl = c.execute(sqltext("SELECT proacl::text FROM pg_proc WHERE oid = to_regprocedure(:f)"),
                            {"f": fn}).scalar()
            assert acl and not re.search(r"(^|[{,])=X", acl), f"{fn} is executable by PUBLIC: {acl}"
        assert c.execute(sqltext("SELECT prosecdef FROM pg_proc WHERE proname='tcda_nda_gate'")).scalar()


# ═══════════════════════════════════════════════════════════════════ email and webhooks

def test_mail_on_sends_nda_link_and_access_granted(app_client, monkeypatch):
    from api.core import mailer
    rec = mailer.RecordingAdapter()
    mailer.set_adapter(rec)
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=o.doc("Mutual NDA"))
    req = o.ask("SOC 2 summary", email="mail@bank.example")
    mine = [m for m in rec.sent if m.to == "mail@bank.example"]   # the doc owner gets approval mail
    assert len(mine) == 1
    assert "/sign/" in mine[0].body and "NDA" in mine[0].subject
    assert req["nda_link_live"] is True
    raw = re.search(r"/sign/(\S+)", mine[0].body).group(1)
    assert app_client.post(f"/api/sign/{raw}", json={"signer_name": "Mail Person", "agree": True}).status_code == 200
    g = app_client.post(f"/api/org/trust/requests/{req['id']}/grant", headers=o.h,
                        json={"expires_on": "2099-06-30"})
    assert g.json()["mailed"] is True
    mine = [m for m in rec.sent if m.to == "mail@bank.example"]
    assert len(mine) == 2 and g.json()["access_path"] in mine[1].body
    assert "2099-06-30" in mine[1].body and "access granted" in mine[1].subject.lower()


def test_mail_off_queues_nothing(app_client):
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=o.doc("Mutual NDA"))
    req = o.ask("SOC 2 summary")
    link = app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link", headers=o.h).json()
    assert link["mailed"] is False
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM email_deliveries WHERE tenant_id=:t"),
                         {"t": o.tid}).scalar() == 0


def test_webhooks_carry_no_requester_identity(app_client):
    o = Org(app_client)
    ep = app_client.post("/api/webhooks", headers=o.h, json={
        "url": "https://example.invalid/hook", "description": "trust",
        "event_types": ["trust_access.requested", "trust_access.granted", "trust_access.revoked"]})
    assert ep.status_code == 201, ep.text
    req, _tok = _granted(o)
    app_client.post(f"/api/org/trust/requests/{req['id']}/revoke", headers=o.h)
    with _owner().connect() as c:
        rows = c.execute(sqltext("SELECT event_type, payload FROM webhook_deliveries "
                                 "WHERE endpoint_id=:e ORDER BY created_at"),
                         {"e": ep.json()["id"]}).all()
    assert [r[0] for r in rows] == ["trust_access.requested", "trust_access.granted",
                                    "trust_access.revoked"]
    for _type, payload in rows:
        assert req["requester_email"] not in payload and "Jordan" not in payload
        assert req["id"] in payload


# ═══════════════════════════════════════════════════════════════════ the hand migration

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_upgrades_a_1_2_0_shape_and_is_idempotent(app_client):
    """Put the touched objects back the way 1.2.0 had them, run the file twice, check, then roll
    the whole thing back (DDL is transactional), so the shared test database is unchanged."""
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("DROP TRIGGER trg_tcda_nda_gate ON trust_center_document_access"))
            c.execute(sqltext("DROP FUNCTION tcda_nda_gate(), trust_center_tenant(text), "
                              "trust_access_tenant(text)"))
            c.execute(sqltext("ALTER TABLE trust_center_document_access DROP CONSTRAINT tcda_grant_needs_ts"))
            c.execute(sqltext("ALTER TABLE trust_center_document_access DROP COLUMN access_token_hash"))
            c.execute(sqltext("ALTER TABLE trust_center DROP COLUMN show_certifications"))
            c.execute(sqltext(
                "ALTER TABLE trust_center_document_access ADD CONSTRAINT tcda_grant_needs_nda CHECK "
                "(status <> 'GRANTED' OR (nda_signature_id IS NOT NULL AND granted_at IS NOT NULL)) "
                # NOT VALID: other tests' no-NDA grants are in this shared database
                "NOT VALID"))
            c.execute(sqltext("DELETE FROM role_permissions WHERE module='trust_center' AND role_id IN "
                              "(SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})
            custom = str(uuid.uuid4())
            c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 33')"),
                      {"i": custom, "t": tid})
            for _ in range(2):
                _apply_migration(c)
                cons = set(c.execute(sqltext(
                    "SELECT conname FROM pg_constraint WHERE conname LIKE 'tcda_grant%'")).scalars())
                assert cons == {"tcda_grant_needs_ts"}
                assert c.execute(sqltext(
                    "SELECT count(*) FROM pg_trigger WHERE tgname='trg_tcda_nda_gate'")).scalar() == 1
                assert c.execute(sqltext(
                    "SELECT count(*) FROM information_schema.columns WHERE (table_name, column_name) IN "
                    "(('trust_center','show_certifications'),"
                    " ('trust_center_document_access','access_token_hash'))")).scalar() == 2
                assert c.execute(sqltext(
                    "SELECT has_function_privilege('app_rw','trust_center_tenant(text)','EXECUTE')")).scalar()
                granted = {(r[0], r[1]) for r in c.execute(sqltext(
                    "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                    "WHERE r.tenant_id=:t AND rp.module='trust_center'"), {"t": tid})}
                assert granted == {("Admin", "view"), ("Admin", "edit"), ("Admin", "approve"),
                                   ("Editor", "view"), ("Editor", "approve"), ("Viewer", "view")}
        finally:
            tx.rollback()


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _REQUIRED_FUNCTIONS
    cols = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    assert "33-trust-center.sql" in cols[("trust_center", "show_certifications")]
    assert "33-trust-center.sql" in cols[("trust_center_document_access", "access_token_hash")]
    fns = dict(_REQUIRED_FUNCTIONS)
    assert (fns["trust_center_tenant"] == fns["trust_access_tenant"]
            == fns["trust_center_any_published"] == "db/migrations/33-trust-center.sql")


def test_system_roles_in_code_match_the_backfill():
    from api.core.permissions import SYSTEM_ROLES
    want = {"Admin": {"view", "edit", "approve"}, "Editor": {"view", "approve"}, "Viewer": {"view"}}
    for name, actions in want.items():
        got = {a for m, a in SYSTEM_ROLES[name]["permissions"]() if m == "trust_center"}
        assert got == actions, name


# ═══════════════════════════════════════════════════════════════════ client address (gap a)

def _peer_client(peer):
    """A client whose TCP peer is `peer` (host, port). Starlette's TestClient cannot set it."""
    from fastapi.testclient import TestClient
    from api.main import app

    async def with_peer(scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            scope = {**scope, "client": peer}
        await app(scope, receive, send)
    return TestClient(with_peer)


def _fake_request(peer, *xff):
    from starlette.requests import Request
    return Request({"type": "http", "client": peer,
                    "headers": [(b"x-forwarded-for", v.encode()) for v in xff]})


def _limited_org(app_client, monkeypatch, allow):
    from api.core.config import settings
    from api.routers import trust_center
    o = Org(app_client)
    o.doc("Pen test summary", "PRIVATE")
    o.settings()
    monkeypatch.setattr(settings, "forwarded_allow_ips", allow)
    monkeypatch.setattr(trust_center, "REQUEST_LIMIT_PER_IP", (3, 600))
    monkeypatch.setattr(trust_center, "REQUEST_LIMIT_PER_PAGE", (1000, 3600))
    return o, o.ref("Pen test summary")


def test_spoofed_forwarded_for_from_an_untrusted_peer_cannot_dodge_the_ip_limit(app_client, monkeypatch):
    o, ref = _limited_org(app_client, monkeypatch, "127.0.0.1")
    attacker = _peer_client(("203.0.113.9", 51000))
    url = f"/api/trust/{o.slug}/requests"
    codes = [attacker.post(url, headers={"X-Forwarded-For": f"198.51.100.{i}",
                                         "X-Real-IP": f"198.51.100.{i}"},
                           json={"document_ref": ref, "name": "n",
                                 "email": f"s{i}@bank.example"}).status_code for i in range(5)]
    assert codes == [202, 202, 202, 429, 429]
    # The bucket was the peer's: another peer is unaffected.
    other = _peer_client(("203.0.113.10", 51001))
    assert other.post(url, json={"document_ref": ref, "name": "n",
                                 "email": "other@bank.example"}).status_code == 202


def test_trusted_proxy_uses_the_real_client_hop_and_ignores_a_spoofed_left_most(app_client, monkeypatch):
    o, ref = _limited_org(app_client, monkeypatch, "10.0.0.0/24")
    nginx = _peer_client(("10.0.0.5", 40000))
    url = f"/api/trust/{o.slug}/requests"

    def ask(xff, i):
        return nginx.post(url, headers={"X-Forwarded-For": xff}, json={
            "document_ref": ref, "name": "n", "email": f"t{i}-{uuid.uuid4().hex[:6]}@bank.example"}).status_code
    # The visitor rotates the value it sends; nginx appends the real address on the right.
    assert [ask(f"6.6.6.{i}, 198.51.100.7", i) for i in range(4)] == [202, 202, 202, 429]
    # Another trusted hop between nginx and the visitor is skipped, not taken as the client.
    assert ask("1.1.1.1, 198.51.100.7, 10.0.0.9", 9) == 429
    # Naming the limited address on the left does not move a different real client into it.
    assert ask("198.51.100.7, 198.51.100.8", 10) == 202


def test_client_ip_rules():
    from api.core.client_ip import client_ip, trusted_proxies
    # Untrusted direct peer: the header is ignored entirely.
    assert client_ip(_fake_request(("203.0.113.9", 5000), "1.2.3.4"), "127.0.0.1") == "203.0.113.9"
    # Trusted peer: right-most hop that is not a trusted proxy; several headers are one list.
    assert client_ip(_fake_request(("127.0.0.1", 5000), "6.6.6.6", "198.51.100.7, 127.0.0.1"),
                     "127.0.0.1") == "198.51.100.7"
    assert client_ip(_fake_request(("10.1.2.3", 5000), "6.6.6.6, 2001:db8::7"),
                     "10.0.0.0/8") == "2001:db8::7"
    # No header, or only proxies in it: the peer.
    assert client_ip(_fake_request(("127.0.0.1", 5000)), "127.0.0.1") == "127.0.0.1"
    # uvicorn already rewrote the client from the left of the header (it trusted "*"): port 0.
    # The header is walked again with OUR list, so the spoofed left-most value never decides.
    assert client_ip(_fake_request(("6.6.6.6", 0), "6.6.6.6, 198.51.100.7"), "127.0.0.1") == "198.51.100.7"
    # "*" and junk are never trusted.
    assert trusted_proxies("*, not-an-ip, 10.0.0.0/8") == trusted_proxies("10.0.0.0/8")
    assert client_ip(_fake_request(("203.0.113.9", 5000), "1.2.3.4"), "*") == "203.0.113.9"


def _nda_sign_link(app_client, email):
    """An organisation with an NDA and a PRIVATE document, and a live NDA signing token."""
    o = Org(app_client)
    o.doc("SOC 2 summary", "PRIVATE")
    o.settings(nda_document_id=o.doc("Mutual NDA"))
    req = o.ask("SOC 2 summary", email=email)
    link = app_client.post(f"/api/org/trust/requests/{req['id']}/nda-link", headers=o.h)
    assert link.status_code == 200, link.text
    return req, _token_from(link.json()["sign_path"])


def _nda_signer_ip(request_id):
    with _owner().connect() as c:
        ip = c.execute(sqltext(
            "SELECT es.signer_ip FROM trust_center_document_access a "
            "JOIN electronic_signatures es ON es.id = a.nda_signature_id WHERE a.id = :i"),
            {"i": request_id}).scalar()
    return None if ip is None else str(ip)


def test_nda_signature_ignores_a_spoofed_forwarded_for_from_an_untrusted_peer(app_client, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "forwarded_allow_ips", "127.0.0.1")
    req, raw = _nda_sign_link(app_client, "ip-untrusted@bank.example")
    signer = _peer_client(("203.0.113.50", 52000))
    r = signer.post(f"/api/sign/{raw}", headers={"X-Forwarded-For": "198.51.100.9"},
                    json={"signer_name": "Sam Patel", "agree": True})
    assert r.status_code == 200, r.text
    assert _nda_signer_ip(req["id"]) == "203.0.113.50"


def test_nda_signature_through_a_trusted_proxy_records_the_real_client_hop(app_client, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "forwarded_allow_ips", "10.0.0.0/24")
    req, raw = _nda_sign_link(app_client, "ip-proxied@bank.example")
    nginx = _peer_client(("10.0.0.5", 40000))
    r = nginx.post(f"/api/sign/{raw}", headers={"X-Forwarded-For": "6.6.6.6, 198.51.100.20, 10.0.0.9"},
                   json={"signer_name": "Sam Patel", "agree": True})
    assert r.status_code == 200, r.text
    assert _nda_signer_ip(req["id"]) == "198.51.100.20"


def test_forwarded_allow_ips_defaults_to_loopback_and_deploy_files_never_trust_everyone():
    from api.core.config import Settings
    root = Path(__file__).resolve().parent.parent
    assert Settings.model_fields["forwarded_allow_ips"].default == "127.0.0.1"
    dockerfile = (root / "_docker" / "dockerfile" / "audit-rail-api.Dockerfile").read_text()
    assert "${FORWARDED_ALLOW_IPS:-127.0.0.1}" in dockerfile and ":-*}" not in dockerfile
    example = (root / "_docker" / "env" / "api.env.example").read_text()
    values = re.findall(r"^FORWARDED_ALLOW_IPS=(.*)$", example, re.M)
    assert values == ["127.0.0.1"]


# ═══════════════════════════════════════════════════════════════════ TRUST_LINK_SECRET (gap b)

GOOD_SECRET = "another-trust-link-secret-for-tests-0002"


def test_trust_link_secret_rules_mirror_jwt_secret_and_refuse_the_shipped_samples():
    from api.core.config import settings, trust_link_secret_problem as problem
    jwt = "a-jwt-secret-that-is-long-enough-for-the-test-0003"
    assert problem("", jwt) == "not set" and problem("   ", jwt) == "not set"
    assert problem(None, jwt) == "not set"
    assert problem("CHANGE_ME", jwt) == "a public placeholder from this repo"
    assert problem("x" * 31, jwt) == "shorter than 32 characters"
    assert problem(jwt, jwt) == "the same value as JWT_SECRET"
    assert problem(GOOD_SECRET, jwt) is None
    root = Path(__file__).resolve().parent.parent
    for f in (root / ".env.example", root / "_docker" / "env" / "api.env.example"):
        samples = re.findall(r"^#?\s*TRUST_LINK_SECRET=(\S+)", f.read_text(), re.M)
        assert samples, f"{f.name} documents TRUST_LINK_SECRET"
        for s in samples:
            assert problem(s, settings.jwt_secret), f"{f.name} ships a usable secret: {s}"


def test_publishing_is_refused_without_a_usable_trust_link_secret(app_client, monkeypatch):
    from api.core.config import settings
    o = Org(app_client)
    for bad in ("", "CHANGE_ME", "too-short", settings.jwt_secret):
        monkeypatch.setattr(settings, "trust_link_secret", bad)
        body = {"slug": o.slug, "is_published": True}
        r = app_client.put("/api/org/trust", headers=o.h, json=body)
        assert r.status_code == 409, (bad, r.text)
        assert "TRUST_LINK_SECRET must be set" in r.json()["detail"]
        assert bad not in r.json()["detail"] or not bad
        saved = app_client.put("/api/org/trust", headers=o.h, json={**body, "is_published": False})
        assert saved.status_code == 200, saved.text
        page = app_client.get("/api/org/trust", headers=o.h).json()
        assert "TRUST_LINK_SECRET" in page["publish_blocked"] and page["is_published"] is False
    monkeypatch.setattr(settings, "trust_link_secret", GOOD_SECRET)
    assert app_client.get("/api/org/trust", headers=o.h).json()["publish_blocked"] is None
    o.settings()


def test_public_routes_answer_404_without_a_usable_trust_link_secret(app_client, monkeypatch):
    from api.core.config import settings
    from api.routers import trust_center
    o = Org(app_client)
    pub = o.doc("Security policy", "PUBLIC")
    o.doc("Pen test summary", "PRIVATE")
    o.settings()
    pub_ref, priv_ref = o.ref("Security policy"), o.ref("Pen test summary")
    req = o.ask("Pen test summary")
    token = _token_from(app_client.post(f"/api/org/trust/requests/{req['id']}/grant", headers=o.h,
                                        json={}).json()["access_path"])
    unknown = app_client.get("/api/trust/no-such-page-here")

    # Whatever the run configured (conftest default, the environment or api/.env): put back
    # exactly that, not a hard-coded value, or every ref computed above would change.
    original = settings.trust_link_secret
    monkeypatch.setattr(settings, "trust_link_secret", "")
    page = app_client.get(f"/api/trust/{o.slug}")
    assert page.status_code == 404 and page.json() == unknown.json()
    assert app_client.get(f"/api/trust/{o.slug}/documents/{pub_ref}/download").status_code == 404
    assert app_client.post(f"/api/trust/{o.slug}/requests", json={
        "document_ref": priv_ref, "name": "n", "email": "late@bank.example"}).status_code == 404
    assert app_client.get(f"/api/trust/access/{token}").status_code == 404
    assert app_client.get(f"/api/trust/access/{token}/download").status_code == 404
    with pytest.raises(RuntimeError):
        trust_center.doc_ref(o.tid, pub)
    # Restored: the same links work again, nothing was lost.
    monkeypatch.setattr(settings, "trust_link_secret", original)
    assert app_client.get(f"/api/trust/{o.slug}/documents/{pub_ref}/download").status_code == 200
    assert app_client.get(f"/api/trust/access/{token}").status_code == 200


def test_document_refs_never_derive_from_jwt_secret(app_client, monkeypatch):
    import hashlib
    import hmac as hmac_mod
    from api.core.config import settings
    from api.routers import trust_center
    o = Org(app_client)
    doc = o.doc("Security policy", "PUBLIC")
    o.settings()
    ref = o.ref("Security policy")
    assert ref == trust_center.doc_ref(o.tid, doc)
    # The 1.3-draft formula keyed by JWT_SECRET gives something else.
    old_key = hmac_mod.new(settings.jwt_secret.encode(), b"audit-rail:trust-doc-ref:v1",
                           hashlib.sha256).digest()
    assert ref != hmac_mod.new(old_key, f"{o.tid}:{doc}".encode(), hashlib.sha256).hexdigest()[:24]
    # Rotating JWT_SECRET leaves public links alone; rotating TRUST_LINK_SECRET moves them all.
    monkeypatch.setattr(settings, "jwt_secret", "a-completely-different-jwt-secret-value-0004")
    assert o.ref("Security policy") == ref
    monkeypatch.setattr(settings, "trust_link_secret", GOOD_SECRET)
    new_ref = o.ref("Security policy")
    assert new_ref != ref
    assert app_client.get(f"/api/trust/{o.slug}/documents/{ref}/download").status_code == 404
    assert app_client.get(f"/api/trust/{o.slug}/documents/{new_ref}/download").status_code == 200


def test_startup_refuses_a_published_page_without_a_usable_trust_link_secret(app_client, monkeypatch):
    from fastapi.testclient import TestClient
    from api.core.config import settings
    from api.main import _check_trust_link_secret, app
    o = Org(app_client)
    o.settings()                              # at least one published page exists
    _check_trust_link_secret()                # usable secret: fine

    monkeypatch.setattr(settings, "trust_link_secret", "short-but-secret-value")
    with pytest.raises(RuntimeError) as e:
        _check_trust_link_secret()
    msg = str(e.value)
    assert "TRUST_LINK_SECRET is shorter than 32 characters" in msg
    assert "a trust page is published" in msg and "openssl rand -hex 32" in msg
    assert "short-but-secret-value" not in msg
    monkeypatch.setattr(settings, "trust_link_secret", "")
    with pytest.raises(RuntimeError, match="TRUST_LINK_SECRET is not set"):
        with TestClient(app):                 # the real startup path runs the check
            pass

    # Nothing published: start anyway (publishing stays unavailable).
    with _owner().connect() as conn:
        tx = conn.begin()
        conn.execute(sqltext("UPDATE trust_center SET is_published = false"))
        _check_trust_link_secret(conn)
        tx.rollback()
