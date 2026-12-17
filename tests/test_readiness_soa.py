"""#29 — downloadable readiness report (PDF/DOCX) and the Statement of Applicability for every
framework: data, validation, reasons for inclusion, export + stored snapshot, RBAC, RLS."""

import io
import re
import uuid

from sqlalchemy import text as sqltext

from tests.test_policy_templates import _by_key, _h, _owner, _person, _publish
from tests.test_rbac import _member_with_role, _signup

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
NOW = "2026-07-16T00:00:00Z"


def _fws(client, h):
    return {f["code"]: f for f in client.get("/api/frameworks", headers=h).json()}


def _clause(client, h, fid, ref):
    return next(c for c in client.get(f"/api/frameworks/{fid}/clauses", headers=h).json()
                if c["ref"] == ref)


def _control(client, h, code="AM 3.a"):
    return next(c for c in client.get("/api/library/controls", headers=h).json()
                if c["code"] == code)


def _map(client, h, control_id, clause_id):
    r = client.post(f"/api/library/controls/{control_id}/clauses", headers=h,
                    json={"clause_id": clause_id})
    assert r.status_code == 201, r.text


def _evidence(client, h, control_id, valid_until=None):
    data = {"title": f"proof {uuid.uuid4().hex[:4]}", "evidence_type": "Screenshot",
            "control_ids": control_id}
    if valid_until:
        data["valid_until"] = valid_until
    r = client.post("/api/evidence", headers=h, data=data,
                    files={"file": ("p.txt", b"proof", "text/plain")})
    assert r.status_code == 201, r.text


def _pdf_text(content: bytes) -> str:
    from pypdf import PdfReader
    assert content[:4] == b"%PDF"
    return re.sub(r"\s+", " ", " ".join(p.extract_text() or ""
                                        for p in PdfReader(io.BytesIO(content)).pages))


def _docx_text(content: bytes) -> str:
    import docx
    d = docx.Document(io.BytesIO(content))
    cells = [c.text for tbl in d.tables for row in tbl.rows for c in row.cells]
    return " ".join([p.text for p in d.paragraphs] + cells)


def _soa(client, h, fid):
    r = client.get(f"/api/frameworks/{fid}/soa", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _row(soa, ref):
    return next(c for c in soa["clauses"] if c["ref"] == ref)


def _patch(client, h, fid, clause_id, **body):
    return client.patch(f"/api/frameworks/{fid}/soa/clauses/{clause_id}", headers=h, json=body)


def _org_with_progress(client):
    """ISO A.8.5 covered (mapped + evidence), A.5.15 stale (mapped, no evidence), rest uncovered."""
    org, _ = _signup(client)
    h = _h(org)
    iso = _fws(client, h)["ISO27001-2022"]
    c1, c2 = _control(client, h, "AM 3.a"), _control(client, h, "AM 1.a")
    _map(client, h, c1["id"], _clause(client, h, iso["id"], "A.8.5")["id"])
    _map(client, h, c2["id"], _clause(client, h, iso["id"], "A.5.15")["id"])
    _evidence(client, h, c1["id"], "2099-12-31")
    return org, h, iso


# ─────────────────────────────────────────────────────────────── readiness (screen)

def test_readiness_keeps_its_three_states_and_adds_evidence_and_templates(app_client):
    org, h, iso = _org_with_progress(app_client)
    r = app_client.get(f"/api/frameworks/{iso['id']}/readiness", headers=h).json()
    assert set(r["summary"]) == {"covered", "stale", "uncovered"}
    assert r["summary"]["covered"] == 1 and r["summary"]["stale"] == 1
    assert r["summary"]["uncovered"] == r["total"] - 2
    covered, stale = (next(c for c in r["clauses"] if c["ref"] == ref) for ref in ("A.8.5", "A.5.15"))
    assert covered["state"] == "covered" and stale["state"] == "stale"
    assert covered["evidence"] == {"freshness": "valid", "latest_valid_until": "2099-12-31"}
    assert stale["evidence"] == {"freshness": "none", "latest_valid_until": None}
    tpl = {t["title"]: t for t in stale["suggested_templates"]}
    assert tpl["Access Control Policy"]["status"] == "missing"
    # start and publish the access control policy: the suggestion moves to draft, then in use
    acp = _by_key(app_client, h)["access-control-policy"]
    doc_id = app_client.post(f"/api/policy-templates/{acp['id']}/use", headers=h).json()["id"]
    r = app_client.get(f"/api/frameworks/{iso['id']}/readiness", headers=h).json()
    s = next(c for c in r["clauses"] if c["ref"] == "A.5.15")["suggested_templates"]
    assert next(t for t in s if t["id"] == acp["id"])["status"] == "draft"
    _publish(app_client, h, doc_id)
    r = app_client.get(f"/api/frameworks/{iso['id']}/readiness", headers=h).json()
    s = next(c for c in r["clauses"] if c["ref"] == "A.5.15")["suggested_templates"]
    assert next(t for t in s if t["id"] == acp["id"])["status"] == "in_use"


def test_expired_evidence_is_stale(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    soc = _fws(app_client, h)["SOC2"]
    c = _control(app_client, h)
    _map(app_client, h, c["id"], _clause(app_client, h, soc["id"], "CC6.1")["id"])
    _evidence(app_client, h, c["id"], "2001-01-01")
    row = next(x for x in app_client.get(f"/api/frameworks/{soc['id']}/readiness",
                                         headers=h).json()["clauses"] if x["ref"] == "CC6.1")
    assert row["state"] == "stale" and row["evidence"]["freshness"] == "expired"


# ─────────────────────────────────────────────────────────────── readiness report

def test_readiness_report_pdf_and_docx_match_the_screen(app_client):
    org, h, iso = _org_with_progress(app_client)
    screen = app_client.get(f"/api/frameworks/{iso['id']}/readiness", headers=h).json()
    s, total = screen["summary"], screen["total"]

    pdf = app_client.get(f"/api/frameworks/{iso['id']}/readiness.pdf", headers=h)
    assert pdf.status_code == 200, pdf.text
    assert pdf.headers["content-type"] == "application/pdf"
    assert "attachment" in pdf.headers["content-disposition"]
    assert "ISO27001-2022" in pdf.headers["content-disposition"]
    text = _pdf_text(pdf.content)
    assert f"{s['covered']} ({round(100 * s['covered'] / total)}%)" in text
    assert "Readiness report" in text and "A.8.5" in text and "No current proof" in text
    assert "Access Control Policy" in text, "suggested template for the stale clause"

    docx = app_client.get(f"/api/frameworks/{iso['id']}/readiness.docx", headers=h)
    assert docx.status_code == 200 and docx.headers["content-type"] == DOCX_MIME
    dt = _docx_text(docx.content)
    assert str(total) in dt and str(s["uncovered"]) in dt and "A.5.15" in dt
    assert "AM 3.a" in dt, "mapped controls are listed"

    assert app_client.get(f"/api/frameworks/{iso['id']}/readiness.xlsx", headers=h).status_code == 404
    with _owner().connect() as c:
        acts = [r[0] for r in c.execute(sqltext(
            "SELECT action FROM activity_log WHERE entity_id=:e"), {"e": iso["id"]})]
    assert acts.count("framework.readiness_report_downloaded") == 2


def test_readiness_report_permissions_and_isolation(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fid = _fws(app_client, h)["SOC2"]["id"]
    vh, _ = _member_with_role(app_client, org["tenant_id"], "Viewer")
    assert app_client.get(f"/api/frameworks/{fid}/readiness.pdf", headers=vh).status_code == 200
    other, _ = _signup(app_client)
    assert app_client.get(f"/api/frameworks/{fid}/readiness.pdf",
                          headers=_h(other)).status_code == 404


# ─────────────────────────────────────────────────────────────── SoA for every framework

def test_soa_is_created_on_first_read_for_every_seeded_framework(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fws = _fws(app_client, h)
    for code in ("ISO27001-2022", "SOC2", "RBI-ITO"):
        soa = _soa(app_client, h, fws[code]["id"])
        assert soa["framework"]["code"] == code
        assert soa["summary"]["total"] == fws[code]["clause_count"]
        assert soa["summary"]["applicable"] == soa["summary"]["total"]
        assert soa["soa"]["status"] == "NOT_EXPORTED" and soa["soa"]["document"] is None
        first = soa["clauses"][0]
        assert first["applicable"] is True and first["justification"] is None
        assert first["implementation_status"] == "NOT_STARTED" and first["implementation_derived"]
        assert _soa(app_client, h, fws[code]["id"])["soa"]["id"] == soa["soa"]["id"]
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM statements_of_applicability WHERE "
                                 "tenant_id=:t"), {"t": org["tenant_id"]}).scalar() == 3


def test_soa_for_an_organisation_defined_framework(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    r = app_client.post("/api/frameworks", headers=h, json={"code": "VENDOR-Q", "name": "Bank vendor questionnaire"})
    fid = r.json()["id"]
    for i, (ref, title) in enumerate([("VQ-1", "Encryption of customer data"),
                                      ("VQ-2", "On-site data centre")]):
        assert app_client.post(f"/api/frameworks/{fid}/clauses", headers=h,
                               json={"ref": ref, "title": title, "sort_order": i}).status_code == 201
    vq1, vq2 = _clause(app_client, h, fid, "VQ-1"), _clause(app_client, h, fid, "VQ-2")
    _map(app_client, h, _control(app_client, h)["id"], vq1["id"])
    assert _patch(app_client, h, fid, vq2["id"], applicable=False,
                  justification="Fully cloud hosted.").status_code == 200
    assert _patch(app_client, h, fid, vq1["id"], implementation_status="IMPLEMENTED").status_code == 200
    soa = _soa(app_client, h, fid)
    assert soa["summary"] == {"total": 2, "applicable": 1, "not_applicable": 1,
                              "implementation": {"NOT_STARTED": 0, "PLANNED": 0, "PARTIAL": 0,
                                                 "IMPLEMENTED": 1}}
    assert _row(soa, "VQ-1")["reasons"]["by_business_requirement"] is True
    assert _row(soa, "VQ-1")["implementation_derived"] is False
    pdf = app_client.get(f"/api/frameworks/{fid}/soa/export.pdf", headers=h)
    text = _pdf_text(pdf.content)
    assert "Bank vendor questionnaire" in text and "Fully cloud hosted." in text
    docx = app_client.get(f"/api/frameworks/{fid}/soa/export.docx", headers=h)
    assert "Fully cloud hosted." in _docx_text(docx.content)


def test_not_applicable_needs_a_justification(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    iso = _fws(app_client, h)["ISO27001-2022"]
    cid = _clause(app_client, h, iso["id"], "A.7.11")["id"]
    r = _patch(app_client, h, iso["id"], cid, applicable=False)
    assert r.status_code == 400 and "justification" in r.json()["detail"]
    r = _patch(app_client, h, iso["id"], cid, applicable=False, justification="   ")
    assert r.status_code == 400
    r = _patch(app_client, h, iso["id"], cid, applicable=False,
               justification="All hosting is with a certified cloud provider.")
    assert r.status_code == 200, r.text
    # clearing the justification of an exclusion is refused too
    assert _patch(app_client, h, iso["id"], cid, justification="").status_code == 400
    row = _row(_soa(app_client, h, iso["id"]), "A.7.11")
    assert row["applicable"] is False and row["justification"].startswith("All hosting")
    # back to applicable: the justification may stay as the reason for inclusion
    assert _patch(app_client, h, iso["id"], cid, applicable=True).status_code == 200
    assert _row(_soa(app_client, h, iso["id"]), "A.7.11")["applicable"] is True
    assert _patch(app_client, h, iso["id"], cid).status_code == 400            # nothing sent
    assert _patch(app_client, h, iso["id"], cid, applicable=None).status_code == 400
    assert _patch(app_client, h, iso["id"], cid, implementation_status="DONE").status_code == 400
    assert _patch(app_client, h, iso["id"], cid, bogus=1).status_code == 422
    soc = _fws(app_client, h)["SOC2"]
    other_clause = _clause(app_client, h, soc["id"], "CC6.1")["id"]
    assert _patch(app_client, h, iso["id"], other_clause, applicable=True).status_code == 404


def test_implementation_status_suggestion_and_override(app_client):
    org, h, iso = _org_with_progress(app_client)
    soa = _soa(app_client, h, iso["id"])
    assert (_row(soa, "A.8.5")["implementation_status"], _row(soa, "A.8.5")["readiness"]) == ("IMPLEMENTED", "covered")
    assert _row(soa, "A.5.15")["implementation_status"] == "PARTIAL"
    assert _row(soa, "A.5.1")["implementation_status"] == "NOT_STARTED"
    cid = _row(soa, "A.5.1")["clause_id"]
    assert _patch(app_client, h, iso["id"], cid, implementation_status="PLANNED").status_code == 200
    row = _row(_soa(app_client, h, iso["id"]), "A.5.1")
    assert row["implementation_status"] == "PLANNED" and not row["implementation_derived"]
    assert _patch(app_client, h, iso["id"], cid, implementation_status=None).status_code == 200
    row = _row(_soa(app_client, h, iso["id"]), "A.5.1")
    assert row["implementation_status"] == "NOT_STARTED" and row["implementation_derived"]
    with _owner().connect() as c:
        acts = [r[0] for r in c.execute(sqltext(
            "SELECT action FROM activity_log WHERE entity_id=:e"), {"e": cid})]
    assert acts == ["soa.clause_updated", "soa.clause_updated"]


def test_reasons_for_inclusion_come_from_risks_obligations_and_controls(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tid = org["tenant_id"]
    rbi = _fws(app_client, h)["RBI-ITO"]
    c21, c41, c62 = (_clause(app_client, h, rbi["id"], r) for r in ("2.1", "4.1", "6.2"))
    ctl = _control(app_client, h)
    _map(app_client, h, ctl["id"], c21["id"])
    with _owner().begin() as c:
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO risks (id,tenant_id,title) VALUES (:i,:t,'Vendor outage')"),
                  {"i": rid, "t": tid})
        c.execute(sqltext("INSERT INTO risk_links (tenant_id,risk_id,target_kind,control_id) "
                          "VALUES (:t,:r,'CONTROL',:c)"), {"t": tid, "r": rid, "c": ctl["id"]})
        c.execute(sqltext("INSERT INTO obligations (tenant_id,requirement,type,clause_id) VALUES "
                          "(:t,'Contract clause 9','CONTRACTUAL',:c), (:t,'Regulator notice','LEGAL',:l)"),
                  {"t": tid, "c": c41["id"], "l": c62["id"]})
    soa = _soa(app_client, h, rbi["id"])
    assert _row(soa, "2.1")["reasons"] == {"by_risk_assessment": True, "by_legal_requirement": False,
                                           "by_contractual_obligation": False,
                                           "by_business_requirement": True}
    assert _row(soa, "4.1")["reasons"]["by_contractual_obligation"] is True
    assert _row(soa, "6.2")["reasons"]["by_legal_requirement"] is True
    assert not any(_row(soa, "8.1")["reasons"].values())
    text = _pdf_text(app_client.get(f"/api/frameworks/{rbi['id']}/soa/export.pdf", headers=h).content)
    assert "Risk assessment, Business" in text and "Contract" in text and "Legal" in text


def test_soa_still_reads_when_the_reason_view_is_security_invoker(app_client):
    """#55 switches v_soa_reason_for_inclusion to security_invoker; the SoA must not change."""
    org, _ = _signup(app_client)
    h = _h(org)
    rbi = _fws(app_client, h)["RBI-ITO"]
    c41 = _clause(app_client, h, rbi["id"], "4.1")
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO obligations (tenant_id,requirement,type,clause_id) VALUES "
                          "(:t,'Contract clause 9','CONTRACTUAL',:c)"),
                  {"t": org["tenant_id"], "c": c41["id"]})
    before = _soa(app_client, h, rbi["id"])
    with _owner().begin() as c:
        was = c.execute(sqltext("SELECT reloptions FROM pg_class WHERE relname = 'v_soa_reason_for_inclusion'")).scalar()
        c.execute(sqltext("ALTER VIEW v_soa_reason_for_inclusion SET (security_invoker = true)"))
    try:
        after = _soa(app_client, h, rbi["id"])
    finally:
        # Restore the view's ORIGINAL option instead of always resetting it, so
        # on a #55 base (already security_invoker) the shared test DB is left as it was.
        if not was or "security_invoker=true" not in was:
            with _owner().begin() as c:
                c.execute(sqltext("ALTER VIEW v_soa_reason_for_inclusion RESET (security_invoker)"))
    assert after["clauses"] == before["clauses"]
    assert _row(after, "4.1")["reasons"]["by_contractual_obligation"] is True


# ─────────────────────────────────────────────────────────────── export + snapshot

def test_snapshot_stores_a_generated_soa_document_and_versions_it(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    tid = org["tenant_id"]
    fws = _fws(app_client, h)
    iso, soc = fws["ISO27001-2022"], fws["SOC2"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO webhook_endpoints (tenant_id,url,signing_secret,event_types,"
                          "status) VALUES (:t,'https://example.invalid/h','s3cret-test-only',"
                          "ARRAY['soa.exported'],'ACTIVE')"), {"t": tid})

    r = app_client.post(f"/api/frameworks/{iso['id']}/soa/snapshot?format=pdf", headers=h)
    assert r.status_code == 200, r.text
    assert r.content[:4] == b"%PDF" and r.headers["x-document-version"] == "1.0"
    doc_id = r.headers["x-document-id"]
    doc = app_client.get(f"/api/documents/{doc_id}", headers=h).json()
    assert (doc["document_type"], doc["write_mode"], doc["generator_key"]) == ("SOA", "GENERATED", "soa")
    assert doc["open_version"]["status"] == "DRAFT" and "A.5.1" in doc["open_version"]["content"]
    soa = _soa(app_client, h, iso["id"])
    assert soa["soa"]["document"]["id"] == doc_id and soa["soa"]["status"] == "DRAFT"
    assert soa["soa"]["last_exported_at"] and soa["soa"]["last_exported_by"] == "Owner"

    # a second export refreshes the same open draft
    cid = _row(soa, "A.7.11")["clause_id"]
    _patch(app_client, h, iso["id"], cid, applicable=False, justification="No server rooms.")
    r = app_client.post(f"/api/frameworks/{iso['id']}/soa/snapshot?format=docx", headers=h)
    assert r.status_code == 200 and r.headers["content-type"] == DOCX_MIME
    assert "No server rooms." in _docx_text(r.content)
    doc = app_client.get(f"/api/documents/{doc_id}", headers=h).json()
    assert len(doc["versions"]) == 1 and "No server rooms." in doc["open_version"]["content"]

    # in approval: exporting again is refused; published: the next export is v1.1
    vid, approver = doc["open_version"]["id"], _person(app_client, h)
    sub = app_client.post(f"/api/documents/{doc_id}/versions/{vid}/submit", headers=h,
                          json={"threshold_required": 1, "approver_person_ids": [approver]})
    assert _soa(app_client, h, iso["id"])["soa"]["status"] == "IN_APPROVAL"
    assert app_client.post(f"/api/frameworks/{iso['id']}/soa/snapshot", headers=h).status_code == 409
    app_client.post(f"/api/documents/approvals/{sub.json()['approval_id']}/decide", headers=h,
                    json={"approver_person_id": approver, "state": "APPROVED"})
    assert app_client.post(f"/api/documents/{doc_id}/versions/{vid}/publish",
                           headers=h).status_code == 200
    assert _soa(app_client, h, iso["id"])["soa"]["status"] == "PUBLISHED"
    r = app_client.post(f"/api/frameworks/{iso['id']}/soa/snapshot", headers=h)
    assert r.headers["x-document-version"] == "1.1"
    assert _soa(app_client, h, iso["id"])["soa"]["status"] == "DRAFT"

    # a second framework has its own SoA document (one generator doc per framework)
    r = app_client.post(f"/api/frameworks/{soc['id']}/soa/snapshot", headers=h)
    assert r.status_code == 200, r.text
    assert r.headers["x-document-id"] != doc_id
    with _owner().connect() as c:
        n_docs = c.execute(sqltext("SELECT count(*) FROM documents WHERE tenant_id=:t AND "
                                   "generator_key='soa'"), {"t": tid}).scalar()
        events = c.execute(sqltext("SELECT count(*) FROM webhook_deliveries WHERE tenant_id=:t "
                                   "AND event_type='soa.exported'"), {"t": tid}).scalar()
        acts = c.execute(sqltext("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND "
                                 "action='soa.exported'"), {"t": tid}).scalar()
    assert n_docs == 2 and events == 4 and acts == 4
    # the SoA document is protected from deletion while the SoA points at it
    r = app_client.delete(f"/api/documents/{doc_id}", headers=h)
    assert r.status_code == 409 and "Statement of Applicability" in r.json()["detail"]


def test_deleting_a_framework_with_an_soa_works(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    rbi = _fws(app_client, h)["RBI-ITO"]
    cid = _clause(app_client, h, rbi["id"], "8.1")["id"]
    _patch(app_client, h, rbi["id"], cid, applicable=False, justification="No sub-contracting.")
    snap = app_client.post(f"/api/frameworks/{rbi['id']}/soa/snapshot", headers=h)
    assert app_client.delete(f"/api/frameworks/{rbi['id']}", headers=h).status_code == 200
    # the stored SoA document survives as a record
    assert app_client.get(f"/api/documents/{snap.headers['x-document-id']}",
                          headers=h).status_code == 200


# ─────────────────────────────────────────────────────────────── RBAC

def test_soa_permissions_by_role(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fid = _fws(app_client, h)["SOC2"]["id"]
    cid = _clause(app_client, h, fid, "CC6.4")["id"]
    vh, _ = _member_with_role(app_client, org["tenant_id"], "Viewer")
    eh, _ = _member_with_role(app_client, org["tenant_id"], "Editor")
    ah, _ = _member_with_role(app_client, org["tenant_id"], "Admin")

    assert app_client.get(f"/api/frameworks/{fid}/soa", headers=vh).status_code == 200
    assert app_client.get(f"/api/frameworks/{fid}/soa/export.docx", headers=vh).status_code == 200
    assert _patch(app_client, vh, fid, cid, implementation_status="PLANNED").status_code == 403
    assert app_client.post(f"/api/frameworks/{fid}/soa/snapshot", headers=vh).status_code == 403

    for who in (eh, ah):
        assert _patch(app_client, who, fid, cid, implementation_status="PLANNED").status_code == 200
    assert app_client.post(f"/api/frameworks/{fid}/soa/snapshot", headers=eh).status_code == 200

    # a custom role with controls but no soa module
    with _owner().begin() as c:
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Controls only')"),
                  {"i": rid, "t": org["tenant_id"]})
        c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES "
                          "(:r,'controls','view'), (:r,'controls','edit')"), {"r": rid})
    ch, _ = _member_with_role(app_client, org["tenant_id"], "Controls only")
    assert app_client.get(f"/api/frameworks/{fid}/readiness", headers=ch).status_code == 200
    assert app_client.get(f"/api/frameworks/{fid}/readiness.pdf", headers=ch).status_code == 200
    assert app_client.get(f"/api/frameworks/{fid}/soa", headers=ch).status_code == 403
    assert _patch(app_client, ch, fid, cid, applicable=True).status_code == 403


def test_system_roles_carry_the_soa_module():
    from api.core.permissions import MODULES, SYSTEM_ROLES
    assert MODULES["soa"] == ("view", "edit")
    assert {("soa", "view"), ("soa", "edit")} <= SYSTEM_ROLES["Admin"]["permissions"]()
    assert {("soa", "view"), ("soa", "edit")} <= SYSTEM_ROLES["Editor"]["permissions"]()
    viewer = SYSTEM_ROLES["Viewer"]["permissions"]()
    assert ("soa", "view") in viewer and ("soa", "edit") not in viewer


def test_api_token_soa_scopes(app_client):
    org, _ = _signup(app_client)
    h = _h(org)
    fid = _fws(app_client, h)["ISO27001-2022"]["id"]
    r = app_client.post("/api/api-tokens", headers=h, json={"name": "soa-read",
                                                             "permissions": ["soa.view"]})
    assert r.status_code == 201, r.text
    th = {"Authorization": f"Bearer {r.json()['token']}"}
    assert app_client.get(f"/api/frameworks/{fid}/soa", headers=th).status_code == 200
    assert app_client.post(f"/api/frameworks/{fid}/soa/snapshot", headers=th).status_code == 403


# ─────────────────────────────────────────────────────────────── tenant isolation

def test_soa_does_not_leak_between_organisations(app_client):
    a, _ = _signup(app_client)
    b, _ = _signup(app_client)
    fid_a = _fws(app_client, _h(a))["SOC2"]["id"]
    cid_a = _clause(app_client, _h(a), fid_a, "CC6.1")["id"]
    _patch(app_client, _h(a), fid_a, cid_a, applicable=False, justification="secret reason A")
    hb = _h(b)
    assert app_client.get(f"/api/frameworks/{fid_a}/soa", headers=hb).status_code == 404
    assert app_client.get(f"/api/frameworks/{fid_a}/soa/export.pdf", headers=hb).status_code == 404
    assert _patch(app_client, hb, fid_a, cid_a, applicable=True).status_code == 404
    assert app_client.post(f"/api/frameworks/{fid_a}/soa/snapshot", headers=hb).status_code == 404
    fid_b = _fws(app_client, hb)["SOC2"]["id"]
    assert _patch(app_client, hb, fid_b, cid_a, applicable=True).status_code == 404
    assert "secret reason A" not in str(_soa(app_client, hb, fid_b))


def test_soa_tables_are_under_rls_as_app_rw(app_client):
    from api.core.database import engine
    a, _ = _signup(app_client)
    b, _ = _signup(app_client)
    for org in (a, b):
        fid = _fws(app_client, _h(org))["SOC2"]["id"]
        cid = _clause(app_client, _h(org), fid, "CC6.1")["id"]
        _patch(app_client, _h(org), fid, cid, implementation_status="PLANNED")
    with engine.connect() as c:
        c.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, false)"), {"t": a["tenant_id"]})
        for tbl in ("statements_of_applicability", "applicability_statements"):
            seen = {r[0] for r in c.execute(sqltext(f"SELECT DISTINCT tenant_id FROM {tbl}"))}
            assert seen == {a["tenant_id"]}, tbl
        reasons = {r[0] for r in c.execute(sqltext(
            "SELECT DISTINCT tenant_id FROM v_soa_reason_for_inclusion WHERE tenant_id = :t"),
            {"t": a["tenant_id"]})}
        assert reasons == {a["tenant_id"]}
        c.execute(sqltext("SELECT set_config('audit_rail.tenant_id', '', false)"))
        assert c.execute(sqltext("SELECT count(*) FROM applicability_statements")).scalar() == 0
