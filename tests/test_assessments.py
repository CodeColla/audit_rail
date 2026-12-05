"""M4 — the audit workspace: prefill, responses, threads, findings, guests."""

import uuid

from sqlalchemy import text as sqltext

from tests.conftest import token


def _seed(engine, tenant_id, suffix=""):
    """A template with 2 questions; q1 mapped to a stock-answered control.

    `suffix` keeps control codes unique: the test database is session-scoped, so a second
    call with the same codes trips UNIQUE (tenant_id, code).
    """
    now = "2026-07-11T00:00:00Z"
    ids = {k: str(uuid.uuid4()) for k in
           ("ctl1", "ctl2", "tpl", "sec", "q1", "q2", "m1", "m2")}
    c1, c2 = f"ASM 1.a{suffix}", f"ASM 2.a{suffix}"
    ids["code1"], ids["code2"] = c1, c2
    with engine.begin() as c:
        dom = c.execute(sqltext("SELECT id FROM domains WHERE code='AM' AND tenant_id=:t"),
                        {"t": tenant_id}).scalar()
        c.execute(sqltext(
            "INSERT INTO controls (id,tenant_id,domain_id,code,statement,lifecycle,"
            "applicability,stock_response,stock_comment,status,created_at,updated_at) "
            "VALUES (:i,:t,:d,:code,'ISP','one_time','applicable','yes',"
            "'KIAM maintains a documented ISP.','active',:n,:n)"),
            {"i": ids["ctl1"], "t": tenant_id, "d": dom, "n": now, "code": c1})
        c.execute(sqltext(
            "INSERT INTO controls (id,tenant_id,domain_id,code,statement,lifecycle,"
            "applicability,status,created_at,updated_at) VALUES "
            "(:i,:t,:d,:code,'MFA','one_time','applicable','active',:n,:n)"),
            {"i": ids["ctl2"], "t": tenant_id, "d": dom, "n": now, "code": c2})
        c.execute(sqltext("INSERT INTO templates (id,tenant_id,bank_name,title,"
                          "version_label,status,created_at) VALUES "
                          "(:i,:t,'Kotak','KSL VRA','V3.0','active',:n)"),
                  {"i": ids["tpl"], "t": tenant_id, "n": now})
        c.execute(sqltext("INSERT INTO template_sections (id,template_id,title,sort_order) "
                          "VALUES (:i,:tp,'Governance',1)"),
                  {"i": ids["sec"], "tp": ids["tpl"]})
        for qk, num, txt, order in [("q1", "1", "Do you have an ISP?", 1),
                                    ("q2", "2", "Do you enforce MFA?", 2)]:
            c.execute(sqltext("INSERT INTO questions (id,template_id,section_id,number,"
                              "text,sort_order) VALUES (:i,:tp,:s,:n,:x,:o)"),
                      {"i": ids[qk], "tp": ids["tpl"], "s": ids["sec"],
                       "n": num, "x": txt, "o": order})
        c.execute(sqltext("INSERT INTO question_control_map (id,question_id,control_id,"
                          "confidence,status,created_at) VALUES (:i,:q,:c,1.0,'confirmed',:n)"),
                  {"i": ids["m1"], "q": ids["q1"], "c": ids["ctl1"], "n": now})
        c.execute(sqltext("INSERT INTO question_control_map (id,question_id,control_id,"
                          "confidence,status,created_at) VALUES (:i,:q,:c,0.8,'suggested',:n)"),
                  {"i": ids["m2"], "q": ids["q2"], "c": ids["ctl2"], "n": now})
    return ids


def test_full_workspace_roundtrip(app_client):
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid)
    mtok = token(app_client, "member@kiam.example", "secret2")
    atok = token(app_client, "admin@kiam.example", "secret1")
    mh = {"Authorization": f"Bearer {mtok}"}
    ah = {"Authorization": f"Bearer {atok}"}

    # create assessment
    r = app_client.post("/api/assessments", headers=mh,
                        json={"template_id": ids["tpl"], "title": "KSL 2026"})
    assert r.status_code == 201
    aid = r.json()["id"]

    # prefill: q1 has a stock answer, q2 does not
    pf = app_client.post(f"/api/assessments/{aid}/prefill", headers=mh).json()
    assert pf["prefilled"] == 1

    # questions grid: q1 answered from stock + mapped control ref
    grid = app_client.get(f"/api/assessments/{aid}/questions", headers=mh).json()
    g = {row["number"]: row for row in grid}
    assert g["1"]["response_value"] == "yes"
    assert g["1"]["workflow_status"] == "answered"
    assert g["1"]["mapped_control"] == "ASM 1.a"
    assert g["2"]["workflow_status"] == "open"

    # NA guard: no justification -> 400; with justification -> ok
    bad = app_client.put(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=mh,
                        json={"response_value": "na"})
    assert bad.status_code == 400
    ok = app_client.put(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=mh,
                       json={"response_value": "na", "na_justification": "No MFA; on-prem."})
    assert ok.status_code == 200

    # a revision is recorded when we change the answer (final = yes -> 100% score)
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=mh,
                  json={"response_value": "yes", "comment": "reconsidered"})
    detail = app_client.get(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=mh).json()
    assert len(detail["revisions"]) == 2
    assert detail["response"]["response_value"] == "yes"

    # invite an auditor guest -> get a scoped token
    inv = app_client.post(f"/api/assessments/{aid}/guests", headers=ah, json={
        "email": "auditor@pwc.example", "full_name": "A. Mehta", "firm": "PwC",
        "expires_at": "2026-12-31"})
    assert inv.status_code == 201
    gtok = inv.json()["access_token"]
    gh = {"Authorization": f"Bearer {gtok}"}

    # guest can read the grid...
    assert app_client.get(f"/api/assessments/{aid}/questions", headers=gh).status_code == 200
    # ...but cannot edit vendor answers (member-only endpoint)
    assert app_client.put(f"/api/assessments/{aid}/responses/{ids['q1']}", headers=gh,
                        json={"response_value": "no"}).status_code == 403
    # guest asks a question on the thread -> response goes ask_pending
    m = app_client.post(f"/api/assessments/{aid}/messages", headers=gh, json={
        "kind": "ask", "body": "Please share the ISP.", "question_id": ids["q1"]})
    assert m.status_code == 201
    d1 = app_client.get(f"/api/assessments/{aid}/responses/{ids['q1']}", headers=mh).json()
    assert d1["response"]["workflow_status"] == "ask_pending"
    assert d1["thread"][0]["author_kind"] == "auditor"

    # guest raises a finding (Likelihood 2 x Impact 3 = 6 -> High)
    f = app_client.post(f"/api/assessments/{aid}/findings", headers=gh, json={
        "title": "ISP not evidenced", "response_id": d1["response"]["id"],
        "likelihood": 2, "impact": 3}).json()
    assert f["risk_score"] == 6 and f["risk_rating"] == "high"

    # an open High finding drops the predicted verdict to Conditional
    det = app_client.get(f"/api/assessments/{aid}", headers=mh).json()
    assert det["open_high_findings"] == 1
    assert det["predicted_verdict"] == "Conditional"

    # revoke the guest -> access denied
    gid = inv.json()["guest_id"]
    assert app_client.delete(f"/api/assessments/{aid}/guests/{gid}",
                            headers=ah).status_code == 204
    assert app_client.get(f"/api/assessments/{aid}/questions", headers=gh).status_code == 403


def test_assessment_requires_auth(app_client):
    assert app_client.get("/api/assessments").status_code == 401


# ────────────────────────────────────────────────────────────── P4-S5: rejected mappings

def test_a_rejected_mapping_never_prefills_or_shows_as_the_control(app_client):
    """Rejecting a proposed mapping means "this bank point is not about that control".

    Before P4-S5, `_best_controls` sorted 'confirmed' ahead of everything else but never
    EXCLUDED 'rejected' — so a question whose only mapping had been rejected still showed
    that control in the grid and prefilled its stock answer, putting an answer the reviewer
    had explicitly refused in front of a bank auditor.
    """
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-rej")

    # reject q1's only mapping, and give q2's control a stock answer so the *other* half
    # of the behaviour (a live mapping still prefills) stays proven in the same test
    with engine.begin() as c:
        c.execute(sqltext("UPDATE question_control_map SET status='rejected' WHERE id=:m"),
                  {"m": ids["m1"]})
        c.execute(sqltext("UPDATE controls SET stock_response='no', "
                          "stock_comment='MFA not yet enforced.' WHERE id=:c"),
                  {"c": ids["ctl2"]})

    h = {"Authorization": f"Bearer {token(app_client, 'member@kiam.example', 'secret2')}"}
    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "Rejected-map audit"}
                          ).json()["id"]

    pf = app_client.post(f"/api/assessments/{aid}/prefill", headers=h).json()
    assert pf["prefilled"] == 1, "only q2 should prefill; q1's mapping was rejected"

    grid = {row["number"]: row for row in
            app_client.get(f"/api/assessments/{aid}/questions", headers=h).json()}
    assert grid["1"]["response_value"] is None
    assert grid["1"]["workflow_status"] == "open"
    assert grid["1"]["mapped_control"] is None, "a rejected control must not be shown as mapped"
    # the live mapping still works
    assert grid["2"]["response_value"] == "no"
    assert grid["2"]["mapped_control"] == ids["code2"]


# ─────────────────────────────────────────────────────────── P7-S7

def test_question_number_is_editable_and_stays_free_text(app_client):
    """The gap the issue named: a question's number could only ever be SET at import, never
    fixed afterward. Stays free text end to end — "3.a" is a real bank numbering style
    (see api/rendering/xlsx_io.py's parse_checklist), not something a numeric column could
    hold."""
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-num")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}

    r = app_client.patch(f"/api/templates/{ids['tpl']}/questions/{ids['q1']}",
                         headers=h, json={"number": "3.a"})
    assert r.status_code == 200, r.text

    with engine.connect() as c:
        got = c.execute(sqltext("SELECT number FROM questions WHERE id=:i"),
                        {"i": ids["q1"]}).scalar()
    assert got == "3.a"


def test_question_number_edit_rejects_blank_and_cross_template_ids(app_client):
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    a = _seed(engine, tid, suffix="-crossA")
    b = _seed(engine, tid, suffix="-crossB")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}

    blank = app_client.patch(f"/api/templates/{a['tpl']}/questions/{a['q1']}",
                             headers=h, json={"number": "   "})
    assert blank.status_code == 400

    # a's template, but b's question id — must not silently patch across templates
    mismatched = app_client.patch(f"/api/templates/{a['tpl']}/questions/{b['q1']}",
                                  headers=h, json={"number": "9"})
    assert mismatched.status_code == 404


# ─────────────────────────────────────────────────────────── P7-S1

def test_document_incident_and_asset_can_be_linked_to_an_audit_point(app_client):
    """The other three attachment kinds Evidence already had. Same "answer first, then
    link" gate, same shape in response_detail — a fresh set of lists, never merged into
    `evidence`."""
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-s1")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}

    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "S1 attach audit"}
                          ).json()["id"]
    qid = ids["q1"]

    # linking before an answer exists is refused, same as evidence
    owner = str(uuid.uuid4())
    with engine.begin() as c:
        c.execute(sqltext("INSERT INTO people (id,tenant_id,full_name,email) "
                          "VALUES (:i,:t,'Doc Owner',:e)"),
                  {"i": owner, "t": tid, "e": f"o-{uuid.uuid4().hex[:6]}@kiam.example"})
    doc = app_client.post("/api/documents", headers=h, json={
        "title": "S1 Linked Policy", "owner_person_id": owner}).json()
    before_answer = app_client.post(f"/api/assessments/{aid}/responses/{qid}/documents",
                                    headers=h, json={"document_id": doc["id"]})
    assert before_answer.status_code == 404

    assert app_client.put(f"/api/assessments/{aid}/responses/{qid}", headers=h,
                          json={"response_value": "yes"}).status_code == 200

    inc = app_client.post("/api/incidents", headers=h,
                          json={"title": "S1 Linked Incident"}).json()
    asset = app_client.post("/api/assets", headers=h,
                            json={"name": "S1 Linked Asset"}).json()

    assert app_client.post(f"/api/assessments/{aid}/responses/{qid}/documents", headers=h,
                           json={"document_id": doc["id"]}).status_code == 200
    assert app_client.post(f"/api/assessments/{aid}/responses/{qid}/incidents", headers=h,
                           json={"incident_id": inc["id"]}).status_code == 200
    assert app_client.post(f"/api/assessments/{aid}/responses/{qid}/assets", headers=h,
                           json={"asset_id": asset["id"]}).status_code == 200

    detail = app_client.get(f"/api/assessments/{aid}/responses/{qid}", headers=h).json()
    assert [d["id"] for d in detail["documents"]] == [doc["id"]]
    assert [i["id"] for i in detail["incidents"]] == [inc["id"]]
    assert [a["id"] for a in detail["assets"]] == [asset["id"]]
    # evidence stays a separate list — nothing here should have touched it
    assert detail["evidence"] == []


def test_linking_a_record_from_another_tenant_is_404(app_client):
    """The same cross-tenant guard evidence linking already has: a real id that just
    doesn't belong to the caller's organisation must read as 'not found', never leak
    which tenant it belongs to."""
    from api.core.database import owner_engine as engine
    from tests.test_identity import uniq_gst

    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-s1x")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "S1 cross-tenant"}
                          ).json()["id"]
    qid = ids["q1"]
    app_client.put(f"/api/assessments/{aid}/responses/{qid}", headers=h,
                   json={"response_value": "yes"})

    other = app_client.post("/api/auth/signup", json={
        "full_name": "Other Org Owner", "email": f"other-{uuid.uuid4().hex[:8]}@example.com",
        "password": "Passw0rdOne", "organisation_name": f"Other Org {uuid.uuid4().hex[:6]}",
        "gst_number": uniq_gst()})
    oh = {"Authorization": f"Bearer {other.json()['access_token']}"}
    other_asset = app_client.post("/api/assets", headers=oh,
                                  json={"name": "Not KIAM's asset"}).json()

    r = app_client.post(f"/api/assessments/{aid}/responses/{qid}/assets", headers=h,
                        json={"asset_id": other_asset["id"]})
    assert r.status_code == 404


# ─────────────────────────────────────────────────────────── P7-S6a

def test_deleting_an_audit_cascades_cleanly(app_client):
    """There was no route at all before this — not gated, simply absent. The schema was
    already built expecting it (db/schema.sql's comment on tasks_assessment_fk), so this
    proves the cascade actually holds: responses, evidence links and the finding all go
    with it, and the assessment is genuinely gone, not archived."""
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-del")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}

    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "To be deleted"}
                          ).json()["id"]
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q1']}", headers=h,
                   json={"response_value": "yes"})
    finding = app_client.post(f"/api/assessments/{aid}/findings", headers=h,
                              json={"title": "Will vanish with the audit"})
    assert finding.status_code == 201, finding.text
    fid = finding.json()["id"]

    r = app_client.delete(f"/api/assessments/{aid}", headers=h)
    assert r.status_code == 204

    assert app_client.get(f"/api/assessments/{aid}", headers=h).status_code == 404
    with engine.connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM responses WHERE assessment_id=:a"),
                         {"a": aid}).scalar() == 0
        # the finding itself is a standalone record; only its LINK to this assessment
        # (finding_assessments) is what cascades — the finding is not silently deleted.
        assert c.execute(sqltext("SELECT count(*) FROM finding_assessments WHERE assessment_id=:a"),
                         {"a": aid}).scalar() == 0
        assert c.execute(sqltext("SELECT count(*) FROM findings WHERE id=:f"),
                         {"f": fid}).scalar() == 1
        # Sumit's report: the imported checklist and its crosswalk mappings kept showing up
        # in Mappings and the Bank crosswalk after the audit that used it was deleted. This
        # was the ONLY assessment against ids["tpl"], so the template must go with it.
        assert c.execute(sqltext("SELECT count(*) FROM templates WHERE id=:t"),
                         {"t": ids["tpl"]}).scalar() == 0
        assert c.execute(sqltext("SELECT count(*) FROM questions WHERE template_id=:t"),
                         {"t": ids["tpl"]}).scalar() == 0
        assert c.execute(sqltext("SELECT count(*) FROM question_control_map WHERE question_id=:q"),
                         {"q": ids["q1"]}).scalar() == 0


def test_deleting_an_audit_keeps_its_template_if_another_audit_still_uses_it(app_client):
    """The template is only removed when THIS was the last assessment against it — nothing
    in the product creates a second assessment from an existing template today, but the
    schema allows it (assessments.template_id has no ON DELETE precisely so a checklist can
    outlive any one year's audit), and an audit still in progress against a shared checklist
    must never lose the checklist out from under it."""
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-delshared")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}

    a1 = app_client.post("/api/assessments", headers=h,
                         json={"template_id": ids["tpl"], "title": "2025 audit"}).json()["id"]
    a2 = app_client.post("/api/assessments", headers=h,
                         json={"template_id": ids["tpl"], "title": "2026 audit"}).json()["id"]

    assert app_client.delete(f"/api/assessments/{a1}", headers=h).status_code == 204
    assert app_client.get(f"/api/assessments/{a1}", headers=h).status_code == 404
    # the template survives — a2 still needs it
    assert app_client.get(f"/api/templates/{ids['tpl']}/questions", headers=h).status_code == 200
    assert app_client.get(f"/api/assessments/{a2}", headers=h).status_code == 200

    # deleting the LAST one now removes the template too
    assert app_client.delete(f"/api/assessments/{a2}", headers=h).status_code == 204
    with engine.connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM templates WHERE id=:t"),
                         {"t": ids["tpl"]}).scalar() == 0


def test_deleted_audits_checklist_disappears_from_mappings_and_crosswalk(app_client):
    """The two screens Sumit actually saw the stale checklist on."""
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-delviews")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "Soon deleted"}).json()["id"]

    assert ids["tpl"] in [t["id"] for t in app_client.get("/api/templates", headers=h).json()]
    xwalk_cols = app_client.get("/api/library/crosswalk", headers=h).json()["columns"]
    assert ids["tpl"] in [c["id"] for c in xwalk_cols]

    assert app_client.delete(f"/api/assessments/{aid}", headers=h).status_code == 204

    assert ids["tpl"] not in [t["id"] for t in app_client.get("/api/templates", headers=h).json()]
    xwalk_cols_after = app_client.get("/api/library/crosswalk", headers=h).json()["columns"]
    assert ids["tpl"] not in [c["id"] for c in xwalk_cols_after]


def test_deleting_another_tenants_audit_is_404(app_client):
    from api.core.database import owner_engine as engine
    from tests.test_identity import uniq_gst

    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-delx")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "KIAM's own audit"}
                          ).json()["id"]

    other = app_client.post("/api/auth/signup", json={
        "full_name": "Other Org Owner", "email": f"other-{uuid.uuid4().hex[:8]}@example.com",
        "password": "Passw0rdOne", "organisation_name": f"Other Org {uuid.uuid4().hex[:6]}",
        "gst_number": uniq_gst()})
    oh = {"Authorization": f"Bearer {other.json()['access_token']}"}

    assert app_client.delete(f"/api/assessments/{aid}", headers=oh).status_code == 404
    # still there
    assert app_client.get(f"/api/assessments/{aid}", headers=h).status_code == 200


# ─────────────────────────────────────────────────────────── #20 S5

def test_audit_title_and_bank_name_are_editable_and_trimmed(app_client):
    """The workspace heading is editable. Values are trimmed, persisted, and the blank title
    is refused with a 400 that leaves the stored value alone."""
    from api.core.database import owner_engine as engine
    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-heading")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "Heading before",
                                "bank_name": "Old Bank"}).json()["id"]

    ok = app_client.patch(f"/api/assessments/{aid}", headers=h,
                          json={"title": "  Heading after  ", "bank_name": " New Bank "})
    assert ok.status_code == 200, ok.text
    got = app_client.get(f"/api/assessments/{aid}", headers=h).json()
    assert got["title"] == "Heading after"
    assert got["bank_name"] == "New Bank"

    blank = app_client.patch(f"/api/assessments/{aid}", headers=h, json={"title": "   "})
    assert blank.status_code == 400
    too_long = app_client.patch(f"/api/assessments/{aid}", headers=h,
                                json={"bank_name": "x" * 201})
    assert too_long.status_code == 400
    assert app_client.get(f"/api/assessments/{aid}", headers=h).json()["title"] == "Heading after"


def test_editing_another_tenants_audit_heading_is_404(app_client):
    from api.core.database import owner_engine as engine
    from tests.test_identity import uniq_gst

    with engine.connect() as c:
        tid = c.execute(sqltext("SELECT id FROM tenants WHERE slug='kiam'")).scalar()
    ids = _seed(engine, tid, suffix="-headx")
    h = {"Authorization": f"Bearer {token(app_client, 'admin@kiam.example', 'secret1')}"}
    aid = app_client.post("/api/assessments", headers=h,
                          json={"template_id": ids["tpl"], "title": "KIAM heading"}).json()["id"]

    other = app_client.post("/api/auth/signup", json={
        "full_name": "Heading Other Owner", "email": f"hdr-{uuid.uuid4().hex[:8]}@example.com",
        "password": "Passw0rdOne", "organisation_name": f"Hdr Org {uuid.uuid4().hex[:6]}",
        "gst_number": uniq_gst()})
    oh = {"Authorization": f"Bearer {other.json()['access_token']}"}

    r = app_client.patch(f"/api/assessments/{aid}", headers=oh, json={"title": "Hijacked"})
    assert r.status_code == 404
    assert app_client.get(f"/api/assessments/{aid}", headers=h).json()["title"] == "KIAM heading"
