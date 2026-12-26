"""#28 — questionnaire answer library: CRUD, approval state machine, suggest, save and apply,
RBAC (`answer_library` module), API-token scopes, webhook, RLS and the hand migration."""

import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.conftest import token
from tests.test_assessments import _seed
from tests.test_rbac import _member_with_role, _signup

NOW = "2026-07-16T00:00:00Z"
MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "28-answer-library.sql"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _tenant_id(slug="kiam"):
    with _owner().connect() as c:
        return c.execute(sqltext("SELECT id FROM tenants WHERE slug=:s"), {"s": slug}).scalar()


def _h(client, email="admin@kiam.example", pw="secret1"):
    return {"Authorization": f"Bearer {token(client, email, pw)}"}


def _evidence(tenant_id, title):
    eid = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext(
            "INSERT INTO evidence (id,tenant_id,title,evidence_type,medium,state,external_url,"
            "created_at) VALUES (:i,:t,:ti,'report','LINK','FULFILLED','https://example.invalid/x',:n)"),
            {"i": eid, "t": tenant_id, "ti": title, "n": NOW})
    return eid


def _new_assessment(client, h, ids, title):
    r = client.post("/api/assessments", json={"template_id": ids["tpl"], "title": title}, headers=h)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _draft(client, h, **over):
    body = {"title": "ISP", "question_text": f"Do you have an ISP {uuid.uuid4().hex[:6]}?",
            "response_value": "yes", "answer_text": "Yes, reviewed yearly.",
            "control_ids": [], "evidence_ids": []}
    body.update(over)
    r = client.post("/api/answer-library", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _approve(client, h, eid):
    r = client.post(f"/api/answer-library/{eid}/approve", headers=h)
    assert r.status_code == 200, r.text


def _resp(client, h, aid, qid):
    r = client.get(f"/api/assessments/{aid}/responses/{qid}", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _apply(client, h, aid, qid, eid):
    return client.post(f"/api/assessments/{aid}/responses/{qid}/apply-library",
                       headers=h, json={"entry_id": eid})


def _activity(entity_id):
    with _owner().connect() as c:
        return [r[0] for r in c.execute(sqltext(
            "SELECT action FROM activity_log WHERE entity_id=:e ORDER BY created_at, id"),
            {"e": entity_id})]


# ------------------------------------------------------------------ create / validate

def test_create_defaults_to_draft_and_rejects_bad_input(app_client):
    h = _h(app_client)
    eid = _draft(app_client, h, question_text="  Do you have an ISP?!  ", source_note="ISP v4")
    got = app_client.get(f"/api/answer-library/{eid}", headers=h).json()
    assert got["status"] == "DRAFT"
    assert got["question_text"] == "Do you have an ISP?!"
    assert got["question_norm"] == "do you have an isp"
    assert got["source_note"] == "ISP v4"
    assert got["created_by_name"] == "Admin"
    assert "answer_library.created" in _activity(eid)

    bad = {"title": "x", "question_text": "q"}
    assert app_client.post("/api/answer-library", headers=h,
                           json={**bad, "response_value": "maybe"}).status_code == 400
    assert app_client.post("/api/answer-library", headers=h,
                           json={**bad, "response_value": "na"}).status_code == 400
    assert app_client.post("/api/answer-library", headers=h,
                           json={**bad, "response_value": "yes", "title": "   "}).status_code == 400
    # StrictModel: status is never client-settable
    assert app_client.post("/api/answer-library", headers=h,
                           json={**bad, "response_value": "yes", "status": "APPROVED"}).status_code == 422


def test_links_to_another_tenants_control_or_evidence_are_refused(app_client):
    h = _h(app_client)
    org, _ = _signup(app_client)
    foreign_ev = _evidence(org["tenant_id"], "not yours")
    r = app_client.post("/api/answer-library", headers=h, json={
        "title": "x", "question_text": "q", "response_value": "yes", "evidence_ids": [foreign_ev]})
    assert r.status_code == 400
    r = app_client.post("/api/answer-library", headers=h, json={
        "title": "x", "question_text": "q", "response_value": "yes",
        "control_ids": [str(uuid.uuid4())]})
    assert r.status_code == 400


# ------------------------------------------------------------------ state machine

def test_draft_approved_edit_back_to_draft_then_reapprove(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ev = _evidence(tid, "Policy PDF")
    eid = _draft(app_client, h)
    _approve(app_client, h, eid)
    got = app_client.get(f"/api/answer-library/{eid}", headers=h).json()
    assert got["status"] == "APPROVED" and got["approved_by_name"] == "Admin"
    assert app_client.post(f"/api/answer-library/{eid}/approve", headers=h).status_code == 409

    # a PATCH that changes nothing leaves it approved
    same = app_client.patch(f"/api/answer-library/{eid}", headers=h,
                            json={"answer_text": "Yes, reviewed yearly."})
    assert same.json()["status"] == "APPROVED" and same.json()["changed"] == []

    # changing only the links is an edit too
    r = app_client.patch(f"/api/answer-library/{eid}", headers=h, json={"evidence_ids": [ev]})
    assert r.json() == {"id": eid, "status": "DRAFT", "changed": ["links"]}
    got = app_client.get(f"/api/answer-library/{eid}", headers=h).json()
    assert got["approved_by_user_id"] is None and got["approved_at"] is None
    assert [e["id"] for e in got["evidence"]] == [ev]

    _approve(app_client, h, eid)
    r = app_client.patch(f"/api/answer-library/{eid}", headers=h, json={"title": "ISP (2026)"})
    assert r.json()["status"] == "DRAFT"
    assert _activity(eid).count("answer_library.approved") == 2


def test_an_editor_may_approve_their_own_entry(app_client):
    org, _ = _signup(app_client)
    eh, _ = _member_with_role(app_client, org["tenant_id"], "Editor")
    eid = _draft(app_client, eh)
    _approve(app_client, eh, eid)


def test_retired_is_terminal_hidden_from_suggest_and_read_only(app_client):
    h = _h(app_client)
    q = "Do you encrypt backups at rest in this unique phrasing?"
    eid = _draft(app_client, h, title="Retire me", question_text=q)
    _approve(app_client, h, eid)
    assert app_client.post(f"/api/answer-library/{eid}/retire", headers=h).status_code == 200
    assert app_client.post(f"/api/answer-library/{eid}/retire", headers=h).status_code == 409
    assert app_client.post(f"/api/answer-library/{eid}/approve", headers=h).status_code == 409
    assert app_client.patch(f"/api/answer-library/{eid}", headers=h,
                            json={"title": "nope"}).status_code == 409
    got = app_client.get(f"/api/answer-library/{eid}", headers=h).json()
    assert got["status"] == "RETIRED" and got["retired_at"]
    hits = app_client.get("/api/answer-library/suggest", headers=h, params={"question": q}).json()
    assert eid not in [x["id"] for x in hits]
    assert "answer_library.retired" in _activity(eid)


def test_list_filters_by_status_and_searches_answer_text(app_client):
    h = _h(app_client)
    tag = uuid.uuid4().hex[:8]
    d = _draft(app_client, h, title=f"Draft {tag}")
    a = _draft(app_client, h, title="Other", answer_text=f"needle {tag}")
    _approve(app_client, h, a)
    listed = app_client.get("/api/answer-library", headers=h, params={"q": tag}).json()
    assert {x["id"] for x in listed} == {d, a}
    approved = app_client.get("/api/answer-library", headers=h,
                              params={"q": tag, "status": "APPROVED"}).json()
    assert [x["id"] for x in approved] == [a]
    assert approved[0]["approved_by_name"] == "Admin"
    assert app_client.get("/api/answer-library", headers=h,
                          params={"status": "nope"}).status_code == 400


# ------------------------------------------------------------------ suggest

def test_suggest_matches_approved_exact_and_close_text_only(app_client):
    h = _h(app_client)
    approved = _draft(app_client, h, title="MFA policy",
                      question_text="Is multi-factor authentication enforced for all admins?")
    _approve(app_client, h, approved)
    _draft(app_client, h, title="Unapproved", question_text="Is backup tested quarterly?")

    exact = app_client.get("/api/answer-library/suggest", headers=h, params={
        "question": "  IS multi-factor authentication enforced for all admins  "}).json()
    assert [s["id"] for s in exact] == [approved]
    assert (exact[0]["score"], exact[0]["match"]) == (1.0, "exact")

    close = app_client.get("/api/answer-library/suggest", headers=h, params={
        "question": "Is multi-factor authentication enforced for admins?"}).json()
    hit = next(s for s in close if s["id"] == approved)
    assert 0.6 <= hit["score"] < 1.0 and hit["match"] == "close"

    assert app_client.get("/api/answer-library/suggest", headers=h, params={
        "question": "Do you run a bug bounty programme?"}).json() == []
    assert app_client.get("/api/answer-library/suggest", headers=h, params={
        "question": "Is backup tested quarterly?"}).json() == []   # drafts are never suggested


# ------------------------------------------------------------------ apply

def test_apply_overwrites_one_answer_links_evidence_and_records_provenance(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-apply28")
    aid = _new_assessment(app_client, h, ids, "apply audit")
    ev, mine = _evidence(tid, "ISP PDF"), _evidence(tid, "Already attached")
    eid = _draft(app_client, h, evidence_ids=[ev])
    _approve(app_client, h, eid)

    # an existing hand-written answer with its own evidence
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=h,
                   json={"response_value": "no", "comment": "Not yet."})
    app_client.post(f"/api/assessments/{aid}/responses/{ids['q2']}/evidence", headers=h,
                    json={"evidence_id": mine})

    r = _apply(app_client, h, aid, ids["q2"], eid)
    assert r.status_code == 200, r.text
    assert r.json()["rev_no"] == 2 and r.json()["evidence_linked"] == 1

    q2 = _resp(app_client, h, aid, ids["q2"])
    assert q2["response"]["response_value"] == "yes"            # overwritten, no confirmation
    assert q2["response"]["comment"] == "Yes, reviewed yearly."
    assert q2["response"]["answer_library_entry_id"] == eid
    assert {e["id"] for e in q2["evidence"]} == {ev, mine}      # linked, never unlinked
    assert q2["library_entry"]["id"] == eid
    assert q2["library_entry"]["evidence_ids"] == [ev]
    assert q2["library_entry"]["applied_by_name"] == "Admin"
    assert [r["rev_no"] for r in q2["revisions"]] == [2, 1]

    assert _resp(app_client, h, aid, ids["q1"])["response"] is None   # other question untouched
    assert "answer_library.applied" in _activity(q2["response"]["id"])

    # re-saving the applied answer unchanged keeps provenance; a real edit clears it
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=h,
                   json={"response_value": "yes", "comment": "Yes, reviewed yearly."})
    assert _resp(app_client, h, aid, ids["q2"])["response"]["answer_library_entry_id"] == eid
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q2']}", headers=h,
                   json={"response_value": "yes", "comment": "Edited by hand."})
    q2 = _resp(app_client, h, aid, ids["q2"])
    assert q2["response"]["answer_library_entry_id"] is None and q2["library_entry"] is None


def test_apply_fills_an_auditor_placeholder_and_an_na_answer(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-na28")
    aid = _new_assessment(app_client, h, ids, "na audit")
    with _owner().begin() as c:   # a placeholder row: what post_message opens for a question
        c.execute(sqltext("INSERT INTO responses (id,tenant_id,assessment_id,question_id) "
                          "VALUES (:i,:t,:a,:q)"),
                  {"i": str(uuid.uuid4()), "t": tid, "a": aid, "q": ids["q2"]})
    eid = _draft(app_client, h, response_value="na", na_justification="We have no branches.")
    _approve(app_client, h, eid)
    assert _apply(app_client, h, aid, ids["q2"], eid).status_code == 200
    q2 = _resp(app_client, h, aid, ids["q2"])["response"]
    assert (q2["response_value"], q2["na_justification"], q2["workflow_status"]) == \
        ("na", "We have no branches.", "answered")


def test_only_approved_entries_can_be_applied(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-gate28")
    aid = _new_assessment(app_client, h, ids, "gate audit")
    eid = _draft(app_client, h)
    assert _apply(app_client, h, aid, ids["q1"], eid).status_code == 409
    assert _apply(app_client, h, aid, ids["q1"], str(uuid.uuid4())).status_code == 404
    other = _seed(_owner(), tid, suffix="-gate28b")
    _approve(app_client, h, eid)
    # a question from another template is not part of this audit
    assert _apply(app_client, h, aid, other["q1"], eid).status_code == 404


def test_apply_keeps_the_control_stock_prefill_path_intact(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-prefill28")
    aid = _new_assessment(app_client, h, ids, "prefill audit")
    eid = _draft(app_client, h, answer_text="From the library")
    _approve(app_client, h, eid)
    _apply(app_client, h, aid, ids["q2"], eid)

    pre = app_client.post(f"/api/assessments/{aid}/prefill", headers=h)
    assert pre.status_code == 200 and pre.json()["prefilled"] == 1
    q1 = _resp(app_client, h, aid, ids["q1"])["response"]
    assert q1["prefilled_from_control_id"] == ids["ctl1"]
    assert q1["comment"] == "KIAM maintains a documented ISP."
    assert q1["answer_library_entry_id"] is None
    assert _resp(app_client, h, aid, ids["q2"])["response"]["comment"] == "From the library"


def test_editing_or_retiring_an_entry_never_rewrites_audits(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-edit28")
    aid = _new_assessment(app_client, h, ids, "edit audit")
    eid = _draft(app_client, h, answer_text="Version one")
    _approve(app_client, h, eid)
    _apply(app_client, h, aid, ids["q2"], eid)

    r = app_client.patch(f"/api/answer-library/{eid}", headers=h, json={"answer_text": "Version two"})
    assert r.json()["status"] == "DRAFT"
    assert _resp(app_client, h, aid, ids["q2"])["response"]["comment"] == "Version one"
    assert _apply(app_client, h, aid, ids["q1"], eid).status_code == 409  # needs re-approval
    app_client.post(f"/api/answer-library/{eid}/retire", headers=h)
    assert _resp(app_client, h, aid, ids["q2"])["response"]["comment"] == "Version one"


# ------------------------------------------------------------------ save to library

def test_save_to_library_copies_answer_evidence_and_mapped_control(app_client):
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-save28")
    aid = _new_assessment(app_client, h, ids, "save audit")
    assert app_client.post(f"/api/assessments/{aid}/responses/{ids['q1']}/save-to-library",
                           headers=h).status_code == 400   # nothing answered yet

    ev = _evidence(tid, "Policy evidence")
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q1']}", headers=h,
                   json={"response_value": "partial", "comment": "Partly documented."})
    app_client.post(f"/api/assessments/{aid}/responses/{ids['q1']}/evidence", headers=h,
                    json={"evidence_id": ev})
    r = app_client.post(f"/api/assessments/{aid}/responses/{ids['q1']}/save-to-library", headers=h)
    assert r.status_code == 201, r.text
    got = app_client.get(f"/api/answer-library/{r.json()['id']}", headers=h).json()
    assert got["status"] == "DRAFT"
    assert (got["title"], got["question_text"]) == ("Do you have an ISP?", "Do you have an ISP?")
    assert (got["response_value"], got["answer_text"]) == ("partial", "Partly documented.")
    assert got["source"] == {"assessment_id": aid, "assessment_title": "save audit",
                             "bank_name": "Kotak", "question_number": "1"}
    assert [e["id"] for e in got["evidence"]] == [ev]
    assert [c["id"] for c in got["controls"]] == [ids["ctl1"]]
    assert "answer_library.saved_from_response" in _activity(got["id"])
    # a draft is not suggested until someone approves it
    hits = app_client.get("/api/answer-library/suggest", headers=h,
                          params={"question": "Do you have an ISP?"}).json()
    assert got["id"] not in [x["id"] for x in hits]


# ------------------------------------------------------------------ tenancy and RLS

def test_another_tenants_library_is_never_readable_or_suggested(app_client):
    org, owner_email = _signup(app_client)
    oh = _h(app_client, owner_email, "Passw0rdOne")
    phrase = f"Do you use the foreign secret phrase {uuid.uuid4().hex[:6]}?"
    foreign = _draft(app_client, oh, question_text=phrase)
    _approve(app_client, oh, foreign)

    h = _h(app_client)
    assert app_client.get(f"/api/answer-library/{foreign}", headers=h).status_code == 404
    assert app_client.patch(f"/api/answer-library/{foreign}", headers=h,
                            json={"title": "x"}).status_code == 404
    assert app_client.post(f"/api/answer-library/{foreign}/approve", headers=h).status_code == 404
    assert app_client.post(f"/api/answer-library/{foreign}/retire", headers=h).status_code == 404
    assert foreign not in [x["id"] for x in app_client.get("/api/answer-library", headers=h).json()]
    hits = app_client.get("/api/answer-library/suggest", headers=h, params={"question": phrase})
    assert hits.json() == []

    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-xt28")
    aid = _new_assessment(app_client, h, ids, "cross tenant")
    assert _apply(app_client, h, aid, ids["q1"], foreign).status_code == 404


def test_rls_hides_other_tenants_rows_from_the_app_role(app_client):
    """Even a query with no tenant WHERE sees only the bound tenant's entries (issue #25)."""
    from api.core.database import engine, tenant_scope
    org, owner_email = _signup(app_client)
    foreign = _draft(app_client, _h(app_client, owner_email, "Passw0rdOne"))
    mine = _draft(app_client, _h(app_client))
    with tenant_scope(_tenant_id()), engine.begin() as c:
        seen = set(c.execute(sqltext("SELECT id FROM answer_library_entries")).scalars())
        assert mine in seen and foreign not in seen
        with pytest.raises(Exception):
            c.execute(sqltext(
                "INSERT INTO answer_library_entries (id,tenant_id,title,question_text,"
                "question_norm,response_value) VALUES (:i,:t,'x','q','q','yes')"),
                {"i": str(uuid.uuid4()), "t": org["tenant_id"]})


# ------------------------------------------------------------------ RBAC

def test_system_roles_carry_the_module(app_client):
    from api.core.permissions import SYSTEM_ROLES
    perms = {name: {a for m, a in spec["permissions"]() if m == "answer_library"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "edit"}, "Editor": {"view", "edit"}, "Viewer": {"view"}}


def test_viewer_reads_but_cannot_write_anything(app_client):
    org, owner_email = _signup(app_client)
    oh = _h(app_client, owner_email, "Passw0rdOne")
    eid = _draft(app_client, oh)
    vh, _ = _member_with_role(app_client, org["tenant_id"], "Viewer")
    assert app_client.get("/api/answer-library", headers=vh).status_code == 200
    assert app_client.get(f"/api/answer-library/{eid}", headers=vh).status_code == 200
    assert app_client.get("/api/answer-library/suggest", headers=vh,
                          params={"question": "x"}).status_code == 200
    for method, path, body in [
        ("post", "/api/answer-library", {"title": "x", "question_text": "q", "response_value": "yes"}),
        ("patch", f"/api/answer-library/{eid}", {"title": "x"}),
        ("post", f"/api/answer-library/{eid}/approve", None),
        ("post", f"/api/answer-library/{eid}/retire", None),
    ]:
        r = getattr(app_client, method)(path, headers=vh, **({"json": body} if body else {}))
        assert r.status_code == 403, (path, r.text)
    assert "Answer library" in r.json()["detail"]


def test_a_role_without_the_module_gets_403_everywhere(app_client):
    org, owner_email = _signup(app_client)
    oh = _h(app_client, owner_email, "Passw0rdOne")
    eid = _draft(app_client, oh)
    nh, uid = _member_with_role(app_client, org["tenant_id"], "Editor")
    with _owner().begin() as c:   # a custom role: audits only, no answer_library
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Audits only')"),
                  {"i": rid, "t": org["tenant_id"]})
        c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES "
                          "(:r,'audits','view'),(:r,'audits','edit')"), {"r": rid})
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u"),
                  {"r": rid, "u": uid})
    for path in ["/api/answer-library", f"/api/answer-library/{eid}",
                 "/api/answer-library/suggest?question=x"]:
        assert app_client.get(path, headers=nh).status_code == 403, path


def test_workspace_actions_need_both_modules(app_client):
    org, owner_email = _signup(app_client)
    oh = _h(app_client, owner_email, "Passw0rdOne")
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO domains (id,tenant_id,code,name,sort_order) "
                          "VALUES (:i,:t,'AM','Access Management',0) ON CONFLICT DO NOTHING"),
                  {"i": str(uuid.uuid4()), "t": tid})
    ids = _seed(_owner(), tid, suffix="-both28")
    aid = _new_assessment(app_client, oh, ids, "both modules")
    app_client.put(f"/api/assessments/{aid}/responses/{ids['q1']}", headers=oh,
                   json={"response_value": "yes", "comment": "ok"})
    eid = _draft(app_client, oh)
    _approve(app_client, oh, eid)

    def member_with(perms):
        h, uid = _member_with_role(app_client, tid, "Viewer")
        with _owner().begin() as c:
            rid = str(uuid.uuid4())
            c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,:n)"),
                      {"i": rid, "t": tid, "n": f"custom-{rid[:6]}"})
            for p in perms:
                m, a = p.split(".")
                c.execute(sqltext("INSERT INTO role_permissions VALUES (:r,:m,:a)"),
                          {"r": rid, "m": m, "a": a})
            c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u"),
                      {"r": rid, "u": uid})
        return h

    audits_only = member_with(["audits.view", "audits.edit"])
    assert _apply(app_client, audits_only, aid, ids["q2"], eid).status_code == 403
    library_only = member_with(["answer_library.view", "answer_library.edit"])
    assert app_client.post(f"/api/assessments/{aid}/responses/{ids['q1']}/save-to-library",
                           headers=library_only).status_code == 403
    assert _apply(app_client, library_only, aid, ids["q2"], eid).status_code == 403
    both = member_with(["audits.view", "audits.edit", "answer_library.view"])
    assert _apply(app_client, both, aid, ids["q2"], eid).status_code == 200
    assert app_client.post(f"/api/assessments/{aid}/responses/{ids['q1']}/save-to-library",
                           headers=both).status_code == 403   # saving needs library edit

    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    assert _apply(app_client, viewer, aid, ids["q1"], eid).status_code == 403
    assert app_client.post(f"/api/assessments/{aid}/responses/{ids['q1']}/save-to-library",
                           headers=viewer).status_code == 403


def test_api_token_scopes_reach_the_library(app_client):
    org, owner_email = _signup(app_client)
    oh = _h(app_client, owner_email, "Passw0rdOne")
    me = app_client.get("/api/auth/me", headers=oh).json()
    eid = _draft(app_client, oh)

    def tok(perms, actor=None):
        body = {"name": "lib", "permissions": perms}
        if actor:
            body["actor_user_id"] = actor
        r = app_client.post("/api/api-tokens", headers=oh, json=body)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = tok(["answer_library.view"])
    assert app_client.get("/api/answer-library", headers=reader).status_code == 200
    assert app_client.post(f"/api/answer-library/{eid}/approve", headers=reader).status_code == 403
    writer = tok(["answer_library.view", "answer_library.edit"], me["user_id"])
    assert app_client.post(f"/api/answer-library/{eid}/approve", headers=writer).status_code == 200
    other = tok(["risks.view"])
    assert app_client.get("/api/answer-library", headers=other).status_code == 403


def test_approve_emits_the_webhook_event(app_client):
    org, owner_email = _signup(app_client)
    oh = _h(app_client, owner_email, "Passw0rdOne")
    ep = app_client.post("/api/webhooks", headers=oh, json={
        "url": "https://ex.invalid/h", "description": "lib", "event_types": ["answer_library.approved"]})
    assert ep.status_code == 201, ep.text
    eid = _draft(app_client, oh, title="Hooked")
    _approve(app_client, oh, eid)
    import json
    with _owner().connect() as c:
        rows = c.execute(sqltext("SELECT event_type, payload FROM webhook_deliveries "
                                 "WHERE endpoint_id=:e"), {"e": ep.json()["id"]}).all()
    assert [r[0] for r in rows] == ["answer_library.approved"]
    assert json.loads(rows[0][1])["data"] == {"entry_id": eid, "title": "Hooked"}


def test_guest_auditor_never_sees_library_provenance_or_the_library(app_client):
    from tests.test_evidence_guest import _guest
    h = _h(app_client)
    tid = _tenant_id()
    ids = _seed(_owner(), tid, suffix="-guest28")
    aid = _new_assessment(app_client, h, ids, "guest audit")
    eid = _draft(app_client, h)
    _approve(app_client, h, eid)
    _apply(app_client, h, aid, ids["q1"], eid)
    gh, _ = _guest(app_client, h, aid)
    seen = _resp(app_client, gh, aid, ids["q1"])
    assert seen["response"]["comment"] == "Yes, reviewed yearly."
    assert seen["library_entry"] is None
    assert app_client.get("/api/answer-library", headers=gh).status_code in (401, 403)
    assert _apply(app_client, gh, aid, ids["q2"], eid).status_code in (401, 403)


# ------------------------------------------------------------------ the hand migration

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_backfills_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        custom = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 28')"),
                  {"i": custom, "t": tid})
        # what a 1.1.0 organisation looks like: no answer_library rows on any role
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='answer_library' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='answer_library'"), {"t": tid})}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", "view"), ("Admin", "edit"), ("Editor", "view"),
                             ("Editor", "edit"), ("Viewer", "view")}


def test_migration_creates_everything_on_a_database_without_it(app_client):
    """Drop the #28 objects, run the file, check them, then roll the whole thing back (DDL is
    transactional in Postgres), so the shared test database is left as it was."""
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("ALTER TABLE responses DROP COLUMN answer_library_entry_id"))
            # #35 (1.5.0) references the library and comes after #28: not in a pre-#28 database.
            c.execute(sqltext("ALTER TABLE vendor_questionnaire_answers DROP CONSTRAINT vqa_library_fk"))
            c.execute(sqltext("DROP TABLE answer_library_evidence, answer_library_controls, "
                              "answer_library_entries"))
            _apply_migration(c)
            rows = c.execute(sqltext(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relname LIKE 'answer_library_%' AND relkind='r' ORDER BY relname")).all()
            assert [tuple(r) for r in rows] == [
                ("answer_library_controls", True, False),
                ("answer_library_entries", True, False),
                ("answer_library_evidence", True, False)]
            assert c.execute(sqltext(
                "SELECT count(*) FROM pg_policies WHERE tablename LIKE 'answer_library_%' "
                "AND policyname='tenant_isolation'")).scalar() == 3
            assert c.execute(sqltext(
                "SELECT has_table_privilege('app_rw','answer_library_entries','INSERT')")).scalar()
            assert c.execute(sqltext(
                "SELECT count(*) FROM pg_constraint "
                "WHERE conname='responses_answer_library_entry_fk'")).scalar() == 1
        finally:
            tx.rollback()


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in [("answer_library_entries", "question_norm"), ("answer_library_controls", "entry_id"),
                ("answer_library_evidence", "entry_id"), ("responses", "answer_library_entry_id")]:
        assert "28-answer-library.sql" in hints[key]
