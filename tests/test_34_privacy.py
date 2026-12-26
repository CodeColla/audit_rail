"""#34 — privacy registers: RoPA CRUD and links, "used in N", DPIA screening / workflow / freeze /
amendment, rights-request deadlines (GDPR 30 + 60, DPDP 90, BOTH stricter, org-editable),
extension cap, overdue derivation, status guards and the append-only timeline, requester-PII
hygiene (activity_log, webhooks, notifications, exports), the reminders job, v_work_queue and the
Dashboard card, findings source "privacy", lookups, CSV/PDF exports and the RBAC matrix."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

PII = {"name": "Priya Requester-Zed", "email": "priya.zed@example.org", "phone": "+91 98000 12345",
       "ref": "CUST-778899"}


# ── helpers ─────────────────────────────────────────────────────────────────────────────

def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).mappings().all()


def _today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def _day(offset: int) -> str:
    return (_today() + dt.timedelta(days=offset)).isoformat()


def _org(client):
    org, _ = _signup(client)
    h = {"Authorization": f"Bearer {org['access_token']}"}
    me = client.get("/api/auth/me", headers=h).json()
    return {"tid": org["tenant_id"], "h": h, "uid": me["user_id"]}


def _ok(r, code=200):
    assert r.status_code == code, r.text
    return r.json()


def _person(client, h, name="Dee Pio", user_id=None):
    pid = _ok(client.post("/api/people", headers=h, json={
        "full_name": name, "email": f"p-{uuid.uuid4().hex[:8]}@example.com"}), 201)["id"]
    if user_id:
        with _owner().begin() as c:
            c.execute(sqltext("UPDATE people SET user_id=:u WHERE id=:p"), {"u": user_id, "p": pid})
    return pid


def _data_item(client, h, name="Customer PII"):
    return _ok(client.post("/api/data-items", headers=h,
                           json={"name": name, "classification": "CONFIDENTIAL"}), 201)["id"]


def _vendor(client, h, name="Mailer Inc"):
    return _ok(client.post("/api/third-parties", headers=h, json={"name": name}), 201)["id"]


def _evidence(client, h, title="DSR export"):
    return _ok(client.post("/api/evidence", headers=h, data={"title": title, "evidence_type": "SCREENSHOT"},
                           files={"file": ("e.txt", b"data", "text/plain")}), 201)["id"]


def _risk(client, h, title="Profiling risk"):
    return _ok(client.post("/api/risks", headers=h, json={"title": title}), 201)["id"]


def _activity(client, h, **over):
    body = {"name": f"Payroll {uuid.uuid4().hex[:4]}", "purpose": "Pay staff", "regime": "GDPR"}
    body.update(over)
    return _ok(client.post("/api/privacy/processing-activities", headers=h, json=body), 201)


def _dpia(client, h, **over):
    body = {"title": "New CRM", "project_description": "Move customers to a SaaS CRM", "regime": "GDPR"}
    body.update(over)
    return _ok(client.post("/api/privacy/dpias", headers=h, json=body), 201)


def _request(client, h, **over):
    body = {"regime": "GDPR", "request_type": "GDPR — Access (Art. 15)", "requester_name": PII["name"],
            "requester_email": PII["email"], "requester_phone": PII["phone"],
            "requester_reference": PII["ref"], "channel": "Email"}
    body.update(over)
    return _ok(client.post("/api/privacy/rights-requests", headers=h, json=body), 201)


def _ready_for_review(client, h, did, reviewer):
    _ok(client.patch(f"/api/privacy/dpias/{did}", headers=h, json={
        "reviewer_person_id": reviewer, "risk_description": "Profiling of customers",
        "inherent_risk": "HIGH", "residual_risk": "LOW", "measures": "Pseudonymise"}))


def _approve(client, h, admin_h, did, signer):
    _ok(client.post(f"/api/privacy/dpias/{did}/submit", headers=h))
    return _ok(client.post(f"/api/privacy/dpias/{did}/decide", headers=admin_h, json={
        "decision": "APPROVED", "note": "ok", "signed_off_by_person_id": signer}))


def _activity_rows(tid):
    return _q("SELECT action, entity_type, entity_id, detail FROM activity_log WHERE tenant_id=:t",
              t=tid)


def _no_pii(blob: str):
    for v in PII.values():
        assert v not in blob, v
    assert PII["email"].split("@")[0] not in blob


# ── vocabulary and permissions ──────────────────────────────────────────────────────────

def test_system_roles_hold_the_privacy_module():
    from api.core.permissions import EDITOR_EXCLUDED, MODULE_LABELS, MODULES, SYSTEM_ROLES
    assert MODULES["privacy"] == ("view", "add", "edit", "delete", "approve")
    assert MODULE_LABELS["privacy"] == "Data privacy (RoPA, DPIA, rights requests)"
    assert ("privacy", "approve") in EDITOR_EXCLUDED
    perms = {name: {a for m, a in spec["permissions"]() if m == "privacy"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete", "approve"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}


def test_webhook_events_registered():
    from api.core.webhooks import EVENT_TYPES
    assert {"rights_request.overdue", "dpia.approved"} <= set(EVENT_TYPES)


def test_lookups_seeded_for_new_orgs_and_editable(app_client):
    o = _org(app_client)
    from api.domain import vocabularies
    for kind in ("privacy_legal_basis", "rights_request_type", "rights_request_channel",
                 "data_subject_category", "personal_data_category", "transfer_mechanism"):
        got = _ok(app_client.get(f"/api/lookups?kind={kind}", headers=o["h"]))["kinds"][kind]
        assert [v["value"] for v in got["values"]] == list(vocabularies.KINDS[kind][1])
    _ok(app_client.post("/api/lookups", headers=o["h"], json={
        "kind": "rights_request_type", "value": "Our bespoke right"}), 201)
    vals = _ok(app_client.get("/api/lookups?kind=rights_request_type", headers=o["h"]))
    assert "Our bespoke right" in [v["value"] for v in vals["kinds"]["rights_request_type"]["values"]]
    # an off-list value is kept on the record (LookupSelect rule), not rejected
    r = _request(app_client, o["h"], request_type="Something else entirely")
    assert _ok(app_client.get(f"/api/privacy/rights-requests/{r['id']}", headers=o["h"]))[
        "request_type"] == "Something else entirely"


def test_rbac_matrix(app_client):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    _ok(app_client.post("/api/roles", headers=h, json={"name": "Inventory only",
                                                       "permissions": ["data.view"]}), 201)
    inventory, _ = _member_with_role(app_client, tid, "Inventory only")
    signer = _person(app_client, h, "Sid Signer")

    def can_do(who):
        pa = _activity(app_client, h)["id"]
        did = _dpia(app_client, h, processing_activity_id=pa)["id"]
        review = _dpia(app_client, h)["id"]
        _ready_for_review(app_client, h, review, signer)
        _ok(app_client.post(f"/api/privacy/dpias/{review}/submit", headers=h))
        rr = _request(app_client, h)["id"]
        return {
            "summary": app_client.get("/api/privacy/summary", headers=who).status_code,
            "list_pa": app_client.get("/api/privacy/processing-activities", headers=who).status_code,
            "ropa_csv": app_client.get("/api/privacy/processing-activities/report.csv", headers=who).status_code,
            "list_rr": app_client.get("/api/privacy/rights-requests", headers=who).status_code,
            "detail_rr": app_client.get(f"/api/privacy/rights-requests/{rr}", headers=who).status_code,
            "policies": app_client.get("/api/privacy/deadline-policies", headers=who).status_code,
            "add_pa": app_client.post("/api/privacy/processing-activities", headers=who, json={
                "name": "x", "purpose": "y", "regime": "DPDP"}).status_code,
            "add_rr": app_client.post("/api/privacy/rights-requests", headers=who, json={
                "regime": "DPDP", "request_type": "t", "requester_name": "n"}).status_code,
            "edit_pa": app_client.patch(f"/api/privacy/processing-activities/{pa}", headers=who,
                                        json={"sources": "HR"}).status_code,
            "note_rr": app_client.post(f"/api/privacy/rights-requests/{rr}/notes", headers=who,
                                       json={"body": "called"}).status_code,
            "approve": app_client.post(f"/api/privacy/dpias/{review}/decide", headers=who, json={
                "decision": "APPROVED", "signed_off_by_person_id": signer}).status_code,
            "set_policy": app_client.put("/api/privacy/deadline-policies/GDPR", headers=who, json={
                "due_days": 30, "max_extension_days": 60, "reminder_days_before": 7}).status_code,
            "del_dpia": app_client.delete(f"/api/privacy/dpias/{did}", headers=who).status_code,
            "del_rr": app_client.delete(f"/api/privacy/rights-requests/{rr}", headers=who).status_code,
            "del_pa": app_client.delete(f"/api/privacy/processing-activities/{pa}", headers=who).status_code,
        }

    read = {"summary": 200, "list_pa": 200, "ropa_csv": 200, "list_rr": 200, "detail_rr": 200,
            "policies": 200}
    write = {"add_pa": 201, "add_rr": 201, "edit_pa": 200, "note_rr": 201}
    full = {**read, **write, "approve": 200, "set_policy": 200, "del_dpia": 200, "del_rr": 200,
            "del_pa": 200}
    assert can_do(h) == full                                       # Super Admin
    assert can_do(admin) == full
    assert can_do(editor) == {**read, **write, "approve": 403, "set_policy": 403, "del_dpia": 403,
                              "del_rr": 403, "del_pa": 403}
    assert can_do(viewer) == {**read, **{k: 403 for k in full if k not in read}}
    # data.view alone does not expose the privacy registers (rights requests hold PII)
    assert set(can_do(inventory).values()) == {403}
    assert app_client.get("/api/data-items", headers=inventory).status_code == 200
    vocab = json.dumps(_ok(app_client.get("/api/roles/vocabulary", headers=h)))
    assert "privacy" in vocab and "Data privacy (RoPA, DPIA, rights requests)" in vocab


# ── RoPA ────────────────────────────────────────────────────────────────────────────────

def test_activity_crud_links_and_used_in_counts(app_client):
    o = _org(app_client)
    h = o["h"]
    owner = _person(app_client, h, "Olu Owner")
    d1, d2, d3 = (_data_item(app_client, h, n) for n in ("Payslips", "Bank details", "CCTV"))
    v1, v2 = _vendor(app_client, h, "Payroll Co"), _vendor(app_client, h, "Bank")
    made = _activity(app_client, h, name="Payroll", regime="BOTH", our_role="CONTROLLER",
                     legal_basis="GDPR — Contract (Art. 6(1)(b))",
                     data_subject_categories=["Employees", "Employees", " "],
                     personal_data_categories=["Financial"], owner_person_id=owner,
                     cross_border_transfer=True, transfer_countries=["us", "SG"],
                     transfer_mechanism="GDPR — Standard contractual clauses",
                     data_item_ids=[d1, d2], third_parties=[{"third_party_id": v1, "role": "PROCESSOR"}])
    assert made["reference"] == "PA-0001"
    pid = made["id"]
    second = _activity(app_client, h, name="CCTV", regime="DPDP", data_item_ids=[d1])
    assert second["reference"] == "PA-0002"

    det = _ok(app_client.get(f"/api/privacy/processing-activities/{pid}", headers=h))
    assert det["data_subject_categories"] == ["Employees"] and det["transfer_countries"] == ["US", "SG"]
    assert {x["id"] for x in det["data_items"]} == {d1, d2}
    assert det["third_parties"] == [{"id": v1, "name": "Payroll Co", "role": "PROCESSOR"}]
    assert det["owner_name"] == "Olu Owner" and det["data_item_count"] == 2

    usage = _ok(app_client.get("/api/privacy/data-item-usage", headers=h))
    assert usage == {d1: 2, d2: 1}
    listed = _ok(app_client.get(f"/api/privacy/processing-activities?data_item_id={d1}", headers=h))
    assert [r["reference"] for r in listed] == ["PA-0001", "PA-0002"]
    assert [r["id"] for r in _ok(app_client.get(
        f"/api/privacy/processing-activities?third_party_id={v1}", headers=h))] == [pid]
    assert [r["id"] for r in _ok(app_client.get(
        "/api/privacy/processing-activities?regime=DPDP", headers=h))] == [second["id"]]
    assert [r["id"] for r in _ok(app_client.get(
        "/api/privacy/processing-activities?q=payr", headers=h))] == [pid]

    # replace the link sets
    _ok(app_client.put(f"/api/privacy/processing-activities/{pid}/data-items", headers=h,
                       json={"data_item_ids": [d3]}))
    _ok(app_client.put(f"/api/privacy/processing-activities/{pid}/third-parties", headers=h,
                       json={"links": [{"third_party_id": v2, "role": "RECIPIENT"},
                                       {"third_party_id": v1, "role": "SUB_PROCESSOR"}]}))
    det = _ok(app_client.get(f"/api/privacy/processing-activities/{pid}", headers=h))
    assert [x["id"] for x in det["data_items"]] == [d3]
    assert {(x["name"], x["role"]) for x in det["third_parties"]} == {
        ("Bank", "RECIPIENT"), ("Payroll Co", "SUB_PROCESSOR")}
    assert _ok(app_client.get("/api/privacy/data-item-usage", headers=h)) == {d1: 1, d3: 1}

    # PATCH + validation
    _ok(app_client.patch(f"/api/privacy/processing-activities/{pid}", headers=h,
                         json={"status": "ACTIVE", "next_review_at": _day(90)}))
    for bad in ({"regime": "CCPA"}, {"status": "LIVE"}, {"our_role": "OWNER"}, {"name": " "},
                {"cross_border_transfer": True, "transfer_countries": []}):
        assert app_client.patch(f"/api/privacy/processing-activities/{pid}", headers=h,
                                json=bad).status_code == 400, bad
    assert app_client.patch(f"/api/privacy/processing-activities/{pid}", headers=h,
                            json={"bogus": 1}).status_code == 422
    assert app_client.post("/api/privacy/processing-activities", headers=h, json={
        "name": "No regime", "purpose": "p"}).status_code == 422
    assert app_client.post("/api/privacy/processing-activities", headers=h, json={
        "name": "x", "purpose": "p", "regime": "GDPR", "cross_border_transfer": True}).status_code == 400
    assert app_client.put(f"/api/privacy/processing-activities/{pid}/third-parties", headers=h,
                          json={"links": [{"third_party_id": v1, "role": "OWNER"}]}).status_code == 400

    # deleting the data item removes its links (hard delete cascades)
    _ok(app_client.delete(f"/api/data-items/{d3}", headers=h))
    assert _ok(app_client.get("/api/privacy/data-item-usage", headers=h)) == {d1: 1}

    actions = {r["action"] for r in _activity_rows(o["tid"])}
    assert {"privacy.activity_created", "privacy.activity_updated",
            "privacy.activity_data_items_set", "privacy.activity_third_parties_set"} <= actions


def test_deleting_an_activity_keeps_dpias_and_requests(app_client):
    o = _org(app_client)
    h = o["h"]
    signer = _person(app_client, h)
    pid = _activity(app_client, h, name="Marketing")["id"]
    approved = _dpia(app_client, h, processing_activity_id=pid, project_description=None)["id"]
    _ready_for_review(app_client, h, approved, signer)
    _approve(app_client, h, h, approved, signer)
    draft = _dpia(app_client, h, processing_activity_id=pid)["id"]
    rr = _request(app_client, h, processing_activity_id=pid)["id"]
    det = _ok(app_client.get(f"/api/privacy/processing-activities/{pid}", headers=h))
    assert {d["id"] for d in det["dpias"]} == {approved, draft} and det["open_request_count"] == 1

    _ok(app_client.delete(f"/api/privacy/processing-activities/{pid}", headers=h))
    assert app_client.get(f"/api/privacy/processing-activities/{pid}", headers=h).status_code == 404
    a = _ok(app_client.get(f"/api/privacy/dpias/{approved}", headers=h))
    assert a["status"] == "APPROVED" and a["processing_activity_id"] is None
    assert a["project_description"].startswith("PA-0001 Marketing")     # still says what it assessed
    assert _ok(app_client.get(f"/api/privacy/rights-requests/{rr}", headers=h))["processing_activity_id"] is None


# ── DPIA ────────────────────────────────────────────────────────────────────────────────

def test_dpia_screening_suggestion(app_client):
    from api.domain import privacy_catalog as cat
    o = _org(app_client)
    h = o["h"]
    pa = _activity(app_client, h, regime="DPDP", name="Kids app")
    made = _dpia(app_client, h, processing_activity_id=pa["id"], regime=None, project_description=None)
    assert made["reference"] == "DPIA-0001" and made["version"] == 1
    did = made["id"]
    det = _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))
    assert det["regime"] == "DPDP" and det["screening_result"] == "UNDETERMINED"
    assert [a["question_key"] for a in det["answers"]] == [q.key for q in cat.questions("DPIA")]
    assert det["answers"][0]["question_text"] == cat.SCREENING[0].text      # wording snapshotted

    def answer(pairs):
        return _ok(app_client.put(f"/api/privacy/dpias/{did}/answers", headers=h, json={
            "answers": [{"question_key": k, "answer_choice": v} for k, v in pairs]}))["screening_suggestion"]

    assert answer([("screening.large_scale", "YES")])["result"] == "UNDETERMINED"
    assert answer([("screening.sensitive_data", "YES")])["result"] == "REQUIRED"      # 2 EDPB
    every_no = [(q.key, "NO") for q in cat.SCREENING]
    assert answer(every_no)["result"] == "NOT_REQUIRED"
    s = answer([("screening.dpdp_children", "YES")])                                 # any DPDP
    assert (s["result"], s["dpdp_indicators_met"], s["edpb_criteria_met"]) == ("REQUIRED", 1, 0)
    assert answer([("screening.dpdp_children", "UNSURE")])["result"] == "UNDETERMINED"
    assert _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))["screening_result"] == "UNDETERMINED"
    assert app_client.put(f"/api/privacy/dpias/{did}/answers", headers=h, json={
        "answers": [{"question_key": "screening.nope", "answer_choice": "YES"}]}).status_code == 400
    assert app_client.put(f"/api/privacy/dpias/{did}/answers", headers=h, json={
        "answers": [{"question_key": "screening.large_scale", "answer_choice": "MAYBE"}]}).status_code == 400
    # a TIA gets the transfer section instead of necessity/risks
    tia = _dpia(app_client, h, kind="TIA", title="US transfer")
    assert tia["reference"] == "TIA-0001"
    keys = [a["question_key"] for a in _ok(app_client.get(f"/api/privacy/dpias/{tia['id']}", headers=h))["answers"]]
    assert any(k.startswith("transfer.") for k in keys) and not any(k.startswith("necessity.") for k in keys)
    # validation
    assert app_client.post("/api/privacy/dpias", headers=h, json={"title": "x", "regime": "GDPR"}).status_code == 400
    assert app_client.post("/api/privacy/dpias", headers=h, json={
        "title": "x", "project_description": "y"}).status_code == 400
    assert app_client.post("/api/privacy/dpias", headers=h, json={
        "title": "x", "project_description": "y", "regime": "GDPR", "kind": "PIA"}).status_code == 400


def test_dpia_workflow_freeze_and_amendment(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    admin, admin_uid = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    reviewer_h, reviewer_uid = _member_with_role(app_client, tid, "Viewer")
    reviewer = _person(app_client, h, "Rae Viewer", user_id=reviewer_uid)
    signer = _person(app_client, h, "Sam Signer")
    ep = _ok(app_client.post("/api/webhooks", headers=h, json={
        "url": "https://ex.invalid/h", "description": "dpia", "event_types": ["dpia.approved"]}), 201)
    did = _dpia(app_client, editor)["id"]
    ev, risk = _evidence(app_client, h), _risk(app_client, h)
    _ok(app_client.post(f"/api/privacy/dpias/{did}/evidence", headers=editor, json={"evidence_id": ev}))
    _ok(app_client.post(f"/api/privacy/dpias/{did}/risks", headers=editor, json={"risk_id": risk}))
    assert app_client.post(f"/api/privacy/dpias/{did}/risks", headers=editor,
                           json={"risk_id": risk}).status_code == 409
    _ok(app_client.put(f"/api/privacy/dpias/{did}/answers", headers=editor, json={"answers": [
        {"question_key": "screening.large_scale", "answer_choice": "YES", "answer_text": "1M users"}]}))

    # submit needs a reviewer and the risk fields
    r = app_client.post(f"/api/privacy/dpias/{did}/submit", headers=editor)
    assert r.status_code == 400 and "reviewer" in r.text and "residual risk" in r.text
    _ready_for_review(app_client, editor, did, reviewer)
    _ok(app_client.post(f"/api/privacy/dpias/{did}/submit", headers=editor))
    note = _q("SELECT user_id, type FROM notifications WHERE entity_id=:d", d=did)
    assert [(n["user_id"], n["type"]) for n in note] == [(reviewer_uid, "dpia_signoff")]
    assert app_client.patch(f"/api/privacy/dpias/{did}", headers=editor,
                            json={"measures": "x"}).status_code == 409
    _ok(app_client.post(f"/api/privacy/dpias/{did}/withdraw", headers=editor))
    assert _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))["status"] == "DRAFT"
    _ok(app_client.post(f"/api/privacy/dpias/{did}/submit", headers=editor))

    # Editor cannot sign off; a rejection needs a reason; Admin approves
    assert app_client.post(f"/api/privacy/dpias/{did}/decide", headers=editor, json={
        "decision": "APPROVED", "signed_off_by_person_id": signer}).status_code == 403
    assert app_client.post(f"/api/privacy/dpias/{did}/decide", headers=admin, json={
        "decision": "REJECTED"}).status_code == 400
    assert app_client.post(f"/api/privacy/dpias/{did}/decide", headers=admin, json={
        "decision": "APPROVED"}).status_code == 400          # admin has no person: name a signer
    dec = _ok(app_client.post(f"/api/privacy/dpias/{did}/decide", headers=admin, json={
        "decision": "APPROVED", "note": "Residual risk acceptable", "signed_off_by_person_id": signer,
        "next_review_at": _day(365)}))
    v1 = _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))
    assert v1["status"] == "APPROVED" and v1["frozen"] and v1["signed_off_by_name"] == "Sam Signer"
    assert v1["decided_by_user_id"] == admin_uid and len(v1["content_sha256"]) == 64
    assert v1["content_sha256"] == dec["content_sha256"]
    from api.domain import privacy as pv
    raw = _q("SELECT * FROM dpias WHERE id=:d", d=did)[0]
    answers = _q("SELECT * FROM dpia_answers WHERE dpia_id=:d", d=did)
    assert pv.content_hash(dict(raw), [dict(a) for a in answers]) == v1["content_sha256"]

    # API refuses edits; additive links still allowed, removals refused
    for method, path, body in (
            ("patch", f"/api/privacy/dpias/{did}", {"measures": "changed"}),
            ("put", f"/api/privacy/dpias/{did}/answers",
             {"answers": [{"question_key": "screening.large_scale", "answer_choice": "NO"}]}),
            ("post", f"/api/privacy/dpias/{did}/submit", None),
            ("post", f"/api/privacy/dpias/{did}/decide", {"decision": "REJECTED", "note": "x"}),
            ("delete", f"/api/privacy/dpias/{did}/risks/{risk}", None),
            ("delete", f"/api/privacy/dpias/{did}", None)):
        kw = {"json": body} if body is not None else {}
        assert getattr(app_client, method)(path, headers=h, **kw).status_code == 409, (method, path)
    _ok(app_client.patch(f"/api/privacy/dpias/{did}", headers=editor, json={"next_review_at": _day(200)}))
    ev2 = _evidence(app_client, h, "DPO memo")
    _ok(app_client.post(f"/api/privacy/dpias/{did}/evidence", headers=editor, json={"evidence_id": ev2}))

    # the database itself refuses, even for a direct UPDATE by the app role
    from api.core.database import engine, tenant_scope
    for stmt in ("UPDATE dpias SET measures='sneaky' WHERE id=:d",
                 "UPDATE dpias SET status='DRAFT' WHERE id=:d",
                 "UPDATE dpias SET content_sha256='0' WHERE id=:d",
                 "UPDATE dpia_answers SET answer_choice='NO' WHERE dpia_id=:d",
                 "INSERT INTO dpia_answers (tenant_id,dpia_id,question_key,section,question_text) "
                 "VALUES (:t,:d,'screening.extra_q','screening','x')"):
        with tenant_scope(tid), pytest.raises(Exception, match="frozen|draft"):
            with engine.begin() as c:
                c.execute(sqltext(stmt), {"d": did, "t": tid})
    with tenant_scope(tid), engine.begin() as c:      # the allowed bookkeeping change
        c.execute(sqltext("UPDATE dpias SET next_review_at=:n WHERE id=:d"), {"n": _day(100), "d": did})

    # amend → v2 DRAFT copying answers and links; only one amendment per version
    assert app_client.post(f"/api/privacy/dpias/{did}/amend", headers=editor, json={"reason": " "}).status_code == 400
    v2 = _ok(app_client.post(f"/api/privacy/dpias/{did}/amend", headers=editor,
                             json={"reason": "New vendor added"}), 201)
    assert (v2["reference"], v2["version"]) == ("DPIA-0001", 2)
    assert app_client.post(f"/api/privacy/dpias/{did}/amend", headers=editor,
                           json={"reason": "again"}).status_code == 409
    d2 = _ok(app_client.get(f"/api/privacy/dpias/{v2['id']}", headers=h))
    assert d2["status"] == "DRAFT" and d2["supersedes_id"] == did and d2["amendment_reason"] == "New vendor added"
    assert [(a["question_key"], a["answer_choice"], a["answer_text"]) for a in d2["answers"]] == \
        [(a["question_key"], a["answer_choice"], a["answer_text"]) for a in v1["answers"]]
    assert {e["id"] for e in d2["evidence"]} == {ev, ev2} and [x["id"] for x in d2["risks"]] == [risk]
    assert [v["version"] for v in d2["versions"]] == [2, 1]
    heads = _ok(app_client.get("/api/privacy/dpias", headers=h))
    assert [(x["reference"], x["version"]) for x in heads] == [("DPIA-0001", 2)]
    assert len(_ok(app_client.get("/api/privacy/dpias?all_versions=true", headers=h))) == 2

    # approving v2 supersedes v1 in the same transaction; v1's hash and content are untouched
    _ok(app_client.patch(f"/api/privacy/dpias/{v2['id']}", headers=editor, json={"measures": "Pseudonymise + DPA"}))
    dec2 = _approve(app_client, editor, admin, v2["id"], signer)
    assert dec2["superseded_id"] == did
    old = _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))
    assert old["status"] == "SUPERSEDED" and old["content_sha256"] == v1["content_sha256"]
    assert old["measures"] == "Pseudonymise"
    assert app_client.post(f"/api/privacy/dpias/{did}/amend", headers=editor,
                           json={"reason": "x"}).status_code == 409

    # the webhook carries ids, never content
    rows = _q("SELECT payload FROM webhook_deliveries WHERE endpoint_id=:e ORDER BY created_at",
              e=ep["id"])
    assert len(rows) == 2
    data = json.loads(rows[-1]["payload"])["data"]
    assert data["dpia_id"] == v2["id"] and data["supersedes_id"] == did and data["version"] == 2
    acts = [r["action"] for r in _activity_rows(tid) if r["entity_type"] == "dpia"]
    assert {"privacy.dpia_created", "privacy.dpia_submitted", "privacy.dpia_withdrawn",
            "privacy.dpia_decided", "privacy.dpia_amended", "privacy.dpia_evidence_linked"} <= set(acts)

    # PDF export with the sign-off block and hash
    r = app_client.get(f"/api/privacy/dpias/{did}/export.pdf", headers=reviewer_h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert "DPIA-0001-v1.pdf" in r.headers["content-disposition"]


def test_rejected_and_draft_dpias(app_client):
    o = _org(app_client)
    h = o["h"]
    signer = _person(app_client, h)
    did = _dpia(app_client, h)["id"]
    _ready_for_review(app_client, h, did, signer)
    _ok(app_client.post(f"/api/privacy/dpias/{did}/submit", headers=h))
    _ok(app_client.post(f"/api/privacy/dpias/{did}/decide", headers=h, json={
        "decision": "REJECTED", "note": "Measures are too weak"}))
    rej = _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))
    assert rej["status"] == "REJECTED" and rej["signed_off_by_person_id"] is None and rej["content_sha256"]
    assert app_client.patch(f"/api/privacy/dpias/{did}", headers=h, json={"next_review_at": _day(9)}).status_code == 409
    v2 = _ok(app_client.post(f"/api/privacy/dpias/{did}/amend", headers=h, json={"reason": "Stronger measures"}), 201)
    _ok(app_client.delete(f"/api/privacy/dpias/{v2['id']}", headers=h))          # a draft can go
    assert app_client.get(f"/api/privacy/dpias/{v2['id']}", headers=h).status_code == 404
    assert app_client.post(f"/api/privacy/dpias/{did}/withdraw", headers=h).status_code == 409


def test_dpia_findings_have_source_privacy(app_client):
    o = _org(app_client)
    h = o["h"]
    owner = _person(app_client, h, "Fin Owner")
    did = _dpia(app_client, h, owner_person_id=owner)["id"]
    f = _ok(app_client.post(f"/api/privacy/dpias/{did}/findings", headers=h, json={
        "title": "No DPA with the CRM vendor", "due_at": _day(30)}), 201)
    assert f["reference"] == "PRV-0001"
    f2 = _ok(app_client.post(f"/api/privacy/dpias/{did}/findings", headers=h, json={"title": "Retention"}), 201)
    assert f2["reference"] == "PRV-0002"
    det = _ok(app_client.get(f"/api/findings/{f['id']}", headers=h))
    assert det["source"] == "privacy" and det["owner_person_id"] == owner
    by_source = {s: {x["id"] for x in _ok(app_client.get(f"/api/findings?source={s}", headers=h))}
                 for s in ("privacy", "manual")}
    assert by_source["privacy"] == {f["id"], f2["id"]} and not by_source["manual"] & by_source["privacy"]
    assert app_client.get("/api/findings?source=nope", headers=h).status_code == 422
    assert [x["id"] for x in _ok(app_client.get(f"/api/privacy/dpias/{did}", headers=h))["findings"]] == [f["id"], f2["id"]]
    _ok(app_client.delete(f"/api/privacy/dpias/{did}/findings/{f2['id']}", headers=h))
    assert _ok(app_client.get(f"/api/findings/{f2['id']}", headers=h))["source"] == "manual"


# ── rights requests ─────────────────────────────────────────────────────────────────────

def test_due_dates_per_regime_and_org_editable_policy(app_client):
    o = _org(app_client)
    h = o["h"]
    pol = _ok(app_client.get("/api/privacy/deadline-policies", headers=h))
    assert {r: (pol[r]["due_days"], pol[r]["max_extension_days"]) for r in ("GDPR", "DPDP")} == \
        {"GDPR": (30, 60), "DPDP": (90, 0)}
    assert (pol["BOTH"]["due_days"], pol["BOTH"]["max_extension_days"]) == (30, 60)
    received = _day(-3)
    g = _request(app_client, h, regime="GDPR", received_at=received)
    d = _request(app_client, h, regime="DPDP", received_at=received)
    b = _request(app_client, h, regime="BOTH", received_at=received)
    assert (g["due_at"], d["due_at"], b["due_at"]) == (_day(27), _day(87), _day(27))
    assert (g["reference"], d["reference"], b["reference"]) == ("DSR-0001", "DSR-0002", "DSR-0003")
    prev = _ok(app_client.get(f"/api/privacy/rights-requests/due-preview?regime=BOTH&received_at={received}", headers=h))
    assert prev["due_at"] == _day(27) and prev["latest_extension"] == _day(87)

    # the organisation edits its policies; BOTH follows the stricter rule; old due dates stay
    _ok(app_client.put("/api/privacy/deadline-policies/DPDP", headers=h, json={
        "due_days": 21, "max_extension_days": 10, "reminder_days_before": 3}))
    _ok(app_client.put("/api/privacy/deadline-policies/GDPR", headers=h, json={
        "due_days": 30, "max_extension_days": 60, "reminder_days_before": 7}))
    pol = _ok(app_client.get("/api/privacy/deadline-policies", headers=h))
    assert pol["BOTH"] == {"due_days": 21, "max_extension_days": 10, "reminder_days_before": 7}
    b2 = _request(app_client, h, regime="BOTH", received_at=received)
    assert b2["due_at"] == _day(18)
    assert _ok(app_client.get(f"/api/privacy/rights-requests/{d['id']}", headers=h))["due_at"] == _day(87)
    for bad in ({"due_days": 0, "max_extension_days": 0, "reminder_days_before": 0},
                {"due_days": 30, "max_extension_days": 400, "reminder_days_before": 0},
                {"due_days": 30, "max_extension_days": 0, "reminder_days_before": 61}):
        assert app_client.put("/api/privacy/deadline-policies/GDPR", headers=h, json=bad).status_code == 400
    assert app_client.put("/api/privacy/deadline-policies/BOTH", headers=h, json={
        "due_days": 1, "max_extension_days": 0, "reminder_days_before": 0}).status_code == 404
    assert any(r["action"] == "privacy.deadline_policy_changed" for r in _activity_rows(o["tid"]))
    # a future received date is refused
    assert app_client.post("/api/privacy/rights-requests", headers=h, json={
        "regime": "GDPR", "request_type": "x", "requester_name": "y",
        "received_at": _day(2)}).status_code == 400
    assert app_client.post("/api/privacy/rights-requests", headers=h, json={
        "regime": "GDPR", "request_type": "x", "requester_name": "y",
        "requester_email": "not-an-email"}).status_code == 400


def test_extension_cap_overdue_and_status_guards(app_client):
    o = _org(app_client)
    h = o["h"]
    assignee = _person(app_client, h, "Asha Assignee")
    g = _request(app_client, h, regime="GDPR", received_at=_day(-40), assignee_person_id=assignee)
    gid = g["id"]
    row = _ok(app_client.get(f"/api/privacy/rights-requests/{gid}", headers=h))
    assert row["due_at"] == _day(-10) and row["overdue"] and row["days_left"] == -10
    assert row["latest_extension"] == _day(50) and row["assignee_name"] == "Asha Assignee"
    assert [r["id"] for r in _ok(app_client.get("/api/privacy/rights-requests?overdue=true", headers=h))] == [gid]

    # extension: after the current due date, within the policy cap, with a reason
    assert app_client.post(f"/api/privacy/rights-requests/{gid}/extend", headers=h, json={
        "extended_due_at": _day(51), "reason": "complex"}).status_code == 400
    assert app_client.post(f"/api/privacy/rights-requests/{gid}/extend", headers=h, json={
        "extended_due_at": _day(-11), "reason": "complex"}).status_code == 400
    assert app_client.post(f"/api/privacy/rights-requests/{gid}/extend", headers=h, json={
        "extended_due_at": _day(20), "reason": " "}).status_code == 400
    _ok(app_client.post(f"/api/privacy/rights-requests/{gid}/extend", headers=h, json={
        "extended_due_at": _day(20), "reason": "Many systems to search"}))
    row = _ok(app_client.get(f"/api/privacy/rights-requests/{gid}", headers=h))
    assert row["status"] == "EXTENDED" and row["effective_due"] == _day(20) and not row["overdue"]
    assert row["days_left"] == 20
    _ok(app_client.post(f"/api/privacy/rights-requests/{gid}/extend", headers=h, json={
        "extended_due_at": _day(50), "reason": "Still searching"}))
    assert app_client.patch(f"/api/privacy/rights-requests/{gid}", headers=h,
                            json={"status": "OPEN"}).status_code == 409
    soon = {r["id"] for r in _ok(app_client.get("/api/privacy/rights-requests?due_within=7", headers=h))}
    assert gid not in soon

    # DPDP allows no extension by default
    d = _request(app_client, h, regime="DPDP")
    r = app_client.post(f"/api/privacy/rights-requests/{d['id']}/extend", headers=h, json={
        "extended_due_at": _day(100), "reason": "x"})
    assert r.status_code == 409 and "no extension" in r.text

    # status transitions and the timeline
    _ok(app_client.patch(f"/api/privacy/rights-requests/{d['id']}", headers=h, json={
        "status": "IN_PROGRESS", "identity_verified_at": _day(0), "assignee_person_id": assignee}))
    assert app_client.patch(f"/api/privacy/rights-requests/{d['id']}", headers=h,
                            json={"status": "COMPLETED"}).status_code == 400
    assert app_client.post(f"/api/privacy/rights-requests/{d['id']}/complete", headers=h,
                           json={"outcome": "DONE"}).status_code == 400
    assert app_client.post(f"/api/privacy/rights-requests/{d['id']}/complete", headers=h,
                           json={}).status_code == 422
    assert app_client.post(f"/api/privacy/rights-requests/{d['id']}/complete", headers=h,
                           json={"outcome": "FULFILLED", "completed_at": _day(3)}).status_code == 400
    done = _ok(app_client.post(f"/api/privacy/rights-requests/{d['id']}/complete", headers=h,
                               json={"outcome": "FULFILLED", "outcome_notes": "Sent the export"}))
    assert done["on_time"] is True
    assert app_client.patch(f"/api/privacy/rights-requests/{d['id']}", headers=h,
                            json={"channel": "Phone"}).status_code == 409
    assert app_client.post(f"/api/privacy/rights-requests/{d['id']}/reject", headers=h,
                           json={"reason": "x"}).status_code == 409
    _ok(app_client.post(f"/api/privacy/rights-requests/{d['id']}/notes", headers=h,
                        json={"body": "Requester confirmed receipt"}), 201)
    det = _ok(app_client.get(f"/api/privacy/rights-requests/{d['id']}", headers=h))
    kinds = [e["kind"] for e in det["timeline"]]
    assert kinds == ["CREATED", "STATUS", "ASSIGNED", "VERIFIED", "STATUS", "NOTE"]
    assert det["timeline"][-2]["to_status"] == "COMPLETED" and det["closed_on_time"] is True

    rej = _request(app_client, h, regime="BOTH")
    assert app_client.post(f"/api/privacy/rights-requests/{rej['id']}/reject", headers=h,
                           json={"reason": " "}).status_code == 400
    _ok(app_client.post(f"/api/privacy/rights-requests/{rej['id']}/reject", headers=h,
                        json={"reason": "Identity could not be verified"}))
    closed = {r["id"] for r in _ok(app_client.get("/api/privacy/rights-requests?status=closed", headers=h))}
    assert closed == {d["id"], rej["id"]}
    assert app_client.get("/api/privacy/rights-requests?status=LOST", headers=h).status_code == 400
    # evidence of what was provided
    ev = _evidence(app_client, h)
    _ok(app_client.post(f"/api/privacy/rights-requests/{d['id']}/evidence", headers=h, json={"evidence_id": ev}))
    assert app_client.post(f"/api/privacy/rights-requests/{d['id']}/evidence", headers=h,
                           json={"evidence_id": ev}).status_code == 409
    assert [e["id"] for e in _ok(app_client.get(f"/api/privacy/rights-requests/{d['id']}", headers=h))["evidence"]] == [ev]
    _ok(app_client.delete(f"/api/privacy/rights-requests/{d['id']}/evidence/{ev}", headers=h))
    # deleting evidence elsewhere never 500s on these links
    _ok(app_client.post(f"/api/privacy/rights-requests/{d['id']}/evidence", headers=h, json={"evidence_id": ev}))
    assert app_client.delete(f"/api/evidence/{ev}", headers=h).status_code in (200, 204)

    # the timeline is append-only in the database
    from api.core.database import engine, tenant_scope
    with tenant_scope(o["tid"]), pytest.raises(Exception, match="append-only"):
        with engine.begin() as c:
            c.execute(sqltext("UPDATE rights_request_events SET body='x' WHERE request_id=:r"), {"r": d["id"]})
    # search
    assert {r["id"] for r in _ok(app_client.get("/api/privacy/rights-requests?q=zed", headers=h))} >= {gid}


def test_requester_pii_stays_out_of_logs_webhooks_and_notifications(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    ep = _ok(app_client.post("/api/webhooks", headers=h, json={
        "url": "https://ex.invalid/h", "description": "dsr", "event_types": ["rights_request.overdue"]}), 201)
    assignee = _person(app_client, h, "Ash Assignee")
    rr = _request(app_client, h, received_at=_day(-45), assignee_person_id=assignee,
                  identity_verified_at=_day(-44), identity_verification_note="Passport checked",
                  on_behalf_of="Guardian Mum")
    rid = rr["id"]
    _ok(app_client.patch(f"/api/privacy/rights-requests/{rid}", headers=h, json={
        "requester_name": PII["name"] + " Jr", "requester_phone": PII["phone"]}))
    _ok(app_client.post(f"/api/privacy/rights-requests/{rid}/notes", headers=h, json={"body": "note"}), 201)
    _run_job(tid, _today())
    _ok(app_client.post(f"/api/privacy/rights-requests/{rid}/complete", headers=h, json={"outcome": "FULFILLED"}))
    app_client.get("/api/privacy/rights-requests/report.csv", headers=h)
    _ok(app_client.delete(f"/api/privacy/rights-requests/{rid}", headers=h))

    logs = [r for r in _activity_rows(tid) if r["entity_type"] == "rights_request"]
    assert {"privacy.request_created", "privacy.request_updated", "privacy.request_note_added",
            "privacy.request_completed", "privacy.request_deleted",
            "privacy.report_exported"} <= {r["action"] for r in logs}
    blob = json.dumps([dict(r) for r in logs])
    _no_pii(blob)
    assert "Passport" not in blob and "Guardian" not in blob
    deliveries = _q("SELECT payload FROM webhook_deliveries WHERE endpoint_id=:e", e=ep["id"])
    assert len(deliveries) == 1
    _no_pii(deliveries[0]["payload"])
    assert json.loads(deliveries[0]["payload"])["data"]["reference"] == rr["reference"]
    notes = _q("SELECT title, body FROM notifications WHERE tenant_id=:t", t=tid)
    assert notes
    _no_pii(json.dumps([dict(n) for n in notes]))


# ── reminders job ───────────────────────────────────────────────────────────────────────

def _run_job(tid, today):
    from api.core.database import engine, tenant_scope
    from api.jobs.privacy_deadlines import check_rights_request_deadlines
    with tenant_scope(tid), engine.begin() as conn:
        return check_rights_request_deadlines(conn, tid, today=today)


def _marks(rid):
    return [(r["due_on"], r["threshold_days"]) for r in _q(
        "SELECT due_on, threshold_days FROM rights_request_deadline_marks WHERE request_id=:r "
        "ORDER BY due_on, threshold_days DESC", r=rid)]


def _notes(rid):
    return _q("SELECT user_id, type, title FROM notifications WHERE entity_id=:r "
              "AND type='rights_request_due' ORDER BY created_at, id", r=rid)


def test_job_fires_each_threshold_once(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    ep = _ok(app_client.post("/api/webhooks", headers=h, json={
        "url": "https://ex.invalid/h", "description": "dsr", "event_types": ["rights_request.overdue"]}), 201)
    viewer_h, viewer_uid = _member_with_role(app_client, tid, "Viewer")
    assignee = _person(app_client, h, "Al Assignee", user_id=viewer_uid)
    rr = _request(app_client, h, regime="GDPR", received_at=_day(0), assignee_person_id=assignee)
    rid, due = rr["id"], rr["due_at"]
    base = _today()

    def at(days_left):
        return base + dt.timedelta(days=30 - days_left)

    assert _run_job(tid, at(8)) == 0 and _marks(rid) == []
    assert _run_job(tid, at(7)) == 1
    assert _run_job(tid, at(7)) == 0 and _run_job(tid, at(3)) == 0         # once per threshold
    assert _run_job(tid, at(1)) == 1 and _run_job(tid, at(0)) == 1
    assert _run_job(tid, at(-1)) == 1 and _run_job(tid, at(-9)) == 0
    assert _marks(rid) == [(due, 7), (due, 1), (due, 0), (due, -1)]
    notes = _notes(rid)
    assert sorted(n["title"] for n in notes) == sorted([
        "Rights request due in 7 days: DSR-0001", "Rights request due in 1 day: DSR-0001",
        "Rights request due today: DSR-0001", "Rights request overdue by 1 day: DSR-0001"])
    assert {n["user_id"] for n in notes} == {viewer_uid}                    # the assignee's login
    hooks = _q("SELECT payload FROM webhook_deliveries WHERE endpoint_id=:e", e=ep["id"])
    assert len(hooks) == 1 and json.loads(hooks[0]["payload"])["data"]["days_overdue"] == 1
    assert _q("SELECT count(*) AS n FROM email_deliveries WHERE entity_id=:r", r=rid)[0]["n"] == 0
    r = app_client.get("/api/notifications?unread=true", headers=viewer_h)
    assert len([n for n in r.json() if n["entity_type"] == "rights_request"]) >= 4

    # an extension moves the effective due date and starts a fresh cycle; several thresholds
    # reached at once mark them all and notify once
    new_due = (base + dt.timedelta(days=40)).isoformat()
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE rights_requests SET status='EXTENDED', extended_due_at=:d, "
                          "extension_reason='r' WHERE id=:i"), {"d": new_due, "i": rid})
    late = base + dt.timedelta(days=40)                   # the new due day itself
    assert _run_job(tid, late) == 1
    assert _marks(rid)[-3:] == [(new_due, 7), (new_due, 1), (new_due, 0)]
    assert [n["title"] for n in _notes(rid)].count("Rights request due today: DSR-0001") == 2
    assert len(_notes(rid)) == 5
    # closed requests are left alone
    _ok(app_client.post(f"/api/privacy/rights-requests/{rid}/complete", headers=h, json={"outcome": "WITHDRAWN"}))
    assert _run_job(tid, base + dt.timedelta(days=60)) == 0


def test_job_falls_back_to_the_super_admin_and_mails_only_with_smtp(app_client, monkeypatch):
    from api.core import mailer
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    no_login = _person(app_client, h, "Nolan Nologin")
    a = _request(app_client, h, regime="DPDP", received_at=_day(-89), assignee_person_id=no_login)
    b = _request(app_client, h, regime="GDPR", received_at=_day(-35))
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    assert not mailer.is_configured()
    assert _run_job(tid, _today()) == 2
    assert [n["user_id"] for n in _notes(a["id"]) + _notes(b["id"])] == [o["uid"], o["uid"]]
    assert _marks(b["id"]) == [(b["due_at"], 7), (b["due_at"], 1), (b["due_at"], 0), (b["due_at"], -1)]
    assert _q("SELECT count(*) AS n FROM email_deliveries WHERE tenant_id=:t", t=tid)[0]["n"] == 0

    monkeypatch.setattr("api.core.config.settings.smtp_host", "smtp.invalid")
    c_ = _request(app_client, h, regime="GDPR", received_at=_day(-23), assignee_person_id=no_login)
    _run_job(tid, _today())
    _run_job(tid, _today())
    email = _q("SELECT email FROM people WHERE id=:p", p=no_login)[0]["email"]
    rows = _q("SELECT recipient, template, subject, body FROM email_deliveries WHERE entity_id=:r", r=c_["id"])
    assert [(r["recipient"], r["template"]) for r in rows] == [(email, "rights_request_due")]
    _no_pii(rows[0]["subject"] + rows[0]["body"])
    with _owner().begin() as c:
        c.execute(sqltext("DELETE FROM email_deliveries WHERE tenant_id=:t"), {"t": tid})


def test_scheduled_entry_point_walks_every_tenant(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    from api.jobs import privacy_deadlines
    assert privacy_deadlines.JOBS[0][0] is privacy_deadlines.run
    assert privacy_deadlines.JOBS[0][1]["trigger"] == "cron"
    a, b = _org(app_client), _org(app_client)
    ra = _request(app_client, a["h"], received_at=_day(-30))
    rb = _request(app_client, b["h"], regime="DPDP", received_at=_day(-85))
    privacy_deadlines.run()
    assert _marks(ra["id"]) == [(ra["due_at"], 7), (ra["due_at"], 1), (ra["due_at"], 0)]
    assert _marks(rb["id"]) == [(rb["due_at"], 7)]


# ── work queue, dashboard, summary ──────────────────────────────────────────────────────

def test_work_queue_dashboard_card_and_summary(app_client):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    signer = _person(app_client, h)
    overdue = _request(app_client, h, received_at=_day(-31))
    soon = _request(app_client, h, received_at=_day(-25))
    later = _request(app_client, h, regime="DPDP")
    closed = _request(app_client, h)
    _ok(app_client.post(f"/api/privacy/rights-requests/{closed['id']}/reject", headers=h, json={"reason": "dup"}))
    review = _dpia(app_client, h, title="In review")["id"]
    _ready_for_review(app_client, h, review, signer)
    _ok(app_client.post(f"/api/privacy/dpias/{review}/submit", headers=h))
    approved = _dpia(app_client, h, title="Approved")["id"]
    _ready_for_review(app_client, h, approved, signer)
    _approve(app_client, h, h, approved, signer)
    _ok(app_client.patch(f"/api/privacy/dpias/{approved}", headers=h, json={"next_review_at": _day(300)}))

    from api.core.database import engine, tenant_scope
    with tenant_scope(tid), engine.connect() as c:
        rows = c.execute(sqltext("SELECT kind, entity_type, entity_id, due_on, owner_person_id "
                                 "FROM v_work_queue WHERE tenant_id=:t AND kind IN "
                                 "('rights_request_due','dpia_signoff','dpia_review')"), {"t": tid}).all()
    got = {(r.kind, r.entity_id) for r in rows}
    assert got == {("rights_request_due", overdue["id"]), ("rights_request_due", soon["id"]),
                   ("rights_request_due", later["id"]), ("dpia_signoff", review),
                   ("dpia_review", approved)}
    assert {r.owner_person_id for r in rows if r.kind == "dpia_signoff"} == {signer}

    card = _ok(app_client.get("/api/dashboard", headers=h))["privacy"]
    assert (card["open_requests"], card["overdue_requests"], card["due_7d_requests"],
            card["dpias_awaiting_signoff"]) == (3, 1, 1, 1)
    assert card["requests"][0]["id"] == overdue["id"] and card["requests"][0]["status"] == "overdue"
    assert card["dpia_signoffs"][0]["title"] == "In review"
    _ok(app_client.post("/api/roles", headers=h, json={"name": "Dash only", "permissions": ["dashboard.view"]}), 201)
    dash_only, _ = _member_with_role(app_client, tid, "Dash only")
    assert _ok(app_client.get("/api/dashboard", headers=dash_only))["privacy"] is None

    s = _ok(app_client.get("/api/privacy/summary", headers=h))
    assert s["requests_total"] == {"open": 3, "overdue": 1, "due_7d": 1}
    assert s["requests"]["DPDP"]["open"] == 1 and s["dpias"]["IN_REVIEW"] == 1 and s["dpias"]["APPROVED"] == 1


# ── exports ─────────────────────────────────────────────────────────────────────────────

def _csv(resp):
    assert resp.status_code == 200, resp.text
    assert resp.content.startswith(b"\xef\xbb\xbf")
    return list(csv.DictReader(io.StringIO(resp.content.decode("utf-8-sig"))))


def test_ropa_and_rights_request_exports(app_client):
    from api.routers.privacy import ROPA_COLUMNS, RR_COLUMNS
    o = _org(app_client)
    h = o["h"]
    item = _data_item(app_client, h, "Payslips")
    vendor = _vendor(app_client, h, "Payroll Co")
    _activity(app_client, h, name="Payroll", regime="DPDP", data_item_ids=[item],
              third_parties=[{"third_party_id": vendor, "role": "PROCESSOR"}], purpose="=cmd()")
    _activity(app_client, h, name="Marketing", regime="GDPR")
    r = app_client.get("/api/privacy/processing-activities/report.csv", headers=h)
    rows = _csv(r)
    assert list(rows[0].keys()) == ROPA_COLUMNS and len(rows) == 2
    pay = next(x for x in rows if x["name"] == "Payroll")
    assert pay["our_role"] == "Data Fiduciary" and pay["data_items"] == "Payslips"
    assert pay["vendors"] == "Payroll Co (processor)" and pay["purpose"] == "'=cmd()"   # CSV injection
    assert len(_csv(app_client.get("/api/privacy/processing-activities/report.csv?regime=GDPR", headers=h))) == 1
    pdf = app_client.get("/api/privacy/processing-activities/report.pdf", headers=h)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")

    a = _request(app_client, h, regime="GDPR", received_at=_day(-20))
    _request(app_client, h, regime="DPDP", received_at=_day(-5))
    _request(app_client, h, regime="GDPR", received_at=_day(-40))                    # overdue
    _ok(app_client.post(f"/api/privacy/rights-requests/{a['id']}/complete", headers=h, json={"outcome": "FULFILLED"}))
    r = app_client.get("/api/privacy/rights-requests/report.csv", headers=h)
    rows = _csv(r)
    assert list(rows[0].keys()) == RR_COLUMNS and len(rows) == 3
    _no_pii(r.content.decode("utf-8-sig"))
    done = next(x for x in rows if x["reference"] == a["reference"])
    assert done["on_time"] == "yes" and done["days_to_close"] == "20"
    assert [x["on_time"] for x in rows if x["status"] == "OPEN"].count("overdue") == 1
    assert len(_csv(app_client.get("/api/privacy/rights-requests/report.csv?regime=DPDP", headers=h))) == 1
    ranged = _csv(app_client.get(f"/api/privacy/rights-requests/report.csv?from={_day(-25)}&to={_day(-10)}", headers=h))
    assert [x["reference"] for x in ranged] == [a["reference"]]
    assert app_client.get("/api/privacy/rights-requests/report.csv?from=yesterday", headers=h).status_code == 400
    pdf = app_client.get("/api/privacy/rights-requests/report.pdf?regime=GDPR", headers=h)
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    from api.domain.privacy import sla_stats
    stats = sla_stats(_ok(app_client.get("/api/privacy/rights-requests", headers=h)))
    assert (stats["total"], stats["closed"], stats["closed_on_time"], stats["on_time_pct"],
            stats["overdue"], stats["median_days_to_close"]) == (3, 1, 1, 100.0, 1, 20)
    exported = [r for r in _activity_rows(o["tid"]) if r["action"] == "privacy.report_exported"]
    assert len(exported) == 7


def test_deadline_math_pure():
    from api.domain import privacy as pv
    pols = {r: dict(p) for r, p in pv.DEFAULT_POLICIES.items()}
    assert pv.effective_policy("GDPR", pols)["due_days"] == 30
    assert pv.effective_policy("DPDP", pols) == {"due_days": 90, "max_extension_days": 0, "reminder_days_before": 7}
    assert pv.effective_policy("BOTH", pols) == {"due_days": 30, "max_extension_days": 60, "reminder_days_before": 7}
    pols["DPDP"].update(due_days=20, max_extension_days=0, reminder_days_before=10)
    assert pv.effective_policy("BOTH", pols) == {"due_days": 20, "max_extension_days": 0, "reminder_days_before": 10}
    assert pv.due_date("2026-01-31", 30) == "2026-03-02"
    assert pv.thresholds(7) == [7, 1, 0, -1] and pv.thresholds(1) == [1, 0, -1] and pv.thresholds(0) == [1, 0, -1]
    assert pv.crossed(8, 7) == [] and pv.crossed(7, 7) == [7] and pv.crossed(0, 7) == [7, 1, 0]
    assert pv.crossed(-1, 7) == [7, 1, 0, -1]
    with pytest.raises(ValueError):
        pv.effective_policy("CCPA", pols)
