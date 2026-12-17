"""#31 — training and security awareness: catalogue, course PDF, assigning, completion rules
(assignee / manager / editor, nobody else), recurrence, waivers, the overdue pass, reminder mail
behind the SMTP switch, webhooks, RBAC and API-token scopes, tenant isolation (API and RLS),
`v_work_queue` rows on the dashboard, reports, and the hand migration."""

import datetime as dt
import json
import socket
import socketserver
import threading
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from api.core import mailer
from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "31-training.sql"
PDF = b"%PDF-1.4\n% training course\n"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _day(offset: int) -> str:
    return (dt.date.today() + dt.timedelta(days=offset)).isoformat()


def _q(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).mappings().all()


# ── a small organisation with every relationship the rules care about ───────────────────

def _person(client, h, name, **extra):
    body = {"full_name": name, "email": f"{name.lower().replace(' ', '.')}-{uuid.uuid4().hex[:6]}@example.com"}
    body.update(extra)
    r = client.post("/api/people", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _link(person_id, user_id):
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE people SET user_id=:u WHERE id=:p"), {"u": user_id, "p": person_id})


def _custom_role(client, oh, name, perms):
    r = client.post("/api/roles", headers=oh, json={"name": name, "permissions": perms})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _world(client):
    """Owner (Super Admin), Admin, Editor and Viewer logins; Morgan manages Riley; Riley and
    Morgan log in as Viewers; Nadia has a custom role with no training permission and is linked
    to a person; Pat has no login; Ivan is inactive."""
    org, _email = _signup(client)
    tid = org["tenant_id"]
    oh = {"Authorization": f"Bearer {org['access_token']}"}
    w = {"tid": tid, "owner": oh}
    w["admin"], _ = _member_with_role(client, tid, "Admin")
    w["editor"], editor_uid = _member_with_role(client, tid, "Editor")
    w["viewer"], _ = _member_with_role(client, tid, "Viewer")
    w["manager_h"], mgr_uid = _member_with_role(client, tid, "Viewer")
    w["riley_h"], riley_uid = _member_with_role(client, tid, "Viewer")
    w["other_h"], other_uid = _member_with_role(client, tid, "Viewer")
    _custom_role(client, oh, "Dashboard only", ["dashboard.view"])
    w["nadia_h"], nadia_uid = _member_with_role(client, tid, "Dashboard only")

    w["morgan"] = _person(client, oh, "Morgan Manager", department="Ops")
    w["riley"] = _person(client, oh, "Riley Report", department="Ops", manager_id=w["morgan"])
    w["oscar"] = _person(client, oh, "Oscar Other", department="Finance")
    w["nadia"] = _person(client, oh, "Nadia Noperm", department="Finance")
    w["pat"] = _person(client, oh, "Pat Nologin", department="Ops", manager_id=w["morgan"])
    w["ed"] = _person(client, oh, "Eddie Editor", department="Compliance")
    w["ivan"] = _person(client, oh, "Ivan Inactive", department="Ops")
    r = client.patch(f"/api/people/{w['ivan']}", headers=oh, json={"state": "INACTIVE"})
    assert r.status_code == 200, r.text
    _link(w["morgan"], mgr_uid)
    _link(w["riley"], riley_uid)
    _link(w["oscar"], other_uid)
    _link(w["nadia"], nadia_uid)
    _link(w["ed"], editor_uid)
    return w


def _training(client, h, **over):
    body = {"title": f"Security awareness {uuid.uuid4().hex[:6]}", "description": "Annual course",
            "cadence_months": None, "content_url": "https://learn.example.invalid/sa"}
    body.update(over)
    r = client.post("/api/trainings", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _assign(client, h, training_id, due, **mode):
    r = client.post(f"/api/trainings/{training_id}/assign", headers=h, json={"due_at": due, **mode})
    assert r.status_code == 201, r.text
    return r.json()


def _one(client, h, training_id, person_id, due):
    out = _assign(client, h, training_id, due, person_ids=[person_id])
    assert out["created"] == 1, out
    return out["assignment_ids"][0]


def _complete(client, h, aid, **form):
    files = None
    if "file" in form:
        files = {"file": form.pop("file")}
    return client.post(f"/api/training-assignments/{aid}/complete", headers=h, data=form, files=files)


def _assignment(aid):
    return _q("SELECT * FROM training_assignments WHERE id=:i", i=aid)[0]


# ── catalogue ───────────────────────────────────────────────────────────────────────────

def test_system_roles_carry_the_training_module(app_client):
    from api.core.permissions import SYSTEM_ROLES
    perms = {name: {a for m, a in spec["permissions"]() if m == "training"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}


def test_create_list_detail_and_patch(app_client):
    w = _world(app_client)
    h = w["editor"]
    tid_ = _training(app_client, h, title="Phishing refresher", cadence_months=6,
                     owner_person_id=w["morgan"])
    rows = app_client.get("/api/trainings", headers=w["viewer"]).json()
    row = next(r for r in rows if r["id"] == tid_)
    assert row["cadence_months"] == 6 and row["status"] == "ACTIVE"
    assert row["owner_name"] == "Morgan Manager" and row["has_pdf"] is False
    assert row["counts"] == {"assigned": 0, "overdue": 0, "completed": 0, "waived": 0, "open": 0,
                             "people_done": 0, "people_owed": 0}
    d = app_client.get(f"/api/trainings/{tid_}", headers=w["viewer"]).json()
    assert d["content_url"] == "https://learn.example.invalid/sa"

    assert app_client.patch(f"/api/trainings/{tid_}", headers=h,
                            json={"title": "Phishing 2026", "content_url": None}).status_code == 200
    d = app_client.get(f"/api/trainings/{tid_}", headers=h).json()
    assert d["title"] == "Phishing 2026" and d["content_url"] is None

    for bad in ({"content_url": "javascript:alert(1)"}, {"title": "  "}, {"cadence_months": 0},
                {"owner_person_id": str(uuid.uuid4())}):
        r = app_client.patch(f"/api/trainings/{tid_}", headers=h, json=bad)
        assert r.status_code in (400, 422), (bad, r.text)
    r = app_client.post("/api/trainings", headers=h, json={"title": "x", "content_url": "ftp://x"})
    assert r.status_code == 400
    r = app_client.post("/api/trainings", headers=h, json={"title": "x", "is_quiz": True})
    assert r.status_code == 422                                   # StrictModel
    assert "training.created" in {a["action"] for a in _q(
        "SELECT action FROM activity_log WHERE entity_id=:e", e=tid_)}


def test_retire_blocks_assigning_until_reactivated(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    assert app_client.post(f"/api/trainings/{tid_}/retire", headers=w["editor"]).status_code == 200
    r = app_client.post(f"/api/trainings/{tid_}/assign", headers=w["editor"],
                        json={"due_at": _day(10), "person_ids": [w["riley"]]})
    assert r.status_code == 409
    assert app_client.post(f"/api/trainings/{tid_}/reactivate", headers=w["editor"]).status_code == 200
    _one(app_client, w["editor"], tid_, w["riley"], _day(10))


def test_delete_only_a_training_nobody_was_assigned(app_client):
    w = _world(app_client)
    unused = _training(app_client, w["admin"])
    used = _training(app_client, w["admin"])
    _one(app_client, w["admin"], used, w["riley"], _day(5))
    assert app_client.delete(f"/api/trainings/{unused}", headers=w["editor"]).status_code == 403
    assert app_client.delete(f"/api/trainings/{unused}", headers=w["admin"]).status_code == 204
    r = app_client.delete(f"/api/trainings/{used}", headers=w["admin"])
    assert r.status_code == 409 and "retire" in r.json()["detail"]


def test_course_pdf_is_sniffed_and_readable_by_assignees_only(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    r = app_client.post(f"/api/trainings/{tid_}/content", headers=w["editor"],
                        files={"file": ("course.pdf", b"<html>not a pdf</html>", "application/pdf")})
    assert r.status_code == 400
    r = app_client.post(f"/api/trainings/{tid_}/content", headers=w["editor"],
                        files={"file": ("course.pdf", PDF, "text/plain")})
    assert r.status_code == 200, r.text
    first_file = r.json()["file_id"]
    assert _q("SELECT mime_type FROM files WHERE id=:i", i=first_file)[0]["mime_type"] == "application/pdf"
    d = app_client.get(f"/api/trainings/{tid_}", headers=w["viewer"]).json()
    assert d["has_pdf"] and d["content_file_name"] == "course.pdf"

    url = f"/api/trainings/{tid_}/content"
    assert app_client.get(url, headers=w["viewer"]).content == PDF         # training.view
    assert app_client.get(url, headers=w["nadia_h"]).status_code == 403    # no relation yet
    _one(app_client, w["editor"], tid_, w["nadia"], _day(7))
    got = app_client.get(url, headers=w["nadia_h"])                        # now she owes it
    assert got.status_code == 200 and got.headers["content-type"] == "application/pdf"

    # replacing drops the old file row; the viewer may not upload or remove
    assert app_client.post(url, headers=w["viewer"], files={"file": ("x.pdf", PDF, "application/pdf")}
                           ).status_code == 403
    r = app_client.post(url, headers=w["editor"], files={"file": ("v2.pdf", PDF + b"2", "application/pdf")})
    assert r.status_code == 200
    assert _q("SELECT id FROM files WHERE id=:i", i=first_file) == []
    assert app_client.delete(url, headers=w["editor"]).status_code == 200
    assert app_client.get(url, headers=w["viewer"]).status_code == 404


# ── assigning ───────────────────────────────────────────────────────────────────────────

def test_assign_selected_people_skips_open_and_inactive(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    out = _assign(app_client, w["editor"], tid_, _day(14), person_ids=[w["riley"], w["pat"], w["ivan"]])
    assert out["created"] == 2
    assert {s["reason"] for s in out["skipped"]} == {"inactive"}
    again = _assign(app_client, w["editor"], tid_, _day(30), person_ids=[w["riley"]])
    assert again["created"] == 0 and again["skipped"][0]["reason"] == "already has an open assignment"
    a = _assignment(out["assignment_ids"][0])
    assert a["status"] == "ASSIGNED" and a["due_at"] == _day(14) and a["assigned_by_user_id"]


def test_assign_by_department_and_to_everyone_active(app_client):
    w = _world(app_client)
    t1 = _training(app_client, w["editor"])
    out = _assign(app_client, w["editor"], t1, _day(14), department="Ops")
    names = {r["full_name"] for r in app_client.get(
        f"/api/training-assignments?training_id={t1}", headers=w["viewer"]).json()}
    assert names == {"Morgan Manager", "Riley Report", "Pat Nologin"}       # Ivan is inactive
    assert out["created"] == 3 and len(out["skipped"]) == 1

    t2 = _training(app_client, w["editor"])
    out = _assign(app_client, w["editor"], t2, _day(14), all_active=True)
    assert out["created"] == 7          # the owner's own person row + 7 people, minus Ivan


def test_assign_needs_exactly_one_mode_a_due_date_and_own_people(app_client):
    w = _world(app_client)
    other = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    url = f"/api/trainings/{tid_}/assign"
    for body in ({"due_at": _day(3)},
                 {"due_at": _day(3), "all_active": True, "department": "Ops"},
                 {"person_ids": [w["riley"]]},
                 {"due_at": _day(3), "person_ids": [other["riley"]]},
                 {"due_at": _day(3), "person_ids": [str(uuid.uuid4())]}):
        assert app_client.post(url, headers=w["editor"], json=body).status_code == 400, body
    assert app_client.post(url, headers=w["viewer"],
                           json={"due_at": _day(3), "all_active": True}).status_code == 403


# ── completion: who may, and what it records ────────────────────────────────────────────

def test_assignee_completes_their_own_with_a_note(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    aid = _one(app_client, w["editor"], tid_, w["riley"], _day(10))
    r = _complete(app_client, w["riley_h"], aid, note="Watched the full module")
    assert r.status_code == 200, r.text
    a = _assignment(aid)
    assert a["status"] == "COMPLETED" and a["completed_at"] == _day(0)
    assert a["completion_note"] == "Watched the full module" and a["completed_by_user_id"]
    assert a["evidence_id"] is None
    detail = json.loads(_q("SELECT detail FROM activity_log WHERE entity_id=:e AND "
                           "action='training_assignment.completed'", e=aid)[0]["detail"])
    assert detail["as"] == "self"


def test_manager_completes_a_direct_report_and_a_person_without_login(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    a1 = _one(app_client, w["editor"], tid_, w["riley"], _day(10))
    a2 = _one(app_client, w["editor"], tid_, w["pat"], _day(10))
    assert _complete(app_client, w["manager_h"], a1, completed_on=_day(-2)).status_code == 200
    assert _complete(app_client, w["manager_h"], a2).status_code == 200
    assert _assignment(a1)["completed_at"] == _day(-2)
    # Riley is not Pat's manager: a colleague cannot complete for a colleague
    a3 = _one(app_client, w["editor"], _training(app_client, w["editor"]), w["pat"], _day(10))
    assert _complete(app_client, w["riley_h"], a3).status_code == 403


def test_editor_completes_anyone_and_an_upload_becomes_evidence(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"], title="Secure coding")
    aid = _one(app_client, w["editor"], tid_, w["oscar"], _day(10))
    r = _complete(app_client, w["editor"], aid, note="certificate attached",
                  file=("certificate.pdf", b"%PDF-1.4 cert", "application/pdf"))
    assert r.status_code == 200, r.text
    ev_id = r.json()["evidence_id"]
    ev = _q("SELECT title, evidence_type, medium, state, issued_at FROM evidence WHERE id=:i", i=ev_id)[0]
    assert ev == {"title": "Secure coding · Oscar Other", "evidence_type": "Certificate",
                  "medium": "FILE", "state": "FULFILLED", "issued_at": _day(0)}
    assert _assignment(aid)["evidence_id"] == ev_id
    # the assignee can read it back through the assignment, a stranger cannot
    url = f"/api/training-assignments/{aid}/evidence"
    assert app_client.get(url, headers=w["other_h"]).content == b"%PDF-1.4 cert"
    assert app_client.get(url, headers=w["nadia_h"]).status_code == 403
    assert app_client.get(url, headers=w["viewer"]).status_code == 200      # training.view


def test_nobody_else_can_complete(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    aid = _one(app_client, w["editor"], tid_, w["riley"], _day(10))
    for h in (w["other_h"], w["viewer"], w["nadia_h"]):
        r = _complete(app_client, h, aid)
        assert r.status_code == 403 and "assignee, their manager" in r.json()["detail"]
    assert _assignment(aid)["status"] == "ASSIGNED"


def test_completion_date_rules(app_client):
    w = _world(app_client)
    aid = _one(app_client, w["editor"], _training(app_client, w["editor"]), w["riley"], _day(10))
    assert _complete(app_client, w["riley_h"], aid, completed_on=_day(1)).status_code == 400
    assert _complete(app_client, w["riley_h"], aid, completed_on="yesterday").status_code == 400
    assert _assignment(aid)["status"] == "ASSIGNED"


def test_existing_evidence_needs_evidence_view_and_the_same_tenant(app_client):
    w = _world(app_client)
    other = _world(app_client)
    tid_ = _training(app_client, w["editor"])

    def ev(h):
        r = app_client.post("/api/evidence", headers=h, data={"title": "cert", "evidence_type": "Certificate"},
                            files={"file": ("c.pdf", b"%PDF-1.4 c", "application/pdf")})
        assert r.status_code == 201, r.text
        return r.json()["id"]

    mine, theirs = ev(w["owner"]), ev(other["owner"])
    a1 = _one(app_client, w["editor"], tid_, w["nadia"], _day(10))
    r = _complete(app_client, w["nadia_h"], a1, evidence_id=mine)     # no evidence.view
    assert r.status_code == 403 and "upload a file instead" in r.json()["detail"]
    r = _complete(app_client, w["editor"], a1, evidence_id=theirs)
    assert r.status_code == 400
    r = _complete(app_client, w["editor"], a1, evidence_id=mine,
                  file=("c.pdf", b"%PDF-1.4", "application/pdf"))
    assert r.status_code == 400                                       # not both
    assert _complete(app_client, w["editor"], a1, evidence_id=mine).status_code == 200
    assert _assignment(a1)["evidence_id"] == mine


def test_done_or_waived_assignments_cannot_be_completed_again(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    a1 = _one(app_client, w["editor"], tid_, w["riley"], _day(10))
    assert _complete(app_client, w["riley_h"], a1).status_code == 200
    assert _complete(app_client, w["riley_h"], a1).status_code == 409
    a2 = _one(app_client, w["editor"], tid_, w["pat"], _day(10))
    assert app_client.post(f"/api/training-assignments/{a2}/waive", headers=w["editor"],
                           json={"note": "On leave"}).status_code == 200
    assert _complete(app_client, w["manager_h"], a2).status_code == 409


def test_waive_needs_edit_and_a_reason(app_client):
    w = _world(app_client)
    aid = _one(app_client, w["editor"], _training(app_client, w["editor"]), w["riley"], _day(10))
    url = f"/api/training-assignments/{aid}/waive"
    assert app_client.post(url, headers=w["manager_h"], json={"note": "x"}).status_code == 403
    assert app_client.post(url, headers=w["riley_h"], json={"note": "x"}).status_code == 403
    assert app_client.post(url, headers=w["editor"], json={"note": "  "}).status_code == 400
    assert app_client.post(url, headers=w["editor"], json={"note": "On sabbatical"}).status_code == 200
    a = _assignment(aid)
    assert a["status"] == "WAIVED" and a["waive_note"] == "On sabbatical"
    assert app_client.post(url, headers=w["editor"], json={"note": "again"}).status_code == 409


# ── recurrence ──────────────────────────────────────────────────────────────────────────

def test_recurrence_counts_from_the_due_date_not_the_completion_date(app_client):
    from api.core.util import add_months
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"], cadence_months=6)
    due = _day(30)
    aid = _one(app_client, w["editor"], tid_, w["riley"], due)
    r = _complete(app_client, w["riley_h"], aid)                     # a month early
    assert r.status_code == 200
    assert r.json()["next_due_at"] == add_months(due, 6)
    nxt = _assignment(r.json()["next_assignment_id"])
    assert nxt["status"] == "ASSIGNED" and nxt["due_at"] == add_months(due, 6)
    assert nxt["person_id"] == w["riley"]


def test_open_next_is_idempotent_and_respects_retired_and_inactive(app_client):
    from api.core.database import engine, tenant_scope
    from api.domain import training as rules
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"], cadence_months=12)
    due = _day(20)
    _one(app_client, w["editor"], tid_, w["riley"], due)
    with tenant_scope(w["tid"]), engine.begin() as c:
        assert rules.open_next(c, tenant_id=w["tid"], training_id=tid_, person_id=w["riley"],
                               due_at=due, assigned_by_user_id=None) is None   # cycle exists
        assert rules.open_next(c, tenant_id=w["tid"], training_id=tid_, person_id=w["ivan"],
                               due_at=due, assigned_by_user_id=None) is None   # inactive
    app_client.post(f"/api/trainings/{tid_}/retire", headers=w["editor"])
    aid = _q("SELECT id FROM training_assignments WHERE training_id=:t", t=tid_)[0]["id"]
    r = _complete(app_client, w["riley_h"], aid)
    assert r.status_code == 200 and r.json()["next_assignment_id"] is None


def test_one_off_training_opens_nothing_next(app_client):
    w = _world(app_client)
    aid = _one(app_client, w["editor"], _training(app_client, w["editor"]), w["riley"], _day(5))
    r = _complete(app_client, w["riley_h"], aid)
    assert r.json()["next_assignment_id"] is None


# ── overdue pass, notifications, webhooks ───────────────────────────────────────────────

def _run_overdue(tid):
    from api.core.database import engine, tenant_scope
    from api.domain import training as rules
    with tenant_scope(tid), engine.begin() as c:
        return rules.mark_overdue(c, tid)


def test_overdue_pass_flips_notifies_assignee_and_owner_and_emits(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    w = _world(app_client)
    ep = app_client.post("/api/webhooks", headers=w["owner"], json={
        "url": "https://hooks.example.invalid/t", "description": "t",
        "event_types": ["training.overdue", "training.completed"]})
    assert ep.status_code == 201, ep.text
    live = _training(app_client, w["editor"], title="Live course", owner_person_id=w["morgan"])
    retired = _training(app_client, w["editor"], title="Old course")
    late = _one(app_client, w["editor"], live, w["riley"], _day(-1))
    fine = _one(app_client, w["editor"], live, w["pat"], _day(3))
    old = _one(app_client, w["editor"], retired, w["riley"], _day(-5))
    app_client.post(f"/api/trainings/{retired}/retire", headers=w["editor"])

    assert _run_overdue(w["tid"]) == 1
    assert _assignment(late)["status"] == "OVERDUE"
    assert _assignment(fine)["status"] == "ASSIGNED" and _assignment(old)["status"] == "ASSIGNED"
    notes = _q("SELECT n.title, p.full_name FROM notifications n JOIN people p ON p.user_id = n.user_id "
               "AND p.tenant_id = n.tenant_id WHERE n.entity_id=:e ORDER BY p.full_name", e=late)
    assert [(n["full_name"], n["title"]) for n in notes] == [
        ("Morgan Manager", "Training overdue: Riley Report · Live course"),
        ("Riley Report", "Training overdue: Live course")]
    events = _q("SELECT event_type FROM webhook_deliveries WHERE endpoint_id=:e", e=ep.json()["id"])
    assert [e["event_type"] for e in events] == ["training.overdue"]
    assert _run_overdue(w["tid"]) == 0                                # nothing flips twice

    # the assignee still sees it in their list and can complete it late
    mine = app_client.get("/api/training/me", headers=w["riley_h"]).json()["mine"]
    assert next(m for m in mine if m["id"] == late)["can_complete"] is True
    assert _complete(app_client, w["riley_h"], late).status_code == 200
    events = _q("SELECT event_type, payload FROM webhook_deliveries WHERE endpoint_id=:e "
                "ORDER BY created_at", e=ep.json()["id"])
    assert [e["event_type"] for e in events] == ["training.overdue", "training.completed"]
    assert json.loads(events[1]["payload"])["data"]["assignment_id"] == late


# ── email behind the switch ─────────────────────────────────────────────────────────────

def _deliveries(tid):
    return _q("SELECT template, recipient, subject FROM email_deliveries WHERE tenant_id=:t "
              "ORDER BY template, recipient", t=tid)


def test_mail_off_queues_nothing(app_client, monkeypatch):
    from api.core.database import engine, tenant_scope
    from api.domain import training as rules
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    mailer.set_adapter(None)
    assert not mailer.is_configured()
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"], cadence_months=3)
    _assign(app_client, w["editor"], tid_, _day(2), all_active=True)
    _assign(app_client, w["editor"], _training(app_client, w["editor"]), _day(-2), all_active=True)
    with tenant_scope(w["tid"]), engine.begin() as c:
        assert rules.queue_due_soon(c, w["tid"]) == 7
        assert rules.mark_overdue(c, w["tid"]) == 7
    aid = _q("SELECT id FROM training_assignments WHERE training_id=:t AND person_id=:p",
             t=tid_, p=w["riley"])[0]["id"]
    assert _complete(app_client, w["riley_h"], aid).status_code == 200   # opens next cycle
    assert _deliveries(w["tid"]) == []


@pytest.fixture
def recorder(monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    rec = mailer.RecordingAdapter()
    mailer.set_adapter(rec)
    yield rec
    mailer.set_adapter(None)


def test_mail_on_queues_the_right_templates_once_each(app_client, recorder):
    from api.core.database import engine, tenant_scope
    from api.domain import email_outbox
    from api.domain import training as rules
    w = _world(app_client)
    riley_login = _q("SELECT u.email FROM users u JOIN people p ON p.user_id=u.id WHERE p.id=:p",
                     p=w["riley"])[0]["email"]
    pat_email = _q("SELECT email FROM people WHERE id=:p", p=w["pat"])[0]["email"]
    soon = _training(app_client, w["editor"], title="Due soon course")
    late = _training(app_client, w["editor"], title="Late course")
    _assign(app_client, w["editor"], soon, _day(2), person_ids=[w["riley"], w["pat"]])
    _assign(app_client, w["editor"], late, _day(-1), person_ids=[w["pat"]])
    for _ in range(2):                                                # dedupe across passes
        with tenant_scope(w["tid"]), engine.begin() as c:
            rules.queue_due_soon(c, w["tid"])
            rules.mark_overdue(c, w["tid"])
    got = {(d["template"], d["recipient"], d["subject"]) for d in _deliveries(w["tid"])}
    assert got == {
        ("training_assigned", riley_login, "Training assigned: Due soon course"),
        ("training_assigned", pat_email, "Training assigned: Due soon course"),
        ("training_assigned", pat_email, "Training assigned: Late course"),
        ("training_due_soon", riley_login, f"Training due {_day(2)}: Due soon course"),
        ("training_due_soon", pat_email, f"Training due {_day(2)}: Due soon course"),
        ("training_overdue", pat_email, "Training overdue: Late course"),
    }
    assert len(_deliveries(w["tid"])) == 6
    with tenant_scope(w["tid"]):
        email_outbox.dispatch_pending()
    sent = [m for m in recorder.sent if m.to in (riley_login, pat_email)]
    assert len(sent) == 6 and all("/training?tab=mine" in m.body for m in sent)


class _SinkHandler(socketserver.StreamRequestHandler):
    """Just enough SMTP to accept a message on 127.0.0.1. Never relays anywhere."""

    def handle(self):
        self.wfile.write(b"220 sink ready\r\n")
        data_mode, lines = False, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if data_mode:
                if line in (b".\r\n", b".\n"):
                    self.server.messages.append(b"".join(lines).decode("utf-8", "replace"))
                    data_mode, lines = False, []
                    self.wfile.write(b"250 queued\r\n")
                else:
                    lines.append(line)
                continue
            cmd = line[:4].upper()
            if cmd == b"EHLO":
                self.wfile.write(b"250 sink\r\n")
            elif cmd == b"DATA":
                data_mode = True
                self.wfile.write(b"354 go\r\n")
            elif cmd == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


def test_mail_on_reaches_a_local_smtp_sink(app_client, monkeypatch):
    """The real SMTP adapter, pointed at a sink on 127.0.0.1 that this test owns."""
    from api.core.database import tenant_scope
    from api.domain import email_outbox
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _SinkHandler)
    srv.messages = []
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        mailer.set_adapter(None)
        monkeypatch.setattr("api.core.config.settings.smtp_host", "127.0.0.1")
        monkeypatch.setattr("api.core.config.settings.smtp_port", srv.server_address[1])
        monkeypatch.setattr("api.core.config.settings.smtp_starttls", False)
        monkeypatch.setattr("api.core.config.settings.smtp_username", "")
        w = _world(app_client)
        _one(app_client, w["editor"], _training(app_client, w["editor"], title="Sink course"),
             w["pat"], _day(9))
        with tenant_scope(w["tid"]):
            email_outbox.dispatch_pending()
        assert any("Subject: Training assigned: Sink course" in m for m in srv.messages)
        assert _q("SELECT status FROM email_deliveries WHERE tenant_id=:t", t=w["tid"]) == [
            {"status": "sent"}]
    finally:
        srv.shutdown()
        srv.server_close()


# ── RBAC, tokens, "my training" ─────────────────────────────────────────────────────────

def test_viewer_reads_everything_but_changes_nothing(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    aid = _one(app_client, w["editor"], tid_, w["riley"], _day(5))
    v = w["viewer"]
    for path in ("/api/trainings", f"/api/trainings/{tid_}", "/api/training/summary",
                 "/api/training-assignments", f"/api/people/{w['riley']}/trainings",
                 "/api/training/report.csv"):
        assert app_client.get(path, headers=v).status_code == 200, path
    for method, path, kw in [
        ("post", "/api/trainings", {"json": {"title": "x"}}),
        ("patch", f"/api/trainings/{tid_}", {"json": {"title": "x"}}),
        ("post", f"/api/trainings/{tid_}/retire", {}),
        ("delete", f"/api/trainings/{tid_}", {}),
        ("post", f"/api/trainings/{tid_}/assign", {"json": {"due_at": _day(1), "all_active": True}}),
        ("post", f"/api/training-assignments/{aid}/waive", {"json": {"note": "x"}}),
    ]:
        assert getattr(app_client, method)(path, headers=v, **kw).status_code == 403, path
    row = app_client.get("/api/training-assignments", headers=v).json()[0]
    assert row["can_complete"] is False and row["can_waive"] is False
    row = app_client.get("/api/training-assignments", headers=w["editor"]).json()[0]
    assert row["can_complete"] is True and row["can_waive"] is True


def test_role_without_the_module_sees_only_my_training(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    aid = _one(app_client, w["editor"], tid_, w["nadia"], _day(5))
    n = w["nadia_h"]
    for path in ("/api/trainings", "/api/training-assignments", "/api/training/summary",
                 f"/api/trainings/{tid_}", "/api/training/report.pdf"):
        assert app_client.get(path, headers=n).status_code == 403, path
    me = app_client.get("/api/training/me", headers=n).json()
    assert me["person"]["id"] == w["nadia"] and [m["id"] for m in me["mine"]] == [aid]
    assert me["mine"][0]["can_complete"] and not me["mine"][0]["can_waive"]
    assert me["team"] == []
    assert app_client.get("/api/dashboard", headers=n).json()["queues"]["training_due"] == []
    assert _complete(app_client, n, aid).status_code == 200


def test_my_training_lists_mine_and_my_direct_reports(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"])
    out = _assign(app_client, w["editor"], tid_, _day(5), person_ids=[w["riley"], w["pat"], w["morgan"]])
    assert out["created"] == 3
    me = app_client.get("/api/training/me", headers=w["manager_h"]).json()
    assert [m["full_name"] for m in me["mine"]] == ["Morgan Manager"]
    assert sorted(m["full_name"] for m in me["team"]) == ["Pat Nologin", "Riley Report"]
    assert all(m["relation"] == "manager" and m["can_complete"] for m in me["team"])
    # signup links the owner to a person row of their own; nothing is assigned to it
    owner_me = app_client.get("/api/training/me", headers=w["owner"]).json()
    assert owner_me["person"]["full_name"] == "Owner" and owner_me["mine"] == owner_me["team"] == []
    # an API token has no person at all
    r = app_client.post("/api/api-tokens", headers=w["owner"],
                        json={"name": "r", "permissions": ["training.view"]})
    assert app_client.get("/api/training/me",
                          headers={"Authorization": f"Bearer {r.json()['token']}"}).status_code in (401, 403)


def test_person_page_history(app_client):
    w = _world(app_client)
    t1, t2 = _training(app_client, w["editor"]), _training(app_client, w["editor"])
    a1 = _one(app_client, w["editor"], t1, w["riley"], _day(5))
    _one(app_client, w["editor"], t2, w["riley"], _day(9))
    _complete(app_client, w["riley_h"], a1)
    rows = app_client.get(f"/api/people/{w['riley']}/trainings", headers=w["viewer"]).json()
    assert [r["status"] for r in rows] == ["ASSIGNED", "COMPLETED"]
    assert app_client.get(f"/api/people/{uuid.uuid4()}/trainings", headers=w["viewer"]).status_code == 404


def test_api_token_scopes(app_client):
    w = _world(app_client)
    oh = w["owner"]
    tid_ = _training(app_client, oh)
    aid = _one(app_client, oh, tid_, w["riley"], _day(5))
    me = app_client.get("/api/auth/me", headers=w["riley_h"]).json()

    def tok(perms, actor=None):
        body = {"name": "lms", "permissions": perms}
        if actor:
            body["actor_user_id"] = actor
        r = app_client.post("/api/api-tokens", headers=oh, json=body)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = tok(["training.view"])
    assert app_client.get("/api/training-assignments", headers=reader).status_code == 200
    assert app_client.get("/api/trainings", headers=tok(["risks.view"])).status_code == 403
    # a token never counts as the assignee, even when its actor is the assignee's login
    as_riley = tok(["training.view"], me["user_id"])
    assert _complete(app_client, as_riley, aid).status_code == 403
    owner_uid = app_client.get("/api/auth/me", headers=oh).json()["user_id"]
    writer = tok(["training.view", "training.edit"], owner_uid)
    assert _complete(app_client, writer, aid).status_code == 200


# ── tenant isolation ────────────────────────────────────────────────────────────────────

def test_another_organisation_cannot_see_or_touch_anything(app_client):
    a, b = _world(app_client), _world(app_client)
    tid_ = _training(app_client, a["editor"])
    aid = _one(app_client, a["editor"], tid_, a["riley"], _day(5))
    bh = b["admin"]
    assert tid_ not in {r["id"] for r in app_client.get("/api/trainings", headers=bh).json()}
    assert aid not in {r["id"] for r in app_client.get("/api/training-assignments", headers=bh).json()}
    assert app_client.get(f"/api/trainings/{tid_}", headers=bh).status_code == 404
    assert app_client.patch(f"/api/trainings/{tid_}", headers=bh, json={"title": "x"}).status_code == 404
    assert app_client.post(f"/api/trainings/{tid_}/assign", headers=bh,
                           json={"due_at": _day(1), "all_active": True}).status_code == 404
    assert _complete(app_client, bh, aid).status_code == 404
    assert app_client.post(f"/api/training-assignments/{aid}/waive", headers=bh,
                           json={"note": "x"}).status_code == 404
    assert app_client.get(f"/api/training-assignments/{aid}/evidence", headers=bh).status_code == 404
    assert app_client.get(f"/api/trainings/{tid_}/content", headers=bh).status_code == 404


def test_rls_hides_other_tenants_training_rows_from_the_app_role(app_client):
    from api.core.database import engine, tenant_scope
    a, b = _world(app_client), _world(app_client)
    ta_, tb_ = _training(app_client, a["editor"]), _training(app_client, b["editor"])
    aa = _one(app_client, a["editor"], ta_, a["riley"], _day(5))
    bb = _one(app_client, b["editor"], tb_, b["riley"], _day(5))
    with tenant_scope(a["tid"]), engine.begin() as c:
        assert set(c.execute(sqltext("SELECT id FROM trainings")).scalars()) == {ta_}
        assert set(c.execute(sqltext("SELECT id FROM training_assignments")).scalars()) == {aa}
        with pytest.raises(Exception):
            c.execute(sqltext("UPDATE training_assignments SET tenant_id=:t WHERE id=:i"),
                      {"t": b["tid"], "i": aa})
    with tenant_scope(None), engine.begin() as c:
        assert c.execute(sqltext("SELECT count(*) FROM training_assignments")).scalar() == 0
    assert bb


def test_work_queue_training_rows_are_tenant_scoped_and_reach_the_dashboard(app_client):
    a, b = _world(app_client), _world(app_client)
    tid_ = _training(app_client, a["editor"], title="Queue course")
    late = _one(app_client, a["editor"], tid_, a["riley"], _day(-3))
    soon = _one(app_client, a["editor"], tid_, a["pat"], _day(5))
    later = _one(app_client, a["editor"], tid_, a["morgan"], _day(60))
    done = _one(app_client, a["editor"], _training(app_client, a["editor"]), a["oscar"], _day(2))
    _complete(app_client, a["editor"], done)
    _one(app_client, b["editor"], _training(app_client, b["editor"]), b["riley"], _day(1))
    _run_overdue(a["tid"])

    rows = _q("SELECT entity_id FROM v_work_queue WHERE kind='training_due' AND tenant_id=:t", t=a["tid"])
    assert {r["entity_id"] for r in rows} == {late, soon, later}
    q = app_client.get("/api/dashboard", headers=a["viewer"]).json()["queues"]["training_due"]
    assert [(x["id"], x["status"]) for x in q] == [(late, "OVERDUE"), (soon, "ASSIGNED")]
    assert q[0]["full_name"] == "Riley Report" and q[0]["title"] == "Queue course"
    other = app_client.get("/api/dashboard", headers=b["viewer"]).json()["queues"]["training_due"]
    assert {x["id"] for x in other}.isdisjoint({late, soon})


# ── reports ─────────────────────────────────────────────────────────────────────────────

def test_completion_report_csv_and_pdf(app_client):
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"], title="=HYPERLINK(\"x\")")
    a1 = _one(app_client, w["editor"], tid_, w["riley"], _day(5))
    _one(app_client, w["editor"], tid_, w["pat"], _day(5))
    _complete(app_client, w["riley_h"], a1, note="done")
    r = app_client.get(f"/api/training/report.csv?training_id={tid_}", headers=w["viewer"])
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.content.decode("utf-8-sig").splitlines()
    assert lines[0] == ("training,person,department,due_on,completed_on,status,evidence,"
                        "completion_note,waive_note")
    assert len(lines) == 3 and all(line.startswith("'=HYPERLINK") or line.startswith("\"'=HYPERLINK")
                                   for line in lines[1:])
    assert any(",completed," in line and _day(0) in line for line in lines[1:])
    p = app_client.get("/api/training/report.pdf", headers=w["viewer"])
    assert p.status_code == 200 and p.content[:4] == b"%PDF"
    assert app_client.get(f"/api/training/report.pdf?training_id={uuid.uuid4()}",
                          headers=w["viewer"]).status_code == 404


# ── the hand migration and the boot guard ───────────────────────────────────────────────

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_backfills_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 31')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        # a 1.2.0 organisation: no training rows on any role
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='training' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        return {(r["name"], r["action"]) for r in _q(
            "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
            "WHERE r.tenant_id=:t AND rp.module='training'", t=tid)}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"),
                             ("Admin", "delete"), ("Editor", "view"), ("Editor", "add"),
                             ("Editor", "edit"), ("Viewer", "view")}


def test_migration_adds_everything_to_a_1_2_0_database(app_client):
    """Drop the #31 columns (a 1.2.0 shape), run the file twice, check, then roll back."""
    cols = {"trainings": ["content_url", "content_file_id"],
            "training_assignments": ["completion_note", "completed_by_user_id", "waive_note",
                                     "assigned_by_user_id"]}
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("DROP INDEX ix_ta_person"))
            for tbl, names in cols.items():
                for col in names:
                    c.execute(sqltext(f"ALTER TABLE {tbl} DROP COLUMN {col}"))
            c.execute(sqltext("ALTER TABLE trainings DISABLE ROW LEVEL SECURITY"))
            _apply_migration(c)
            _apply_migration(c)
            have = {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT table_name, column_name FROM information_schema.columns "
                "WHERE table_name IN ('trainings','training_assignments')"))}
            assert all((tbl, col) in have for tbl, names in cols.items() for col in names)
            cons = set(c.execute(sqltext(
                "SELECT conname FROM pg_constraint WHERE conname IN ('trainings_content_url_http',"
                "'trainings_content_file_fk','training_assignments_completed_by_user_id_fkey',"
                "'training_assignments_assigned_by_user_id_fkey')")).scalars())
            assert len(cons) == 4
            rls = c.execute(sqltext(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relname IN ('trainings','training_assignments') ORDER BY relname")).all()
            assert [tuple(r) for r in rls] == [("training_assignments", True, False),
                                               ("trainings", True, False)]
            assert c.execute(sqltext("SELECT to_regclass('public.ix_ta_person')")).scalar()
            assert c.execute(sqltext(
                "SELECT has_table_privilege('app_rw','training_assignments','UPDATE')")).scalar()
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
    for key in [("trainings", "content_url"), ("trainings", "content_file_id"),
                ("training_assignments", "completion_note"),
                ("training_assignments", "completed_by_user_id"),
                ("training_assignments", "waive_note"),
                ("training_assignments", "assigned_by_user_id")]:
        assert "31-training.sql" in hints[key]


def test_boot_check_refuses_a_database_without_the_columns(app_client):
    from api.main import _check_schema_drift
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE training_assignments RENAME COLUMN waive_note TO waive_note_x"))
    try:
        with pytest.raises(RuntimeError, match="training_assignments.waive_note"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE training_assignments RENAME COLUMN waive_note_x TO waive_note"))
    _check_schema_drift()


def test_no_view_changed(app_client):
    """#31 must not touch v_work_queue (#55 owns its options); its training branch is as before."""
    schema = (Path(__file__).resolve().parent.parent / "db" / "schema.sql").read_text()
    assert "'training_due', 'training_assignment', ta.id, tr.title, ta.due_at, ta.person_id" in schema
    assert "CREATE VIEW" not in MIG.read_text() and "ALTER VIEW" not in MIG.read_text()


def test_catalogue_counts_people_up_to_date_not_next_cycles(app_client):
    """Completing a recurring training opens the next cycle at once; that must not count as
    "not done". Overdue counts as behind; a waiver alone means the person does not owe it."""
    w = _world(app_client)
    tid_ = _training(app_client, w["editor"], cadence_months=12)
    ids = _assign(app_client, w["editor"], tid_, _day(10),
                  person_ids=[w["riley"], w["pat"], w["oscar"], w["morgan"]])["assignment_ids"]
    by = {a["person_id"]: a["id"] for a in app_client.get(
        f"/api/training-assignments?training_id={tid_}", headers=w["editor"]).json()}
    assert len(ids) == 4
    _complete(app_client, w["riley_h"], by[w["riley"]])                       # done + next cycle
    _complete(app_client, w["manager_h"], by[w["pat"]])                       # done + next cycle
    app_client.post(f"/api/training-assignments/{by[w['oscar']]}/waive", headers=w["editor"],
                    json={"note": "contractor"})
    row = next(r for r in app_client.get("/api/trainings", headers=w["viewer"]).json()
               if r["id"] == tid_)
    c = row["counts"]
    assert (c["completed"], c["open"], c["waived"]) == (2, 3, 1)              # raw rows
    assert (c["people_done"], c["people_owed"]) == (2, 3)                     # Riley, Pat of 3
