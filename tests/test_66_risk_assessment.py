"""#66 — risk assessment upgrades: configurable methodology (labels, bands, colours, appetite),
the 5x5 heatmap (inherent vs residual), analytics, PDF/CSV report, treatment actions and their
overdue reminders, periodic reviews with immutable snapshots, the approval workflow (Editor
submits, Admin decides, no self-approval except the Super Admin, material edits reset), the
per-risk change history, RBAC (roles, custom roles, API tokens), tenant isolation (API + RLS),
the route-capture regression and the hand migration.

Every email address here is a placeholder on example.com."""

import csv
import datetime as dt
import io
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "66-risk-assessment.sql"
TODAY = dt.date.today()
YESTERDAY = (TODAY - dt.timedelta(days=1)).isoformat()
LAST_WEEK = (TODAY - dt.timedelta(days=7)).isoformat()
IN_10_DAYS = (TODAY + dt.timedelta(days=10)).isoformat()
IN_60_DAYS = (TODAY + dt.timedelta(days=60)).isoformat()
NEW_TABLES = ("risk_methodologies", "risk_scale_levels", "risk_bands", "risk_treatment_actions",
              "risk_reviews", "risk_approval_events")
VALID_BANDS = [
    {"band": "LOW", "min_score": 1, "max_score": 2, "colour": "#00ff00"},
    {"band": "MEDIUM", "min_score": 3, "max_score": 6, "colour": "#ffff00"},
    {"band": "HIGH", "min_score": 7, "max_score": 12, "colour": "#ff8800"},
    {"band": "CRITICAL", "min_score": 13, "max_score": 25, "colour": "#AA0000"},
]


# ------------------------------------------------------------------ helpers

def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _h(client, email, pw="Passw0rdOne"):
    r = client.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _world(client):
    """A fresh organisation with a Super Admin, two Admins, an Editor and a Viewer."""
    org, email = _signup(client)
    tid = org["tenant_id"]
    sa = _h(client, email)
    admin, admin_uid = _member_with_role(client, tid, "Admin")
    admin2, admin2_uid = _member_with_role(client, tid, "Admin")
    editor, editor_uid = _member_with_role(client, tid, "Editor")
    viewer, _ = _member_with_role(client, tid, "Viewer")
    me = client.get("/api/auth/me", headers=sa).json()
    return {"tid": tid, "sa": sa, "sa_uid": me["user_id"], "admin": admin, "admin_uid": admin_uid,
            "admin2": admin2, "admin2_uid": admin2_uid, "editor": editor,
            "editor_uid": editor_uid, "viewer": viewer}


def _person(tid, name="Owner Person", user_id=None):
    pid = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO people (id,tenant_id,full_name,email,user_id) "
                          "VALUES (:i,:t,:n,:e,:u)"),
                  {"i": pid, "t": tid, "n": name, "u": user_id,
                   "e": f"p-{uuid.uuid4().hex[:8]}@example.com"})
    return pid


def _risk(client, h, **over):
    body = {"title": f"Risk {uuid.uuid4().hex[:6]}", "inherent_likelihood": 4,
            "inherent_impact": 5, "residual_likelihood": 2, "residual_impact": 2}
    body.update(over)
    r = client.post("/api/risks", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _get_risk(client, h, rid):
    r = client.get(f"/api/risks/{rid}", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _action(client, h, rid, **over):
    body = {"title": f"Action {uuid.uuid4().hex[:5]}"}
    body.update(over)
    r = client.post(f"/api/risks/{rid}/treatment-actions", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _submit(client, h, rid):
    return client.post(f"/api/risks/{rid}/submit", headers=h)


def _decide(client, h, rid, decision, comment="ok"):
    return client.post(f"/api/risks/{rid}/decision", headers=h,
                       json={"decision": decision, "comment": comment})


def _history_actions(client, h, rid):
    r = client.get(f"/api/risks/{rid}/history", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _notifications(tid, kind, entity_id=None):
    with _owner().connect() as c:
        q = "SELECT user_id FROM notifications WHERE tenant_id=:t AND type=:k"
        args = {"t": tid, "k": kind}
        if entity_id:
            q += " AND entity_id=:e"
            args["e"] = entity_id
        return list(c.execute(sqltext(q), args).scalars())


def _run_job(tid, today=None):
    from api.core.database import engine, tenant_scope
    from api.jobs import risk_reviews
    with tenant_scope(tid), engine.begin() as c:
        return risk_reviews.run(c, tid, today)


def _custom_role(tid, uid, name, perms):
    with _owner().begin() as c:
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,:n)"),
                  {"i": rid, "t": tid, "n": name})
        for m, a in perms:
            c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) "
                              "VALUES (:r,:m,:a)"), {"r": rid, "m": m, "a": a})
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u AND tenant_id=:t"),
                  {"r": rid, "u": uid, "t": tid})


def _token(client, h, perms, actor=None):
    body = {"name": f"t-{uuid.uuid4().hex[:5]}", "permissions": perms}
    if actor:
        body["actor_user_id"] = actor
    r = client.post("/api/api-tokens", headers=h, json=body)
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


# ------------------------------------------------------------------ methodology

def test_default_methodology_matches_util_risk_band(app_client):
    from api.core.util import risk_band
    from api.domain import risk_methodology as meth
    w = _world(app_client)
    m = app_client.get("/api/risk-assessment/methodology", headers=w["viewer"]).json()
    assert m["is_default"] is True and m["matrix_size"] == 5 and m["appetite_max_score"] == 8
    assert [(b["band"], b["min_score"], b["max_score"]) for b in m["bands"]] == [
        ("LOW", 1, 4), ("MEDIUM", 5, 8), ("HIGH", 9, 14), ("CRITICAL", 15, 25)]
    for score in range(1, 26):
        assert meth.band_of(score, m["bands"])["band"] == risk_band(score), score
    assert [l["label"] for l in m["likelihood"]] == [
        "Rare", "Unlikely", "Possible", "Likely", "Almost certain"]
    assert [l["label"] for l in m["impact"]] == [
        "Insignificant", "Minor", "Moderate", "Major", "Severe"]
    assert meth.validate_bands(meth.DEFAULT_BANDS) == []
    rid = _risk(app_client, w["editor"])                 # 4x5=20 inherent, 2x2=4 residual
    row = next(r for r in app_client.get("/api/risks", headers=w["viewer"]).json() if r["id"] == rid)
    assert (row["inherent_band"], row["residual_band"]) == ("CRITICAL", "LOW")
    assert row["inherent_band_colour"] == "#991b1b" and row["residual_band_colour"] == "#16a34a"
    assert row["approval_status"] == "DRAFT"


def test_band_edit_recolours_every_risk(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], inherent_likelihood=2, inherent_impact=4,   # 8
                residual_likelihood=1, residual_impact=3)                             # 3
    r = app_client.put("/api/risk-assessment/methodology", headers=w["admin"],
                       json={"bands": VALID_BANDS})
    assert r.status_code == 200, r.text
    assert r.json()["is_default"] is False
    row = next(x for x in app_client.get("/api/risks", headers=w["viewer"]).json() if x["id"] == rid)
    assert (row["inherent_band"], row["inherent_band_colour"]) == ("HIGH", "#ff8800")
    assert (row["residual_band"], row["residual_band_colour"]) == ("MEDIUM", "#ffff00")
    detail = _get_risk(app_client, w["viewer"], rid)
    assert detail["inherent_band"] == "HIGH" and detail["residual_band_colour"] == "#ffff00"
    hm = app_client.get("/api/risk-assessment/heatmap", headers=w["viewer"]).json()
    cell = next(c for c in hm["cells"] if c["likelihood"] == 5 and c["impact"] == 5)
    assert cell["colour"] == "#aa0000"                    # stored lowercase
    # another organisation still follows the defaults
    other = _world(app_client)
    rid2 = _risk(app_client, other["editor"], inherent_likelihood=2, inherent_impact=4)
    row2 = next(x for x in app_client.get("/api/risks", headers=other["viewer"]).json() if x["id"] == rid2)
    assert row2["inherent_band"] == "MEDIUM"


@pytest.mark.parametrize("body", [
    {"bands": [{**VALID_BANDS[0], "max_score": 1}, *VALID_BANDS[1:]]},               # gap at 2
    {"bands": [{**VALID_BANDS[0], "max_score": 4}, *VALID_BANDS[1:]]},               # overlap
    {"bands": VALID_BANDS[:3]},                                                       # missing
    {"bands": [*VALID_BANDS[:3], {**VALID_BANDS[3], "band": "HIGH"}]},                # duplicate
    {"bands": [*VALID_BANDS[:3], {**VALID_BANDS[3], "max_score": 24}]},               # short
    {"bands": [*VALID_BANDS[:3], {**VALID_BANDS[3], "max_score": 26}]},               # too high
    {"bands": [{**VALID_BANDS[0], "colour": "green"}, *VALID_BANDS[1:]]},             # colour
    {"bands": [{**VALID_BANDS[0], "colour": "#12345"}, *VALID_BANDS[1:]]},
    {"bands": [{**VALID_BANDS[0], "band": "CRITICAL"}, *VALID_BANDS[1:3],
               {**VALID_BANDS[3], "band": "LOW"}]},                                  # order
    {"bands": [{**VALID_BANDS[0], "min_score": 0}, *VALID_BANDS[1:]]},
    {"appetite_max_score": 0},
    {"appetite_max_score": 26},
    {"likelihood": [{"level": i, "label": f"L{i}"} for i in range(1, 5)]},
    {"impact": [{"level": i, "label": " " if i == 3 else f"I{i}"} for i in range(1, 6)]},
    {"likelihood": [{"level": 1, "label": "a"}] * 5},
    {},
])
def test_methodology_validation_is_400_and_writes_nothing(app_client, body):
    w = _world(app_client)
    r = app_client.put("/api/risk-assessment/methodology", headers=w["admin"], json=body)
    assert r.status_code == 400, (body, r.status_code, r.text)
    assert app_client.get("/api/risk-assessment/methodology", headers=w["admin"]).json()["is_default"]


def test_methodology_labels_and_appetite_save_and_are_logged(app_client):
    w = _world(app_client)
    labels = [{"level": i, "label": f"Likely {i}", "definition": f"def {i}"} for i in range(1, 6)]
    r = app_client.put("/api/risk-assessment/methodology", headers=w["admin"],
                       json={"likelihood": labels, "appetite_max_score": 12})
    assert r.status_code == 200, r.text
    m = app_client.get("/api/risk-assessment/methodology", headers=w["viewer"]).json()
    assert [l["label"] for l in m["likelihood"]] == [f"Likely {i}" for i in range(1, 6)]
    assert m["likelihood"][0]["definition"] == "def 1"
    assert m["impact"][0]["label"] == "Insignificant"         # untouched axis keeps defaults
    assert m["appetite_max_score"] == 12 and m["bands"][0]["max_score"] == 4
    hm = app_client.get("/api/risk-assessment/heatmap", headers=w["viewer"]).json()
    assert hm["likelihood"][4]["label"] == "Likely 5" and hm["appetite_max_score"] == 12
    with _owner().connect() as c:
        row = c.execute(sqltext("SELECT detail FROM activity_log WHERE tenant_id=:t AND "
                                "action='risk.methodology_updated'"), {"t": w["tid"]}).scalar()
    assert set(json.loads(row)["changes"]) == {"likelihood", "appetite_max_score"}


def test_only_approvers_edit_the_methodology(app_client):
    w = _world(app_client)
    body = {"appetite_max_score": 10}
    assert app_client.put("/api/risk-assessment/methodology", headers=w["editor"], json=body).status_code == 403
    assert app_client.put("/api/risk-assessment/methodology", headers=w["viewer"], json=body).status_code == 403
    assert app_client.put("/api/risk-assessment/methodology", headers=w["admin"], json=body).status_code == 200
    assert app_client.put("/api/risk-assessment/methodology", headers=w["sa"], json=body).status_code == 200


# ------------------------------------------------------------------ heatmap

def test_heatmap_inherent_vs_residual_and_drill_down(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], inherent_likelihood=4, inherent_impact=5,
                residual_likelihood=2, residual_impact=3)
    _risk(app_client, w["editor"], title="Unscored", inherent_likelihood=None,
          inherent_impact=None, residual_likelihood=None, residual_impact=None)
    closed = _risk(app_client, w["editor"], inherent_likelihood=4, inherent_impact=5, status="CLOSED")
    inh = app_client.get("/api/risk-assessment/heatmap?basis=inherent", headers=w["viewer"]).json()
    res = app_client.get("/api/risk-assessment/heatmap?basis=residual", headers=w["viewer"]).json()
    assert len(inh["cells"]) == 25 and inh["matrix_size"] == 5
    assert [c["likelihood"] for c in inh["cells"][:5]] == [5] * 5          # top row is L5
    cell = lambda hm, l, i: next(c for c in hm["cells"] if c["likelihood"] == l and c["impact"] == i)
    assert cell(inh, 4, 5)["risk_ids"] == [rid] and cell(inh, 4, 5)["band"] == "CRITICAL"
    assert cell(inh, 2, 3)["count"] == 0
    assert cell(res, 2, 3)["risk_ids"] == [rid] and cell(res, 2, 3)["band"] == "MEDIUM"
    assert cell(res, 4, 5)["count"] == 0
    assert sum(c["count"] for c in inh["cells"]) == 1 and inh["unscored"] == 1   # closed excluded
    summary = next(r for r in inh["risks"] if r["id"] == rid)
    assert (summary["residual_likelihood"], summary["residual_impact"]) == (2, 3)
    every = app_client.get("/api/risk-assessment/heatmap?status=all", headers=w["viewer"]).json()
    assert set(cell(every, 4, 5)["risk_ids"]) == {rid, closed}
    only_closed = app_client.get("/api/risk-assessment/heatmap?status=CLOSED", headers=w["viewer"]).json()
    assert cell(only_closed, 4, 5)["risk_ids"] == [closed]
    # tenant B's identical risk never shows in tenant A's drill-down
    other = _world(app_client)
    theirs = _risk(app_client, other["editor"], inherent_likelihood=4, inherent_impact=5)
    again = app_client.get("/api/risk-assessment/heatmap", headers=w["viewer"]).json()
    assert theirs not in cell(again, 4, 5)["risk_ids"]
    assert all(r["id"] != theirs for r in again["risks"])
    for bad in ("basis=both", "status=open", "approval_status=NOPE"):
        assert app_client.get(f"/api/risk-assessment/heatmap?{bad}", headers=w["viewer"]).status_code == 400


def test_heatmap_filters(app_client):
    w = _world(app_client)
    pid = _person(w["tid"])
    a = _risk(app_client, w["editor"], category="Access", owner_person_id=pid)
    b = _risk(app_client, w["editor"], category="Vendor")
    assert _submit(app_client, w["editor"], b).status_code == 200
    q = lambda s: {r["id"] for r in app_client.get(f"/api/risk-assessment/heatmap?{s}",
                                                     headers=w["viewer"]).json()["risks"]}
    assert q("category=Access") == {a}
    assert q(f"owner_person_id={pid}") == {a}
    assert q("approval_status=SUBMITTED") == {b}
    assert q("approval_status=DRAFT") == {a}


def test_aggregate_routes_are_not_captured_by_risk_detail(app_client):
    """registers.router is mounted first; GET /risks/{risk_id} would swallow /risks/heatmap."""
    w = _world(app_client)
    for path in ("/api/risk-assessment/heatmap", "/api/risk-assessment/analytics",
                 "/api/risk-assessment/methodology", "/api/risk-assessment/report.csv"):
        assert app_client.get(path, headers=w["viewer"]).status_code == 200, path
    assert app_client.get("/api/risks/heatmap", headers=w["viewer"]).status_code == 404


# ------------------------------------------------------------------ register list additions

def test_list_risks_columns_and_filters(app_client):
    w = _world(app_client)
    pid = _person(w["tid"])
    a = _risk(app_client, w["editor"], category="Access", owner_person_id=pid,
              review_frequency_months=6)
    b = _risk(app_client, w["editor"], category="Vendor")
    _action(app_client, w["editor"], a, due_at=YESTERDAY)
    _action(app_client, w["editor"], a, due_at=IN_10_DAYS)
    _action(app_client, w["editor"], a, status="DONE", due_at=LAST_WEEK)
    _submit(app_client, w["editor"], b)
    rows = {r["id"]: r for r in app_client.get("/api/risks", headers=w["viewer"]).json()}
    assert (rows[a]["open_actions"], rows[a]["overdue_actions"]) == (2, 1)
    assert (rows[b]["open_actions"], rows[b]["overdue_actions"]) == (0, 0)
    assert rows[a]["review_frequency_months"] == 6
    ids = lambda s: {r["id"] for r in app_client.get(f"/api/risks?{s}", headers=w["viewer"]).json()}
    assert ids("approval_status=SUBMITTED") == {b}
    assert ids(f"owner_person_id={pid}") == {a}
    assert ids("category=Vendor") == {b}
    assert app_client.get("/api/risks?approval_status=MAYBE", headers=w["viewer"]).status_code == 400
    assert app_client.post("/api/risks", headers=w["editor"],
                           json={"title": "x", "review_frequency_months": 0}).status_code == 400
    assert app_client.patch(f"/api/risks/{a}", headers=w["editor"],
                            json={"review_frequency_months": 12}).status_code == 200
    assert _get_risk(app_client, w["viewer"], a)["review_frequency_months"] == 12


# ------------------------------------------------------------------ treatment actions

def test_treatment_action_crud(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    pid = _person(w["tid"], "Ana Owner")
    aid = _action(app_client, w["editor"], rid, title="Enforce MFA", owner_person_id=pid,
                  due_at=IN_10_DAYS, description="All admins")
    rows = app_client.get(f"/api/risks/{rid}/treatment-actions", headers=w["viewer"]).json()
    assert len(rows) == 1 and rows[0]["owner_name"] == "Ana Owner"
    assert rows[0]["status"] == "PLANNED" and rows[0]["is_overdue"] is False
    url = f"/api/risks/{rid}/treatment-actions/{aid}"
    assert app_client.patch(url, headers=w["editor"], json={"status": "DONE",
                            "completion_note": "rolled out"}).status_code == 200
    row = app_client.get(f"/api/risks/{rid}/treatment-actions", headers=w["viewer"]).json()[0]
    assert row["status"] == "DONE" and row["completed_at"] and row["completion_note"] == "rolled out"
    assert app_client.patch(url, headers=w["editor"], json={"status": "IN_PROGRESS"}).status_code == 200
    assert app_client.get(f"/api/risks/{rid}/treatment-actions",
                          headers=w["viewer"]).json()[0]["completed_at"] is None
    # validation
    assert app_client.patch(url, headers=w["editor"], json={"status": "LATER"}).status_code == 400
    assert app_client.patch(url, headers=w["editor"], json={"title": "  "}).status_code == 400
    assert app_client.patch(url, headers=w["editor"], json={}).status_code == 400
    other = _world(app_client)
    stranger = _person(other["tid"])
    assert app_client.post(f"/api/risks/{rid}/treatment-actions", headers=w["editor"],
                           json={"title": "x", "owner_person_id": stranger}).status_code == 400
    assert app_client.post(f"/api/risks/{rid}/treatment-actions", headers=w["editor"],
                           json={"title": "x", "evidence_id": str(uuid.uuid4())}).status_code == 400
    assert app_client.post(f"/api/risks/{rid}/treatment-actions", headers=w["editor"],
                           json={"title": "x", "nope": 1}).status_code == 422
    # delete is a delete permission: Editor no, Admin yes
    assert app_client.delete(url, headers=w["editor"]).status_code == 403
    assert app_client.delete(url, headers=w["admin"]).status_code == 200
    assert app_client.get(f"/api/risks/{rid}/treatment-actions", headers=w["viewer"]).json() == []
    assert app_client.delete(url, headers=w["admin"]).status_code == 404
    acts = [h["action"] for h in _history_actions(app_client, w["viewer"], rid)]
    for a in ("risk.treatment_action.created", "risk.treatment_action.updated",
              "risk.treatment_action.deleted"):
        assert a in acts


def test_done_action_needs_completed_at_in_the_database(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    with _owner().begin() as c, pytest.raises(Exception, match="rta_done_has_completed_at"):
        c.execute(sqltext("INSERT INTO risk_treatment_actions (tenant_id,risk_id,title,status) "
                          "VALUES (:t,:r,'x','DONE')"), {"t": w["tid"], "r": rid})


def test_overdue_treatments_query_and_job_dedupe(app_client):
    w = _world(app_client)
    owner_uid = w["editor_uid"]
    pid = _person(w["tid"], "Ed Linked", user_id=owner_uid)
    rid = _risk(app_client, w["editor"])
    late = _action(app_client, w["editor"], rid, owner_person_id=pid, due_at=YESTERDAY)
    _action(app_client, w["editor"], rid, owner_person_id=pid, due_at=IN_10_DAYS)
    _action(app_client, w["editor"], rid, owner_person_id=pid, due_at=LAST_WEEK, status="CANCELLED")
    a = app_client.get("/api/risk-assessment/analytics", headers=w["viewer"]).json()
    assert [x["id"] for x in a["overdue_treatments"]] == [late]
    assert a["totals"]["overdue_treatments"] == 1

    assert _run_job(w["tid"])["treatments"] == 1
    assert _run_job(w["tid"])["treatments"] == 0                      # dedupe
    assert _notifications(w["tid"], "risk_treatment_overdue") == [owner_uid]
    # a new (still past) due date re-arms the reminder
    assert app_client.patch(f"/api/risks/{rid}/treatment-actions/{late}", headers=w["editor"],
                            json={"due_at": LAST_WEEK}).status_code == 200
    assert _run_job(w["tid"])["treatments"] == 1
    assert len(_notifications(w["tid"], "risk_treatment_overdue")) == 2
    # done actions are never overdue
    app_client.patch(f"/api/risks/{rid}/treatment-actions/{late}", headers=w["editor"],
                     json={"status": "DONE", "due_at": YESTERDAY})
    assert app_client.get("/api/risk-assessment/analytics", headers=w["viewer"]).json()[
        "overdue_treatments"] == []
    assert _run_job(w["tid"])["treatments"] == 0


def test_owner_without_a_login_falls_back_to_the_super_admin(app_client):
    w = _world(app_client)
    pid = _person(w["tid"], "No Login")
    rid = _risk(app_client, w["editor"], owner_person_id=pid, next_review_at=IN_10_DAYS)
    _action(app_client, w["editor"], rid, owner_person_id=pid, due_at=YESTERDAY)
    _run_job(w["tid"])
    assert _notifications(w["tid"], "risk_treatment_overdue") == [w["sa_uid"]]
    assert _notifications(w["tid"], "risk_review_due") == [w["sa_uid"]]


def test_review_reminders_14_days_before_and_when_overdue_once_each(app_client):
    w = _world(app_client)
    pid = _person(w["tid"], "Rev Owner", user_id=w["admin_uid"])
    rid = _risk(app_client, w["editor"], owner_person_id=pid, next_review_at=IN_60_DAYS)
    assert _run_job(w["tid"])["reviews"] == 0                         # outside the window
    app_client.patch(f"/api/risks/{rid}", headers=w["editor"], json={"next_review_at": IN_10_DAYS})
    assert _run_job(w["tid"])["reviews"] == 1
    assert _run_job(w["tid"])["reviews"] == 0
    # the same review date, now passed: one overdue notice, then silence
    later = (dt.date.fromisoformat(IN_10_DAYS) + dt.timedelta(days=1)).isoformat()
    assert _run_job(w["tid"], later)["reviews"] == 1
    assert _run_job(w["tid"], later)["reviews"] == 0
    assert _notifications(w["tid"], "risk_review_due", rid) == [w["admin_uid"]] * 2
    # a closed risk is never reminded
    closed = _risk(app_client, w["editor"], owner_person_id=pid, next_review_at=YESTERDAY,
                   status="CLOSED")
    _run_job(w["tid"])
    assert _notifications(w["tid"], "risk_review_due", closed) == []


def test_scheduler_maintenance_runs_the_risk_job(app_client):
    from api.domain import tasks_engine
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], next_review_at=YESTERDAY)
    tasks_engine.run_maintenance()
    assert _notifications(w["tid"], "risk_review_due", rid) == [w["sa_uid"]]
    tasks_engine.run_maintenance()
    assert len(_notifications(w["tid"], "risk_review_due", rid)) == 1


# ------------------------------------------------------------------ reviews

def test_review_snapshots_rescoring_and_schedule(app_client):
    w = _world(app_client)
    pid = _person(w["tid"], "Reviewer Rae")
    rid = _risk(app_client, w["editor"], review_frequency_months=6, treatment="PENDING")
    _action(app_client, w["editor"], rid, title="Patch servers", due_at=IN_10_DAYS)
    r = app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={
        "reviewer_person_id": pid, "residual_likelihood": 1, "residual_impact": 1,
        "treatment": "MITIGATED", "notes": "Controls verified"})
    assert r.status_code == 201, r.text
    assert r.json()["outcome"] == "RESCORED"
    from api.core.util import add_months
    expected_next = add_months(TODAY.isoformat(), 6)
    assert r.json()["next_review_at"] == expected_next
    risk = _get_risk(app_client, w["viewer"], rid)
    assert (risk["residual_score"], risk["treatment"]) == (1, "MITIGATED")
    assert risk["next_review_at"] == expected_next and risk["last_reviewed_at"][:10] == TODAY.isoformat()
    assert risk["reviewed_by_person_id"] == pid

    second = app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={"notes": "Fine"})
    assert second.status_code == 201 and second.json()["outcome"] == "NO_CHANGE"
    reviews = app_client.get(f"/api/risks/{rid}/reviews", headers=w["viewer"]).json()
    assert len(reviews) == 2
    first = reviews[1]                                          # newest first
    assert first["before_scores"]["residual_score"] == 4 and first["residual_score"] == 1
    assert first["before_scores"]["treatment"] == "PENDING" and first["treatment"] == "MITIGATED"
    assert first["residual_band"] == "LOW" and first["reviewer_name"] == "Reviewer Rae"
    assert [a["title"] for a in first["actions_snapshot"]] == ["Patch servers"]
    assert first["notes"] == "Controls verified"
    assert reviews[0]["before_scores"]["residual_score"] == 1
    assert "risk.reviewed" in [h["action"] for h in _history_actions(app_client, w["viewer"], rid)]


def test_review_rules(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], next_review_at=YESTERDAY)
    tomorrow = (TODAY + dt.timedelta(days=1)).isoformat()
    for body in ({"reviewed_at": tomorrow}, {"outcome": "MAYBE"}, {"inherent_likelihood": 6},
                 {"treatment": "IGNORE"}, {"review_frequency_months": 0}):
        assert app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"],
                               json=body).status_code == 400, body
    # no schedule: the review clears the date that made it due
    assert app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={}).status_code == 201
    assert _get_risk(app_client, w["viewer"], rid)["next_review_at"] is None
    # an explicit next date wins
    r = app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={"next_review_at": IN_60_DAYS})
    assert r.json()["next_review_at"] == IN_60_DAYS
    # outcome CLOSED closes the risk
    r = app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={"outcome": "CLOSED"})
    assert r.status_code == 201 and _get_risk(app_client, w["viewer"], rid)["status"] == "CLOSED"
    assert app_client.post(f"/api/risks/{rid}/reviews", headers=w["viewer"], json={}).status_code == 403


def test_review_and_approval_rows_are_immutable(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={})
    _submit(app_client, w["editor"], rid)
    for table in ("risk_reviews", "risk_approval_events"):
        with _owner().begin() as c, pytest.raises(Exception, match="append-only"):
            c.execute(sqltext(f"UPDATE {table} SET risk_id = risk_id WHERE risk_id=:r"), {"r": rid})
    # DELETE stays allowed so the risk itself can still be deleted (cascade)
    assert app_client.delete(f"/api/risks/{rid}", headers=w["admin"]).status_code == 200
    with _owner().connect() as c:
        for table in ("risk_reviews", "risk_approval_events", "risk_treatment_actions"):
            assert c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE risk_id=:r"),
                             {"r": rid}).scalar() == 0
    assert app_client.get(f"/api/risks/{rid}/history", headers=w["sa"]).status_code == 404
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM activity_log WHERE entity_id=:r AND "
                                 "action='risk.deleted'"), {"r": rid}).scalar() == 1


# ------------------------------------------------------------------ approval workflow

def test_full_approval_state_machine(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    assert _get_risk(app_client, w["viewer"], rid)["approval_status"] == "DRAFT"
    assert _decide(app_client, w["admin"], rid, "APPROVED").status_code == 409   # not submitted
    assert _submit(app_client, w["editor"], rid).status_code == 200
    assert _submit(app_client, w["editor"], rid).status_code == 409             # already submitted
    assert _decide(app_client, w["editor"], rid, "APPROVED").status_code == 403  # Editor cannot
    assert _decide(app_client, w["admin"], rid, "MAYBE").status_code == 400
    r = _decide(app_client, w["admin"], rid, "APPROVED", "Looks right")
    assert r.status_code == 200 and r.json()["approval_status"] == "APPROVED"
    risk = _get_risk(app_client, w["viewer"], rid)
    assert risk["approved_by_user_id"] == w["admin_uid"] and risk["approved_at"]
    assert risk["approval_comment"] == "Looks right"
    assert risk["submitted_by_user_id"] == w["editor_uid"]
    assert _decide(app_client, w["admin"], rid, "ACCEPTED").status_code == 409   # already decided
    assert _submit(app_client, w["editor"], rid).status_code == 409
    # non-material edits keep the approval
    assert app_client.patch(f"/api/risks/{rid}", headers=w["editor"],
                            json={"title": "Renamed", "note": "n"}).json()["approval_reset"] is False
    assert _get_risk(app_client, w["viewer"], rid)["approval_status"] == "APPROVED"
    appr = app_client.get(f"/api/risks/{rid}/approvals", headers=w["viewer"]).json()
    assert [e["action"] for e in appr["events"]] == ["SUBMITTED", "APPROVED"]
    assert appr["approved_by_name"] and appr["events"][1]["comment"] == "Looks right"
    hist = [h["action"] for h in _history_actions(app_client, w["viewer"], rid)]
    assert "risk.submitted" in hist and "risk.approved" in hist


def test_return_and_accept(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    _submit(app_client, w["editor"], rid)
    assert _decide(app_client, w["admin"], rid, "RETURNED", "").status_code == 400  # needs a reason
    r = _decide(app_client, w["admin"], rid, "RETURNED", "Score the residual properly")
    assert r.status_code == 200 and r.json()["approval_status"] == "DRAFT"
    risk = _get_risk(app_client, w["viewer"], rid)
    assert risk["approval_status"] == "DRAFT" and risk["approval_comment"] == "Score the residual properly"
    assert risk["approved_by_user_id"] is None
    assert _submit(app_client, w["editor"], rid).status_code == 200
    assert _decide(app_client, w["admin"], rid, "accepted", "Within tolerance").status_code == 200
    assert _get_risk(app_client, w["viewer"], rid)["approval_status"] == "ACCEPTED"
    events = app_client.get(f"/api/risks/{rid}/approvals", headers=w["viewer"]).json()["events"]
    assert [(e["action"], e["to_status"]) for e in events] == [
        ("SUBMITTED", "SUBMITTED"), ("RETURNED", "DRAFT"), ("SUBMITTED", "SUBMITTED"),
        ("ACCEPTED", "ACCEPTED")]
    hist = [h["action"] for h in _history_actions(app_client, w["viewer"], rid)]
    assert "risk.returned" in hist and "risk.accepted" in hist


def test_unscored_risk_cannot_be_submitted(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], inherent_likelihood=None, inherent_impact=None)
    assert _submit(app_client, w["editor"], rid).status_code == 400


def test_self_approval_is_409_except_for_the_super_admin(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["admin"])
    assert _submit(app_client, w["admin"], rid).status_code == 200
    r = _decide(app_client, w["admin"], rid, "APPROVED")
    assert r.status_code == 409 and "someone else" in r.json()["detail"]
    assert _decide(app_client, w["admin"], rid, "ACCEPTED").status_code == 409
    assert _decide(app_client, w["admin2"], rid, "APPROVED").status_code == 200
    # the submitter may still return (withdraw) their own submission
    rid2 = _risk(app_client, w["admin"])
    _submit(app_client, w["admin"], rid2)
    assert _decide(app_client, w["admin"], rid2, "RETURNED", "withdrawn").status_code == 200
    # the Super Admin is exempt
    rid3 = _risk(app_client, w["sa"])
    assert _submit(app_client, w["sa"], rid3).status_code == 200
    assert _decide(app_client, w["sa"], rid3, "APPROVED").status_code == 200
    assert _get_risk(app_client, w["viewer"], rid3)["approved_by_user_id"] == w["sa_uid"]


def test_material_edit_resets_approval(app_client):
    w = _world(app_client)
    for field, value in (("residual_likelihood", 1), ("inherent_impact", 3),
                         ("treatment", "TRANSFERRED"), ("status", "CLOSED")):
        rid = _risk(app_client, w["editor"])
        _submit(app_client, w["editor"], rid)
        _decide(app_client, w["admin"], rid, "APPROVED", "fine")
        r = app_client.patch(f"/api/risks/{rid}", headers=w["editor"], json={field: value})
        assert r.status_code == 200 and r.json()["approval_reset"] is True, field
        risk = _get_risk(app_client, w["viewer"], rid)
        assert risk["approval_status"] == "DRAFT"
        assert risk["approved_at"] is None and risk["approved_by_user_id"] is None
        assert risk["approval_comment"] is None
        events = app_client.get(f"/api/risks/{rid}/approvals", headers=w["viewer"]).json()["events"]
        assert events[-1]["action"] == "RESET" and events[-1]["from_status"] == "APPROVED"
        assert events[-1]["actor_user_id"] == w["editor_uid"]
        hist = _history_actions(app_client, w["viewer"], rid)
        assert hist[0]["action"] == "risk.approval_reset" and field in hist[0]["detail"]["fields"]
    # sending the same value is not a change
    rid = _risk(app_client, w["editor"])
    _submit(app_client, w["editor"], rid)
    _decide(app_client, w["admin"], rid, "ACCEPTED", "fine")
    assert app_client.patch(f"/api/risks/{rid}", headers=w["editor"],
                            json={"residual_likelihood": 2}).json()["approval_reset"] is False
    assert _get_risk(app_client, w["viewer"], rid)["approval_status"] == "ACCEPTED"


def test_rescoring_review_resets_approval(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    _submit(app_client, w["editor"], rid)
    _decide(app_client, w["admin"], rid, "APPROVED", "fine")
    r = app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={"residual_impact": 1})
    assert r.status_code == 201 and r.json()["approval_reset"] is True
    risk = _get_risk(app_client, w["viewer"], rid)
    assert risk["approval_status"] == "DRAFT" and risk["approved_by_user_id"] is None
    review = app_client.get(f"/api/risks/{rid}/reviews", headers=w["viewer"]).json()[0]
    assert review["approval_status"] == "DRAFT"
    assert app_client.get(f"/api/risks/{rid}/approvals",
                          headers=w["viewer"]).json()["events"][-1]["action"] == "RESET"
    # a review that rescoring nothing keeps the approval
    rid2 = _risk(app_client, w["editor"])
    _submit(app_client, w["editor"], rid2)
    _decide(app_client, w["admin"], rid2, "APPROVED", "fine")
    assert app_client.post(f"/api/risks/{rid2}/reviews", headers=w["editor"],
                           json={"notes": "unchanged"}).json()["approval_reset"] is False
    assert _get_risk(app_client, w["viewer"], rid2)["approval_status"] == "APPROVED"


def test_decided_needs_who_is_enforced_by_the_database(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    with _owner().begin() as c, pytest.raises(Exception, match="risks_approved_needs_who"):
        c.execute(sqltext("UPDATE risks SET approval_status='APPROVED' WHERE id=:r"), {"r": rid})


# ------------------------------------------------------------------ history

def test_history_records_every_change_with_user_and_time(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], title="Old title", treatment="PENDING")
    assert app_client.patch(f"/api/risks/{rid}", headers=w["editor"], json={
        "title": "New title", "residual_impact": 1, "treatment": "PENDING"}).status_code == 200
    hist = _history_actions(app_client, w["viewer"], rid)
    upd = next(h for h in hist if h["action"] == "risk.updated")
    assert upd["detail"]["changes"] == {"title": ["Old title", "New title"], "residual_impact": [2, 1]}
    assert upd["actor_user_id"] == w["editor_uid"] and upd["actor_name"] and upd["created_at"]
    assert hist[-1]["action"] == "risk.created"                       # newest first
    # a no-op PATCH logs nothing
    n = len(hist)
    app_client.patch(f"/api/risks/{rid}", headers=w["editor"], json={"title": "New title"})
    assert len(_history_actions(app_client, w["viewer"], rid)) == n
    # links and evidence
    from tests.test_registers import _control
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO domains (id,tenant_id,code,name,sort_order) "
                          "VALUES (:i,:t,'AM','Access',0)"), {"i": str(uuid.uuid4()), "t": w["tid"]})
    cid, _code = _control(_owner(), w["tid"])
    link = app_client.post(f"/api/risks/{rid}/links", headers=w["editor"],
                           json={"target_kind": "CONTROL", "target_id": cid})
    assert link.status_code == 201, link.text
    assert app_client.delete(f"/api/risks/{rid}/links/{link.json()['id']}",
                             headers=w["admin"]).status_code == 200
    ev = app_client.post("/api/evidence", headers=w["editor"],
                         data={"title": "MFA report", "evidence_type": "REPORT"},
                         files={"file": ("e.txt", b"data", "text/plain")})
    assert ev.status_code == 201, ev.text
    eid = ev.json()["id"]
    assert app_client.post(f"/api/risks/{rid}/evidence", headers=w["editor"],
                           json={"evidence_id": eid}).status_code == 201
    assert app_client.delete(f"/api/risks/{rid}/evidence/{eid}", headers=w["editor"]).status_code == 200
    acts = [h["action"] for h in _history_actions(app_client, w["viewer"], rid)]
    for a in ("risk.link_added", "risk.link_removed", "risk.evidence_attached", "risk.evidence_detached"):
        assert a in acts, a


# ------------------------------------------------------------------ analytics and reports

def test_analytics_counts_movement_and_queues(app_client):
    w = _world(app_client)
    pa, pb = _person(w["tid"], "Alpha"), _person(w["tid"], "Bravo")
    crit_low = _risk(app_client, w["editor"], owner_person_id=pa, category="Access")          # 20 -> 4
    high_high = _risk(app_client, w["editor"], owner_person_id=pa, category="Access",
                      inherent_likelihood=3, inherent_impact=3, residual_likelihood=3,
                      residual_impact=3)                                                         # 9 -> 9
    accepted = _risk(app_client, w["editor"], owner_person_id=pb, category="Vendor",
                     residual_likelihood=4, residual_impact=4)                                   # 20 -> 16
    _risk(app_client, w["editor"], status="CLOSED")
    _risk(app_client, w["editor"], inherent_likelihood=None, inherent_impact=None,
          residual_likelihood=None, residual_impact=None, next_review_at=YESTERDAY)
    _risk(app_client, w["editor"], next_review_at=IN_10_DAYS)
    _submit(app_client, w["editor"], accepted)
    _decide(app_client, w["admin"], accepted, "ACCEPTED", "tolerated")
    a = app_client.get("/api/risk-assessment/analytics", headers=w["viewer"]).json()
    assert a["totals"]["risks"] == 6 and a["totals"]["open"] == 5
    assert a["by_status"] == {"OPEN": 5, "CLOSED": 1}
    assert a["by_approval_status"] == {"DRAFT": 5, "SUBMITTED": 0, "APPROVED": 0, "ACCEPTED": 1}
    assert a["by_band"]["inherent"] == {"LOW": 0, "MEDIUM": 0, "HIGH": 1, "CRITICAL": 3, "UNSCORED": 1}
    assert a["by_band"]["residual"] == {"LOW": 2, "MEDIUM": 0, "HIGH": 1, "CRITICAL": 1, "UNSCORED": 1}
    assert a["movement"]["CRITICAL"]["LOW"] == 2 and a["movement"]["HIGH"]["HIGH"] == 1
    assert a["movement"]["CRITICAL"]["CRITICAL"] == 1
    owners = {o["owner_name"]: o for o in a["by_owner"]}
    assert owners["Alpha"]["count"] == 2 and owners["Alpha"]["high_or_critical"] == 1
    assert owners["Bravo"]["count"] == 1
    assert {c["category"]: c["count"] for c in a["by_category"]}["Access"] == 2
    # above appetite (8): high_high (9) only — accepted (16) is excluded
    assert [r["id"] for r in a["above_appetite"]] == [high_high]
    assert a["totals"]["critical_high_residual"] == 2
    assert len(a["reviews_overdue"]) == 1 and len(a["reviews_due_soon"]) == 1
    assert crit_low not in [r["id"] for r in a["above_appetite"]]


def test_pdf_and_csv_reports(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"], title="=HYPERLINK(\"x\")", reference="R-9")
    _action(app_client, w["editor"], rid, due_at=YESTERDAY)
    pdf = app_client.get("/api/risk-assessment/report.pdf", headers=w["viewer"])
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    assert pdf.headers["content-type"] == "application/pdf"
    assert "risk-assessment-" in pdf.headers["content-disposition"]
    c = app_client.get("/api/risk-assessment/report.csv", headers=w["viewer"])
    assert c.status_code == 200 and c.headers["content-type"].startswith("text/csv")
    rows = list(csv.DictReader(io.StringIO(c.content.decode("utf-8-sig"))))
    assert len(rows) == 1
    row = rows[0]
    assert row["reference"] == "R-9" and row["title"].startswith("'=")     # no formula injection
    assert (row["inherent_band"], row["residual_band"]) == ("CRITICAL", "LOW")
    assert (row["open_actions"], row["overdue_actions"], row["approval_status"]) == ("1", "1", "DRAFT")
    with _owner().connect() as conn:
        n = conn.execute(sqltext("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND "
                                 "action='risk.report_exported'"), {"t": w["tid"]}).scalar()
    assert n == 2


def test_report_html_escapes_everything():
    from api.domain import risk_methodology as meth
    from api.routers.risk_assessment import report_html
    a = {"generated_at": "2026-12-25T10:00:00Z",
         "totals": {k: 0 for k in ("risks", "open", "critical_high_residual",
                                   "above_appetite_not_accepted", "overdue_treatments",
                                   "reviews_overdue", "reviews_due_30_days")},
         "by_band": {"inherent": {b: 0 for b in (*meth.BANDS, "UNSCORED")},
                     "residual": {b: 0 for b in (*meth.BANDS, "UNSCORED")}},
         "overdue_treatments": []}
    m = meth.default_methodology()
    m["likelihood"][0]["label"] = "<script>x</script>"
    risk = {"id": "r", "reference": "<b>", "title": "<img src=x>", "owner_name": None,
            "inherent_score": None, "inherent_band": None, "residual_score": None,
            "residual_band": None, "treatment": None, "status": "OPEN",
            "approval_status": "DRAFT", "next_review_at": None}
    out = report_html(m=m, a=a, risks=[risk], open_counts={}, generated_by="<u>")
    assert "<script>" not in out and "<img" not in out and "&lt;img src=x&gt;" in out


# ------------------------------------------------------------------ RBAC

def test_system_roles_carry_risks_approve_for_admin_only(app_client):
    org, _ = _signup(app_client)
    with _owner().connect() as c:
        got = {r[0] for r in c.execute(sqltext(
            "SELECT r.name FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
            "WHERE r.tenant_id=:t AND rp.module='risks' AND rp.action='approve'"),
            {"t": org["tenant_id"]})}
    assert got == {"Admin"}
    from api.core.permissions import MODULES, SYSTEM_ROLES
    assert "approve" in MODULES["risks"]
    assert ("risks", "approve") not in SYSTEM_ROLES["Editor"]["permissions"]()
    assert ("risks", "edit") in SYSTEM_ROLES["Editor"]["permissions"]()


def test_legacy_admin_and_member_resolve(app_client):
    """The seeded KIAM logins have no role_id: admin → Admin (may approve), member → Editor."""
    from tests.test_registers import _h as kiam_h
    admin, member = kiam_h(app_client), kiam_h(app_client, "member@kiam.example", "secret2")
    rid = _risk(app_client, member)
    assert _submit(app_client, member, rid).status_code == 200
    assert _decide(app_client, member, rid, "APPROVED").status_code == 403
    assert _decide(app_client, admin, rid, "APPROVED").status_code == 200


def _mutations(rid, aid):
    return [
        ("post", "/api/risks", {"json": {"title": "x"}}),
        ("patch", f"/api/risks/{rid}", {"json": {"title": "x"}}),
        ("delete", f"/api/risks/{rid}", {}),
        ("put", "/api/risk-assessment/methodology", {"json": {"appetite_max_score": 9}}),
        ("post", f"/api/risks/{rid}/treatment-actions", {"json": {"title": "x"}}),
        ("patch", f"/api/risks/{rid}/treatment-actions/{aid}", {"json": {"title": "y"}}),
        ("delete", f"/api/risks/{rid}/treatment-actions/{aid}", {}),
        ("post", f"/api/risks/{rid}/reviews", {"json": {}}),
        ("post", f"/api/risks/{rid}/submit", {}),
        ("post", f"/api/risks/{rid}/decision", {"json": {"decision": "APPROVED"}}),
    ]


def _reads(rid):
    return ["/api/risk-assessment/methodology", "/api/risk-assessment/heatmap",
            "/api/risk-assessment/analytics", "/api/risk-assessment/report.pdf",
            "/api/risk-assessment/report.csv", f"/api/risks/{rid}/treatment-actions",
            f"/api/risks/{rid}/reviews", f"/api/risks/{rid}/approvals", f"/api/risks/{rid}/history"]


def test_viewer_reads_everything_and_is_403_on_every_mutation(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    aid = _action(app_client, w["editor"], rid)
    for path in _reads(rid):
        assert app_client.get(path, headers=w["viewer"]).status_code == 200, path
    for method, path, kw in _mutations(rid, aid):
        r = getattr(app_client, method)(path, headers=w["viewer"], **kw)
        assert r.status_code == 403, (method, path, r.status_code)


def test_custom_role_view_and_edit_cannot_decide(app_client):
    w = _world(app_client)
    h, uid = _member_with_role(app_client, w["tid"], "Viewer")
    _custom_role(w["tid"], uid, "Risk editor", [("risks", "view"), ("risks", "edit")])
    rid = _risk(app_client, w["editor"])
    assert app_client.patch(f"/api/risks/{rid}", headers=h, json={"note": "x"}).status_code == 200
    assert _submit(app_client, h, rid).status_code == 200
    assert _decide(app_client, h, rid, "APPROVED").status_code == 403
    assert app_client.put("/api/risk-assessment/methodology", headers=h,
                          json={"appetite_max_score": 9}).status_code == 403
    # ...and a custom role that IS given approve may decide (someone else's submission)
    _custom_role(w["tid"], uid, "Risk approver", [("risks", "view"), ("risks", "approve")])
    assert _decide(app_client, h, rid, "APPROVED").status_code == 409   # it submitted this one
    rid2 = _risk(app_client, w["editor"])
    _submit(app_client, w["editor"], rid2)
    assert _decide(app_client, h, rid2, "APPROVED").status_code == 200


def test_a_role_without_risks_gets_403_everywhere(app_client):
    w = _world(app_client)
    h, uid = _member_with_role(app_client, w["tid"], "Viewer")
    _custom_role(w["tid"], uid, "People only", [("people", "view")])
    rid = _risk(app_client, w["editor"])
    for path in _reads(rid):
        assert app_client.get(path, headers=h).status_code == 403, path


def test_api_token_scopes(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    aid = _action(app_client, w["editor"], rid)
    none = _token(app_client, w["sa"], ["people.view"])
    for path in _reads(rid):
        assert app_client.get(path, headers=none).status_code == 403, path
    for method, path, kw in _mutations(rid, aid):
        assert getattr(app_client, method)(path, headers=none, **kw).status_code == 403, path
    reader = _token(app_client, w["sa"], ["risks.view"])
    assert app_client.get("/api/risk-assessment/heatmap", headers=reader).status_code == 200
    assert _submit(app_client, reader, rid).status_code == 403
    writer = _token(app_client, w["sa"], ["risks.view", "risks.edit"], w["editor_uid"])
    assert _submit(app_client, writer, rid).status_code == 200
    assert _get_risk(app_client, w["viewer"], rid)["submitted_by_user_id"] == w["editor_uid"]
    assert _decide(app_client, writer, rid, "APPROVED").status_code == 403
    approver = _token(app_client, w["sa"], ["risks.view", "risks.approve"], w["admin_uid"])
    assert _decide(app_client, approver, rid, "APPROVED").status_code == 200


# ------------------------------------------------------------------ tenant isolation

def test_another_tenant_gets_404_on_every_id_route(app_client):
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    aid = _action(app_client, w["editor"], rid)
    other = _world(app_client)
    oh = other["sa"]
    for path in (f"/api/risks/{rid}/treatment-actions", f"/api/risks/{rid}/reviews",
                 f"/api/risks/{rid}/approvals", f"/api/risks/{rid}/history", f"/api/risks/{rid}"):
        assert app_client.get(path, headers=oh).status_code == 404, path
    for method, path, kw in _mutations(rid, aid):
        if "{" in path or rid not in path:
            continue
        r = getattr(app_client, method)(path, headers=oh, **kw)
        assert r.status_code == 404, (method, path, r.status_code)
    # tenant A's action id under tenant B's own risk is still 404
    theirs = _risk(app_client, other["editor"])
    assert app_client.patch(f"/api/risks/{theirs}/treatment-actions/{aid}", headers=oh,
                            json={"title": "x"}).status_code == 404
    assert app_client.delete(f"/api/risks/{theirs}/treatment-actions/{aid}", headers=oh).status_code == 404
    assert _get_risk(app_client, w["viewer"], rid)["approval_status"] == "DRAFT"
    assert len(app_client.get(f"/api/risks/{rid}/treatment-actions", headers=w["viewer"]).json()) == 1
    assert app_client.get("/api/risk-assessment/analytics", headers=oh).json()["totals"]["risks"] == 1


def test_rls_hides_other_tenants_rows_from_the_app_role(app_client):
    from api.core.database import engine, tenant_scope
    a, b = _world(app_client), _world(app_client)
    for w in (a, b):
        rid = _risk(app_client, w["editor"])
        _action(app_client, w["editor"], rid)
        app_client.post(f"/api/risks/{rid}/reviews", headers=w["editor"], json={})
        _submit(app_client, w["editor"], rid)
        app_client.put("/api/risk-assessment/methodology", headers=w["admin"],
                       json={"bands": VALID_BANDS, "likelihood": [
                           {"level": i, "label": f"L{i}"} for i in range(1, 6)]})
    with tenant_scope(a["tid"]), engine.begin() as c:
        for table in NEW_TABLES:
            tenants = set(c.execute(sqltext(f"SELECT tenant_id FROM {table}")).scalars())
            assert tenants == {a["tid"]}, table
        with pytest.raises(Exception):
            c.execute(sqltext("INSERT INTO risk_bands (tenant_id,band,min_score,max_score,colour) "
                              "VALUES (:t,'LOW',1,4,'#000000')"), {"t": b["tid"]})


def test_tables_have_rls_enabled_not_forced_and_app_rw_grants(app_client):
    with _owner().connect() as c:
        for n in NEW_TABLES:
            row = c.execute(sqltext("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                    "WHERE relname=:n AND relkind='r'"), {"n": n}).first()
            assert tuple(row) == (True, False), n
            assert c.execute(sqltext("SELECT count(*) FROM pg_policies WHERE tablename=:n AND "
                                     "policyname='tenant_isolation'"), {"n": n}).scalar() == 1, n
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, :p)"),
                                 {"t": n, "p": priv}).scalar(), (n, priv)
        for seq in ("risk_reviews_seq_seq", "risk_approval_events_seq_seq"):
            assert c.execute(sqltext("SELECT has_sequence_privilege('app_rw', :s, 'USAGE')"),
                             {"s": seq}).scalar(), seq


# ------------------------------------------------------------------ the hand migration

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _shape(c):
    cols = set(c.execute(sqltext(
        "SELECT table_name || '.' || column_name FROM information_schema.columns "
        "WHERE table_schema='public' AND (table_name LIKE 'risk%')")).scalars())
    cons = set(c.execute(sqltext(
        "SELECT conname FROM pg_constraint WHERE conrelid::regclass::text LIKE 'risk%'")).scalars())
    trg = set(c.execute(sqltext(
        "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND "
        "tgrelid::regclass::text LIKE 'risk%'")).scalars())
    idx = set(c.execute(sqltext(
        "SELECT indexname FROM pg_indexes WHERE tablename LIKE 'risk%'")).scalars())
    pol = c.execute(sqltext("SELECT count(*) FROM pg_policies WHERE tablename LIKE 'risk%'")).scalar()
    return cols, cons, trg, idx, pol


def test_migration_is_idempotent_and_matches_schema_sql(app_client):
    """Run twice on a database built from schema.sql: nothing changes, nothing fails."""
    with _owner().connect() as c:
        before = _shape(c)
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        with _owner().connect() as c:
            assert _shape(c) == before


def test_migration_upgrades_a_1_3_0_database(app_client):
    """Drop what #66 added (a 1.3.0 database), run the file twice, compare, roll back."""
    w = _world(app_client)
    rid = _risk(app_client, w["editor"])
    with _owner().connect() as c:
        target = _shape(c)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            for tb in reversed(NEW_TABLES):
                c.execute(sqltext(f"DROP TABLE {tb}"))
            c.execute(sqltext("DROP INDEX ix_risks_approval"))
            c.execute(sqltext(
                "ALTER TABLE risks DROP CONSTRAINT risks_approved_needs_who, "
                "DROP COLUMN approval_status, DROP COLUMN submitted_at, "
                "DROP COLUMN submitted_by_user_id, DROP COLUMN approved_at, "
                "DROP COLUMN approved_by_user_id, DROP COLUMN approval_comment, "
                "DROP COLUMN review_frequency_months, DROP COLUMN last_reviewed_at, "
                "DROP COLUMN review_reminded_for"))
            _apply_migration(c)
            _apply_migration(c)
            assert _shape(c) == target
            assert c.execute(sqltext("SELECT approval_status FROM risks WHERE id=:r"),
                             {"r": rid}).scalar() == "DRAFT"           # existing risks start DRAFT
        finally:
            tx.rollback()


def test_migration_backfills_admin_risks_approve_only(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 66')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='risks' AND action='approve' "
                          "AND role_id IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {r[0] for r in c.execute(sqltext(
                "SELECT r.name FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='risks' AND rp.action='approve'"), {"t": tid})}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {"Admin"}


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "RAISE EXCEPTION" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_creates_no_view_or_definer_function():
    sql = "\n".join(l for l in MIG.read_text().splitlines()
                    if not l.lstrip().startswith("--")).upper()
    assert "CREATE VIEW" not in sql and "SECURITY DEFINER" not in sql


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in [("risks", "approval_status"), ("risks", "review_reminded_for"),
                ("risk_methodologies", "appetite_max_score"), ("risk_bands", "colour"),
                ("risk_treatment_actions", "overdue_notified_at"), ("risk_reviews", "actions_snapshot"),
                ("risk_approval_events", "seq")]:
        assert "66-risk-assessment.sql" in hints[key], key
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE risk_bands RENAME COLUMN colour TO colour_x"))
    try:
        with pytest.raises(RuntimeError, match="66-risk-assessment.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE risk_bands RENAME COLUMN colour_x TO colour"))
    _check_schema_drift()
