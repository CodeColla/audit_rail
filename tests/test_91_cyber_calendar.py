"""1.6.0 #91 — the Cyber Calendar: the merged feed (every source, in its layer), derived status
(overdue / due soon / upcoming / done / info), per-source permission filtering, the range cap,
the linked-task-run dedupe, custom-event CRUD and validation, and the ICS export.

"Today" is frozen at 2031-06-15, so every date below is fixed. Source rows are written straight
into the database as the owner (one of each kind), except compliance activities, which go
through their own API so occurrences are materialised the real way. Every address is a
placeholder on example.com; no title carries personal data.
"""

from __future__ import annotations

import re
import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

TODAY = "2031-06-15"
BASE = "/api/cyber-calendar"
JUNE = {"from": "2031-06-01", "to": "2031-06-30"}
ALL_SOURCES = {"task_run", "finding", "treatment_action", "occurrence", "document_review",
               "policy_review", "risk_review", "vapt_scan", "certificate", "vendor_assessment",
               "training", "audit_period", "custom_event", "rights_request", "dpia_review"}


@pytest.fixture
def frozen(monkeypatch):
    for mod in ("api.domain.compliance_calendar", "api.routers.compliance_calendar",
                "api.routers.cyber_calendar"):
        monkeypatch.setattr(f"{mod}.today_iso", lambda: TODAY)


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _h(client, email, pw="Passw0rdOne"):
    r = client.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _org(client):
    org, email = _signup(client)
    return org["tenant_id"], _h(client, email)


def _ok(r, code=200):
    assert r.status_code == code, r.text
    return r.json()


def _ins(c, table: str, **cols) -> str:
    cols.setdefault("id", str(uuid.uuid4()))
    names = ", ".join(cols)
    c.execute(sqltext(f"INSERT INTO {table} ({names}) VALUES ({', '.join(':' + k for k in cols)})"), cols)
    return cols["id"]


def _custom_role(tid, name, perms):
    with _owner().begin() as c:
        rid = _ins(c, "roles", tenant_id=tid, name=name)
        for m, a in perms:
            c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES (:r,:m,:a)"),
                      {"r": rid, "m": m, "a": a})


def _world(client, h, tid) -> dict:
    """One item of every source, all in June 2031, with known statuses."""
    ids: dict[str, str] = {}
    with _owner().begin() as c:
        p = ids["person"] = _ins(c, "people", tenant_id=tid, full_name="Owner Placeholder",
                                 email=f"cc-{uuid.uuid4().hex[:8]}@example.com")
        task = ids["task"] = _ins(c, "tasks", tenant_id=tid, title="Patch review", status="active",
                                  assignee_person_id=p, next_due_at="2031-06-10")
        ids["run_overdue"] = _ins(c, "task_runs", tenant_id=tid, task_id=task, due_at="2031-06-10", status="pending")
        ids["run_done"] = _ins(c, "task_runs", tenant_id=tid, task_id=task, due_at="2031-06-03",
                               status="done", completed_at="2031-06-03T10:00:00Z")
        ids["run_soon"] = _ins(c, "task_runs", tenant_id=tid, task_id=task, due_at="2031-06-20", status="pending")
        ids["run_later"] = _ins(c, "task_runs", tenant_id=tid, task_id=task, due_at="2031-06-29", status="pending")
        ids["finding"] = _ins(c, "findings", tenant_id=tid, reference="F-091", title="Weak TLS on edge",
                              status="remediation", due_at="2031-06-12", owner_person_id=p)
        risk = ids["risk"] = _ins(c, "risks", tenant_id=tid, reference="R-091", title="Ransomware",
                                  status="OPEN", next_review_at="2031-06-25")
        ids["rta"] = _ins(c, "risk_treatment_actions", tenant_id=tid, risk_id=risk, title="Offline backups",
                          due_at="2031-06-18", status="IN_PROGRESS")
        ids["doc"] = _ins(c, "documents", tenant_id=tid, title="Access control policy",
                          owner_person_id=p, next_review_at="2031-06-14")
        ids["policy"] = _ins(c, "policies", tenant_id=tid, title="Legacy clean desk policy",
                             status="active", next_review_at="2031-06-26")
        folded = _ins(c, "policies", tenant_id=tid, title="Folded policy", status="active",
                      next_review_at="2031-06-26")
        _ins(c, "documents", tenant_id=tid, title="Folded policy (document)", owner_person_id=p,
             legacy_policy_id=folded)
        ids["vapt"] = _ins(c, "vuln_scan_schedules", tenant_id=tid, name="Monthly edge scan",
                           profile="PORTS", frequency="MONTHLY", next_run_at="2031-06-21T02:00:00Z")
        _ins(c, "vuln_scan_schedules", tenant_id=tid, name="Disabled scan", profile="PORTS",
             frequency="MONTHLY", next_run_at="2031-06-21T02:00:00Z", enabled=False)
        ids["cert"] = _ins(c, "certificates_licenses", tenant_id=tid, name="edge.example.com",
                           kind="TLS_CERTIFICATE", expiry_date="2031-06-08", renewal_owner_person_id=p)
        ids["cert_renewed"] = _ins(c, "certificates_licenses", tenant_id=tid, name="old.example.com",
                                   kind="TLS_CERTIFICATE", expiry_date="2031-06-09")
        c.execute(sqltext("UPDATE certificates_licenses SET lifecycle_status='RENEWED', renewed_by_id=:n "
                          "WHERE id=:o"), {"n": ids["cert"], "o": ids["cert_renewed"]})
        tp = ids["tp"] = _ins(c, "third_parties", tenant_id=tid, name="Cloud Host Ltd")
        ids["tpa_old"] = _ins(c, "third_party_assessments", tenant_id=tid, third_party_id=tp,
                              expires_at="2031-06-05", outcome="PASS")
        _ins(c, "third_party_assessments", tenant_id=tid, third_party_id=tp, expires_at="2032-06-05",
             outcome="PASS")
        tr = ids["training"] = _ins(c, "trainings", tenant_id=tid, title="Security awareness 2031")
        for i in range(3):
            pp = _ins(c, "people", tenant_id=tid, full_name=f"Learner {i}",
                      email=f"learner-{i}-{uuid.uuid4().hex[:6]}@example.com")
            done = i == 0
            _ins(c, "training_assignments", tenant_id=tid, training_id=tr, person_id=pp,
                 due_at="2031-06-30", status="COMPLETED" if done else "ASSIGNED",
                 completed_at="2031-06-01T00:00:00Z" if done else None)
        tpl = _ins(c, "templates", tenant_id=tid, bank_name="Example Bank", title="Annual questionnaire")
        ids["audit"] = _ins(c, "assessments", tenant_id=tid, template_id=tpl, title="Bank audit 2031",
                            bank_name="Example Bank", period_start="2031-06-02", period_end="2031-12-31")
        ids["rr"] = _ins(c, "rights_requests", tenant_id=tid, reference="DSR-0091", regime="GDPR",
                         request_type="GDPR — Access (Art. 15)", requester_name="Secret Requester",
                         received_at="2031-05-20", due_at="2031-06-19", assignee_person_id=p)
        ids["dpia"] = _ins(c, "dpias", tenant_id=tid, reference="DPIA-0091", title="CCTV in lobby",
                           regime="GDPR", project_description="Lobby cameras", status="APPROVED",
                           decided_at="2031-01-01T00:00:00Z", content_sha256="x" * 64,
                           signed_off_by_person_id=p, next_review_at="2031-06-27")
    ids["activity"] = _ok(client.post("/api/compliance-calendar/activities", headers=h, json={
        "title": "Quarterly DR drill", "activity_type": "DR drill", "start_date": "2031-06-11",
        "owner_person_id": ids["person"]}), 201)["id"]
    ids["event"] = _ok(client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "Change freeze — quarter close", "category": "Change freeze",
        "starts_on": "2031-06-28", "ends_on": "2031-07-02"}), 201)["id"]
    return ids


def _feed(client, h, **params):
    return _ok(client.get(f"{BASE}/events", headers=h, params={**JUNE, **params}))


def _by(feed: dict, source: str) -> list[dict]:
    return [e for e in feed["events"] if e["source"] == source]


# ── the feed ────────────────────────────────────────────────────────────────────────────

def test_feed_covers_every_source_in_its_layer(app_client, frozen):
    tid, h = _org(app_client)
    w = _world(app_client, h, tid)
    f = _feed(app_client, h)
    assert f["today"] == TODAY and f["layers"] == ["tasks", "compliance", "other"]
    assert {e["source"] for e in f["events"]} == ALL_SOURCES
    assert set(f["sources"]) == ALL_SOURCES
    layer_of = {e["source"]: e["layer"] for e in f["events"]}
    assert {s for s, lay in layer_of.items() if lay == "tasks"} == {"task_run", "finding", "treatment_action"}
    assert {s for s, lay in layer_of.items() if lay == "other"} == {"custom_event", "rights_request", "dpia_review"}
    assert f["counts"] == {lay: sum(e["layer"] == lay for e in f["events"]) for lay in f["layers"]}
    assert f["truncated"] == {"tasks": False, "compliance": False, "other": False}
    # sorted by day, then layer
    days = [e["start"][:10] for e in f["events"]]
    assert days == sorted(days)

    ev = {e["id"]: e for e in f["events"]}
    assert ev[f"finding:{w['finding']}"]["title"] == "F-091 · Weak TLS on edge"
    assert ev[f"finding:{w['finding']}"]["href"] == f"/findings/view/{w['finding']}"
    assert ev[f"finding:{w['finding']}"]["owner"] == "Owner Placeholder"
    assert ev[f"task_run:{w['run_overdue']}"]["href"] == f"/tasks?task={w['task']}"
    assert ev[f"treatment_action:{w['rta']}"]["href"] == f"/risks/view/{w['risk']}"
    assert ev[f"vapt_scan:{w['vapt']}"]["start"] == "2031-06-21"
    assert [e["title"] for e in _by(f, "vapt_scan")] == ["Monthly edge scan"]     # disabled: out
    assert [e["title"] for e in _by(f, "policy_review")] == ["Legacy clean desk policy"]  # folded: out
    occ = _by(f, "occurrence")
    assert [o["start"] for o in occ] == ["2031-06-11"]
    assert occ[0]["href"] == f"/tasks?tab=calendar&occurrence={occ[0]['record_id']}"
    tr = _by(f, "training")
    assert len(tr) == 1 and tr[0]["detail"] == "3 people · 1 completed · 2 open"
    assert {e["kind"] for e in _by(f, "audit_period")} == {"Audit period opens"}   # closes in Dec
    custom = _by(f, "custom_event")[0]
    assert (custom["start"], custom["end"], custom["all_day"]) == ("2031-06-28", "2031-07-02", True)
    assert custom["kind"] == "Change freeze" and custom["status"] == "info"
    # the requester's name never leaves the privacy module through the calendar
    rr = _by(f, "rights_request")[0]
    assert rr["title"] == "DSR-0091 · GDPR — Access (Art. 15)"
    assert "Secret Requester" not in str(f)


def test_status_is_derived_from_today(app_client, frozen):
    tid, h = _org(app_client)
    w = _world(app_client, h, tid)
    ev = {e["id"]: e["status"] for e in _feed(app_client, h)["events"]}
    assert ev[f"task_run:{w['run_overdue']}"] == "overdue"     # pending, due 10 Jun
    assert ev[f"task_run:{w['run_done']}"] == "done"
    assert ev[f"task_run:{w['run_soon']}"] == "due"            # 5 days out
    assert ev[f"task_run:{w['run_later']}"] == "upcoming"      # 14 days out
    assert ev[f"finding:{w['finding']}"] == "overdue"
    assert ev[f"treatment_action:{w['rta']}"] == "due"
    assert ev[f"document_review:{w['doc']}"] == "overdue"
    assert ev[f"risk_review:{w['risk']}"] == "upcoming"
    assert ev[f"certificate:{w['cert']}"] == "overdue"         # expired and still active
    assert ev[f"certificate:{w['cert_renewed']}"] == "done"
    assert ev[f"vendor_assessment:{w['tpa_old']}"] == "done"   # a newer assessment exists
    assert ev[f"rights_request:{w['rr']}"] == "due"
    assert ev[f"dpia_review:{w['dpia']}"] == "upcoming"
    assert ev[f"vapt_scan:{w['vapt']}"] == "info"
    assert ev[f"custom_event:{w['event']}"] == "info"
    assert ev[f"audit_period:{w['audit']}:start"] == "info"
    occ = [k for k in ev if k.startswith("occurrence:")][0]
    assert ev[occ] == "overdue"                                # PLANNED, due 11 Jun
    # the same overdue rule as the annual calendar, through its own reader
    annual = _ok(app_client.get("/api/compliance-calendar/occurrences", headers=h, params={"year": 2031}))
    assert annual["occurrences"][0]["effective_status"] == "OVERDUE"
    # marking it done moves it to done
    _ok(app_client.patch(f"/api/compliance-calendar/occurrences/{occ.split(':')[1]}", headers=h,
                         json={"status": "DONE"}))
    assert {e["id"]: e["status"] for e in _feed(app_client, h)["events"]}[occ] == "done"


def test_layer_and_status_filters(app_client, frozen):
    tid, h = _org(app_client)
    _world(app_client, h, tid)
    only_other = _feed(app_client, h, layers="other")
    assert only_other["layers"] == ["other"] and {e["layer"] for e in only_other["events"]} == {"other"}
    assert set(only_other["counts"]) == {"other"}
    two = _feed(app_client, h, layers="tasks,compliance")
    assert {e["layer"] for e in two["events"]} == {"tasks", "compliance"}
    overdue = _feed(app_client, h, status="overdue")
    assert overdue["events"] and {e["status"] for e in overdue["events"]} == {"overdue"}
    both = _feed(app_client, h, status="overdue,done")
    assert {e["status"] for e in both["events"]} == {"overdue", "done"}
    for bad in ({"layers": "secrets"}, {"status": "late"}):
        r = app_client.get(f"{BASE}/events", headers=h, params={**JUNE, **bad})
        assert r.status_code == 400, r.text


def test_range_is_bounded_and_validated(app_client, frozen):
    _tid, h = _org(app_client)
    get = lambda **p: app_client.get(f"{BASE}/events", headers=h, params=p)  # noqa: E731
    assert get(**{"from": "2031-01-01", "to": "2032-02-04"}).status_code == 200      # 400 days
    r = get(**{"from": "2031-01-01", "to": "2032-02-05"})                              # 401 days
    assert r.status_code == 400 and "400 days" in r.json()["detail"]
    assert get(**{"from": "2031-06-10", "to": "2031-06-09"}).status_code == 400
    assert get(**{"from": "2031-02-30", "to": "2031-03-01"}).status_code == 400
    assert get(**{"from": "2031-06-01"}).status_code == 422
    assert get(**{"from": "June", "to": "2031-06-30"}).status_code == 422
    one_day = _ok(get(**{"from": "2031-06-15", "to": "2031-06-15"}))
    assert one_day["events"] == []
    assert app_client.get(f"{BASE}/export.ics", headers=h,
                          params={"from": "2031-01-01", "to": "2032-12-31"}).status_code == 400


def test_a_range_across_years_reads_both_years_of_occurrences(app_client, frozen):
    _tid, h = _org(app_client)
    _ok(app_client.post("/api/compliance-calendar/activities", headers=h, json={
        "title": "Monthly log review", "activity_type": "Other", "start_date": "2031-11-05",
        "frequency": "MONTHLY", "interval_count": 1}), 201)
    f = _feed(app_client, h, **{"from": "2031-12-01", "to": "2032-01-31"})
    assert [e["start"] for e in _by(f, "occurrence")] == ["2031-12-05", "2032-01-05"]


def test_each_layer_is_capped_and_flags_truncation(app_client, frozen):
    from api.core.database import engine, tenant_scope
    from api.core.permissions import all_permissions
    from api.domain import cyber_calendar as cc
    tid, h = _org(app_client)
    _world(app_client, h, tid)
    with tenant_scope(tid), engine.connect() as c:
        f = cc.feed(c, tid, all_permissions(), "2031-06-01", "2031-06-30", TODAY, cap=2)
    assert f["counts"] == {"tasks": 2, "compliance": 2, "other": 2}
    assert f["truncated"] == {"tasks": True, "compliance": True, "other": True}
    assert cc.LAYER_CAP == 2000 and cc.MAX_RANGE_DAYS == 400


def test_a_linked_task_run_shows_once_as_its_occurrence(app_client, frozen):
    _tid, h = _org(app_client)
    _ok(app_client.post("/api/compliance-calendar/activities", headers=h, json={
        "title": "Quarterly VAPT", "activity_type": "VAPT", "start_date": "2031-06-20",
        "create_task": True}), 201)
    both = _feed(app_client, h)
    assert [e["title"] for e in both["events"]] == ["Quarterly VAPT"]
    assert both["events"][0]["source"] == "occurrence" and both["events"][0]["task_run_id"]
    # with the compliance layer off, the run is the only trace left, so it comes back
    tasks_only = _feed(app_client, h, layers="tasks")
    assert [e["source"] for e in tasks_only["events"]] == ["task_run"]


# ── permissions ─────────────────────────────────────────────────────────────────────────

def test_a_tasks_only_role_sees_only_the_tasks_module_sources(app_client, frozen):
    tid, h = _org(app_client)
    _world(app_client, h, tid)
    _custom_role(tid, "Calendar reader", [("tasks", "view")])
    rh, _ = _member_with_role(app_client, tid, "Calendar reader")
    f = _feed(app_client, rh)
    assert {e["source"] for e in f["events"]} == {"task_run", "occurrence", "custom_event"}
    assert set(f["sources"]) == {"task_run", "occurrence", "custom_event"}
    text = str(f)
    for secret in ("DSR-0091", "CCTV", "edge.example.com", "Monthly edge scan", "F-091",
                   "Cloud Host", "Ransomware", "Access control policy", "Bank audit"):
        assert secret not in text, secret
    ics = app_client.get(f"{BASE}/export.ics", headers=rh, params=JUNE).text
    assert "DSR-0091" not in ics and "edge.example.com" not in ics
    # adding one module brings back exactly its sources
    _custom_role(tid, "Calendar + privacy", [("tasks", "view"), ("privacy", "view")])
    ph, _ = _member_with_role(app_client, tid, "Calendar + privacy")
    assert {e["source"] for e in _feed(app_client, ph)["events"]} == {
        "task_run", "occurrence", "custom_event", "rights_request", "dpia_review"}


def test_the_feed_needs_tasks_view(app_client, frozen):
    tid, h = _org(app_client)
    _world(app_client, h, tid)
    _custom_role(tid, "Privacy only", [("privacy", "view")])
    ph, _ = _member_with_role(app_client, tid, "Privacy only")
    for path in ("/events", "/export.ics", "/custom-events"):
        assert app_client.get(f"{BASE}{path}", headers=ph, params=JUNE).status_code == 403, path
    assert app_client.get(f"{BASE}/events", params=JUNE).status_code == 401


def test_custom_event_writes_follow_the_tasks_permissions(app_client, frozen):
    tid, h = _org(app_client)
    eid = _ok(app_client.post(f"{BASE}/custom-events", headers=h,
                              json={"title": "Board meeting", "starts_on": "2031-06-16"}), 201)["id"]
    vh, _ = _member_with_role(app_client, tid, "Viewer")
    assert app_client.get(f"{BASE}/custom-events/{eid}", headers=vh).status_code == 200
    assert app_client.post(f"{BASE}/custom-events", headers=vh,
                           json={"title": "x", "starts_on": "2031-06-16"}).status_code == 403
    assert app_client.patch(f"{BASE}/custom-events/{eid}", headers=vh, json={"title": "y"}).status_code == 403
    assert app_client.delete(f"{BASE}/custom-events/{eid}", headers=vh).status_code == 403
    _custom_role(tid, "Calendar editor", [("tasks", "view"), ("tasks", "add"), ("tasks", "edit")])
    eh, _ = _member_with_role(app_client, tid, "Calendar editor")
    assert app_client.patch(f"{BASE}/custom-events/{eid}", headers=eh, json={"title": "y"}).status_code == 200
    assert app_client.delete(f"{BASE}/custom-events/{eid}", headers=eh).status_code == 403


# ── custom events ───────────────────────────────────────────────────────────────────────

def test_custom_event_crud(app_client, frozen):
    tid, h = _org(app_client)
    with _owner().begin() as c:
        pid = _ins(c, "people", tenant_id=tid, full_name="Event Owner",
                   email=f"ev-{uuid.uuid4().hex[:8]}@example.com")
    made = _ok(app_client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "  Diwali holiday ", "category": "Holiday", "starts_on": "2031-10-23",
        "ends_on": "2031-10-24", "owner_person_id": pid, "description": "Office closed"}), 201)
    eid = made["id"]
    assert (made["title"], made["category"], made["starts_on"], made["ends_on"], made["all_day"]) == \
        ("Diwali holiday", "Holiday", "2031-10-23", "2031-10-24", True)
    assert made["owner_name"] == "Event Owner" and made["visibility"] == "ORG"
    assert made["event"]["id"] == f"custom_event:{eid}"
    # a default category, and a date-time sent for an all-day event is cut to its day
    plain = _ok(app_client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "Town hall", "starts_on": "2031-06-16T00:00:00Z"}), 201)
    assert (plain["category"], plain["starts_on"], plain["ends_on"]) == ("Other", "2031-06-16", "2031-06-16")
    timed = _ok(app_client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "Board meeting", "category": "Board / management meeting", "all_day": False,
        "starts_on": "2031-06-17T10:00", "ends_on": "2031-06-17T12:30:00"}), 201)
    assert (timed["starts_on"], timed["ends_on"], timed["all_day"]) == ("2031-06-17T10:00", "2031-06-17T12:30", False)

    listed = _ok(app_client.get(f"{BASE}/custom-events", headers=h, params={"from": "2031-06-01", "to": "2031-06-30"}))
    assert [e["title"] for e in listed] == ["Town hall", "Board meeting"]
    assert len(_ok(app_client.get(f"{BASE}/custom-events", headers=h))) == 3

    # moving the start keeps the length; times survive on a timed event
    moved = _ok(app_client.patch(f"{BASE}/custom-events/{eid}", headers=h, json={"starts_on": "2031-11-11"}))
    assert (moved["starts_on"], moved["ends_on"]) == ("2031-11-11", "2031-11-12")
    tmoved = _ok(app_client.patch(f"{BASE}/custom-events/{timed['id']}", headers=h,
                                  json={"starts_on": "2031-06-18T09:00"}))
    assert (tmoved["starts_on"], tmoved["ends_on"]) == ("2031-06-18T09:00", "2031-06-18T12:30")
    cleared = _ok(app_client.patch(f"{BASE}/custom-events/{eid}", headers=h,
                                   json={"owner_person_id": None, "description": "", "category": ""}))
    assert (cleared["owner_person_id"], cleared["description"], cleared["category"]) == (None, None, "Other")
    # all-day → timed needs times
    assert app_client.patch(f"{BASE}/custom-events/{eid}", headers=h, json={"all_day": False}).status_code == 400
    timed_now = _ok(app_client.patch(f"{BASE}/custom-events/{eid}", headers=h, json={
        "all_day": False, "starts_on": "2031-11-11T09:00", "ends_on": "2031-11-11T17:00"}))
    assert timed_now["all_day"] is False

    assert _ok(app_client.delete(f"{BASE}/custom-events/{eid}", headers=h)) == {"ok": True}
    assert app_client.get(f"{BASE}/custom-events/{eid}", headers=h).status_code == 404
    assert app_client.delete(f"{BASE}/custom-events/{eid}", headers=h).status_code == 404
    with _owner().connect() as c:
        actions = c.execute(sqltext("SELECT action FROM activity_log WHERE entity_id=:i ORDER BY created_at"),
                            {"i": eid}).scalars().all()
    assert {"calendar.event_created", "calendar.event_updated", "calendar.event_deleted"} <= set(actions)


@pytest.mark.parametrize("body, needle", [
    ({"title": "", "starts_on": "2031-06-16"}, "title"),
    ({"title": "x", "starts_on": "2031-06-16", "ends_on": "2031-06-15"}, "before the start"),
    ({"title": "x", "starts_on": "2031-06-16", "all_day": False}, "start and end time"),
    ({"title": "x", "starts_on": "2031-06-16T10:00", "ends_on": "2031-06-16T09:00", "all_day": False},
     "before the start"),
    ({"title": "x", "starts_on": "16/06/2031"}, "YYYY-MM-DD"),
    ({"title": "x", "starts_on": "2031-02-30"}, "real calendar dates"),
    ({"title": "x", "starts_on": "2031-01-01", "ends_on": "2032-06-01"}, "366 days"),
    ({"title": "x" * 201, "starts_on": "2031-06-16"}, "too long"),
    ({"title": "x", "starts_on": "2031-06-16", "owner_person_id": "nobody"}, "owner"),
])
def test_custom_event_validation(app_client, frozen, body, needle):
    _tid, h = _org(app_client)
    r = app_client.post(f"{BASE}/custom-events", headers=h, json=body)
    assert r.status_code == 400 and needle in r.json()["detail"], r.text


def test_custom_event_rejects_unknown_fields(app_client, frozen):
    _tid, h = _org(app_client)
    r = app_client.post(f"{BASE}/custom-events", headers=h,
                        json={"title": "x", "starts_on": "2031-06-16", "visibility": "PUBLIC"})
    assert r.status_code == 422


def test_a_multi_day_event_shows_in_every_window_it_overlaps(app_client, frozen):
    _tid, h = _org(app_client)
    _ok(app_client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "Year-end freeze", "category": "Change freeze",
        "starts_on": "2031-12-20", "ends_on": "2032-01-05"}), 201)
    _ok(app_client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "Late meeting", "all_day": False,
        "starts_on": "2031-12-31T18:00", "ends_on": "2031-12-31T19:00"}), 201)
    dec = _feed(app_client, h, **{"from": "2031-12-31", "to": "2031-12-31"})
    assert [e["title"] for e in dec["events"]] == ["Year-end freeze", "Late meeting"]
    jan = _feed(app_client, h, **{"from": "2032-01-05", "to": "2032-01-10"})
    assert [e["title"] for e in jan["events"]] == ["Year-end freeze"]
    assert _feed(app_client, h, **{"from": "2032-01-06", "to": "2032-01-10"})["events"] == []


def test_new_org_gets_the_event_categories(app_client):
    _tid, h = _org(app_client)
    kinds = _ok(app_client.get("/api/lookups", headers=h, params={"kind": "calendar_event_category"}))["kinds"]
    assert [v["value"] for v in kinds["calendar_event_category"]["values"]] == [
        "Org event", "Change freeze", "Holiday", "Board / management meeting", "Training session", "Other"]


# ── ICS ─────────────────────────────────────────────────────────────────────────────────

def test_ics_export_is_valid_rfc5545(app_client, frozen):
    tid, h = _org(app_client)
    w = _world(app_client, h, tid)
    _ok(app_client.post(f"{BASE}/custom-events", headers=h, json={
        "title": "Board meeting, Q2; review", "all_day": False, "category": "Board / management meeting",
        "starts_on": "2031-06-17T10:00", "ends_on": "2031-06-17T12:30",
        "description": "Agenda: " + "risk appetite, " * 12}), 201)
    r = app_client.get(f"{BASE}/export.ics", headers=h, params=JUNE)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/calendar")
    assert "cyber-calendar-2031-06-01-to-2031-06-30.ics" in r.headers["content-disposition"]
    raw = r.content
    assert raw.endswith(b"\r\n") and b"\n" not in raw.replace(b"\r\n", b"")
    lines = raw.decode("utf-8").split("\r\n")[:-1]
    assert lines[0] == "BEGIN:VCALENDAR" and lines[-1] == "END:VCALENDAR"
    assert "VERSION:2.0" in lines and any(x.startswith("PRODID:") for x in lines)
    assert all(len(x.encode("utf-8")) <= 75 for x in lines)
    unfolded = re.sub(r"\r\n ", "", raw.decode("utf-8")).split("\r\n")
    n = len(_feed(app_client, h)["events"])
    assert unfolded.count("BEGIN:VEVENT") == unfolded.count("END:VEVENT") == n
    uids = [x for x in unfolded if x.startswith("UID:")]
    assert len(uids) == len(set(uids)) == n
    # all-day: DATE values with an exclusive end; the custom freeze ends 2 Jul → DTEND 3 Jul
    i = unfolded.index("SUMMARY:Change freeze — quarter close")
    block = unfolded[i - 4:i]
    assert "DTSTART;VALUE=DATE:20310628" in block and "DTEND;VALUE=DATE:20310703" in block
    # timed: floating local date-times; commas and semicolons escaped
    j = unfolded.index("SUMMARY:Board meeting\\, Q2\\; review")
    assert "DTSTART:20310617T100000" in unfolded[j - 4:j] and "DTEND:20310617T123000" in unfolded[j - 4:j]
    assert any(x.startswith("URL:") and x.endswith(f"/findings/view/{w['finding']}") for x in unfolded)
    assert "Secret Requester" not in raw.decode("utf-8")
    # layers narrow the export the same way as the feed
    other = app_client.get(f"{BASE}/export.ics", headers=h, params={**JUNE, "layers": "other"}).text
    assert other.count("BEGIN:VEVENT") == len(_feed(app_client, h, layers="other")["events"])
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM activity_log WHERE tenant_id=:t "
                                 "AND action='calendar.exported'"), {"t": tid}).scalar() >= 2


# ── what must not change ────────────────────────────────────────────────────────────────

def test_the_old_tasks_calendar_route_is_unchanged(app_client, frozen):
    tid, h = _org(app_client)
    w = _world(app_client, h, tid)
    rows = _ok(app_client.get("/api/tasks/calendar", headers=h, params={"month": "2031-06"}))
    assert {r["id"] for r in rows} == {w["run_overdue"], w["run_done"], w["run_soon"], w["run_later"]}
    assert set(rows[0]) == {"id", "due_at", "status", "title", "task_id"}


def test_the_reminder_link_still_opens_the_calendar(monkeypatch):
    """The emailed link keeps its 1.4.0 form, which the Tasks page maps to the year view."""
    from api.jobs import compliance_calendar as job
    monkeypatch.setattr("api.core.config.settings.public_base_url", "https://audit.example.com/")
    assert job._link(2031) == "https://audit.example.com/tasks?tab=annual&year=2031"
