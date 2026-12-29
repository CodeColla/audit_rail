"""#85 — employee access register: applications CRUD, grants and their append-only history, the
by-person / by-application / leavers views, CSV/xlsx import with reconcile, CSV (formula guard)
and PDF reports, campaigns built from the register, the REVOKE wiring (Decision 8: REVOKE ->
PENDING_REVOKE, actioned -> REVOKED, un-revoke -> ACTIVE) with CSV campaigns unchanged, the
daily expiry bell, the webhook, RBAC (`access_register` module), and no PII in activity_log.

Every account and email here is synthetic: example.com / example.org placeholders only."""

import datetime as dt
import io
import json
import uuid

import pytest
from openpyxl import Workbook
from sqlalchemy import text as sqltext

from tests.test_access_reviews import (_by_account, _csv, _decide, _entries, _h, _org, _owner,
                                       _person, _started, _upload)
from tests.test_rbac import _member_with_role

TODAY = dt.date.today()
PAST = (TODAY - dt.timedelta(days=10)).isoformat()
FUTURE = (TODAY + dt.timedelta(days=30)).isoformat()
OLD = (TODAY - dt.timedelta(days=200)).isoformat()
HEADER = "account_name,email,role,privilege_level,access_type,mfa_status,last_login,granted_at\n"


def _ok(r, code=200):
    assert r.status_code == code, (r.status_code, r.text)
    return r.json()


def _app(client, h, name=None, **over):
    body = {"name": name or f"App {uuid.uuid4().hex[:6]}", "category": "SaaS", "criticality": "HIGH"}
    body.update(over)
    return _ok(client.post("/api/access-register/applications", headers=h, json=body), 201)["id"]


def _grant(client, h, app_id, account, **over):
    body = {"application_id": app_id, "account_name": account}
    body.update(over)
    return _ok(client.post("/api/access-register/grants", headers=h, json=body), 201)["id"]


def _grants(client, h, app_id, **params):
    return {g["account_name"]: g for g in _ok(client.get(
        f"/api/access-register/applications/{app_id}/grants", headers=h, params=params))}


def _events(grant_id):
    with _owner().connect() as c:
        return [dict(r) for r in c.execute(sqltext(
            "SELECT kind, from_status, to_status, field_changes, access_review_entry_id, reason "
            "FROM application_access_events WHERE grant_id=:g ORDER BY created_at, seq"),
            {"g": grant_id}).mappings()]


def _file(*lines, header=HEADER):
    return (header + "".join(line + "\n" for line in lines)).encode()


def _import(client, h, app_id, data, *, preview=False, mark_missing=False, filename="export.csv"):
    files = {"file": (filename, io.BytesIO(data), "text/csv")}
    path = "/api/access-register/import/preview" if preview else "/api/access-register/import"
    kw = {} if preview else {"data": {"mark_missing": "true" if mark_missing else "false"}}
    return client.post(path, headers=h, params={"application_id": app_id}, files=files, **kw)


def _custom_role(tid, uid, perms, name=None):
    with _owner().begin() as c:
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,:n)"),
                  {"i": rid, "t": tid, "n": name or f"Custom {rid[:6]}"})
        for p in perms:
            m, a = p.split(".")
            c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES (:r,:m,:a)"),
                      {"r": rid, "m": m, "a": a})
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u AND tenant_id=:t"),
                  {"r": rid, "u": uid, "t": tid})


def _register_campaign(client, h, app_ids="all"):
    cid = _ok(client.post("/api/access-reviews", headers=h, json={"name": f"Reg {uuid.uuid4().hex[:6]}"}), 201)["id"]
    out = _ok(client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h,
                          json={"application_ids": app_ids}), 201)
    return cid, out


def _activity_details(tid):
    with _owner().connect() as c:
        return [(r[0], json.dumps(r[1])) for r in c.execute(sqltext(
            "SELECT action, detail FROM activity_log WHERE tenant_id=:t "
            "AND (action LIKE 'access_register.%' OR action LIKE 'access_review.%')"), {"t": tid})]


# ------------------------------------------------------------------ applications

def test_application_crud_unique_name_links_and_delete_rules(app_client):
    tid, h = _org(app_client)
    owner = _person(tid, "app.owner@example.com", "App Owner")
    with _owner().begin() as c:
        asset = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO assets (id,tenant_id,name) VALUES (:i,:t,'CRM server')"),
                  {"i": asset, "t": tid})
    aid = _app(app_client, h, "Payroll", business_owner_person_id=owner, asset_id=asset,
               auth_method="SSO", privileged_roles=["Payroll admin", " ", "Payroll admin"],
               review_frequency_months=6, last_reviewed_at=PAST)
    d = _ok(app_client.get(f"/api/access-register/applications/{aid}", headers=h))
    assert (d["name"], d["business_owner_name"], d["asset_name"], d["privileged_roles"]) == \
        ("Payroll", "App Owner", "CRM server", ["Payroll admin"])
    assert d["review_due"] and d["review_overdue"] is False and d["counts"]["active"] == 0
    # names are unique per organisation, case-insensitive
    r = app_client.post("/api/access-register/applications", headers=h, json={"name": "payroll"})
    assert r.status_code == 409
    for bad in [{"name": "x", "criticality": "HUGE"}, {"name": "x", "auth_method": "KERBEROS"},
                {"name": "x", "status": "GONE"}]:
        assert app_client.post("/api/access-register/applications", headers=h, json=bad).status_code == 400, bad
    assert app_client.post("/api/access-register/applications", headers=h,
                           json={"name": "x", "bogus": 1}).status_code == 422
    other_tid, _oh = _org(app_client)
    foreign = _person(other_tid, "foreign.owner@example.com")
    r = app_client.post("/api/access-register/applications", headers=h,
                        json={"name": "Foreign", "technical_owner_person_id": foreign})
    assert r.status_code == 400 and "owner" in r.json()["detail"]
    _ok(app_client.patch(f"/api/access-register/applications/{aid}", headers=h,
                         json={"description": "Runs payroll", "asset_id": None}))
    assert _ok(app_client.get(f"/api/access-register/applications/{aid}", headers=h))["asset_id"] is None
    # delete: refused once any access is recorded; retire instead
    _grant(app_client, h, aid, "jdoe")
    assert app_client.delete(f"/api/access-register/applications/{aid}", headers=h).status_code == 409
    _ok(app_client.patch(f"/api/access-register/applications/{aid}", headers=h, json={"status": "RETIRED"}))
    assert app_client.post("/api/access-register/grants", headers=h,
                           json={"application_id": aid, "account_name": "late"}).status_code == 409
    empty = _app(app_client, h, "Unused")
    _ok(app_client.delete(f"/api/access-register/applications/{empty}", headers=h))
    names = [a["name"] for a in _ok(app_client.get("/api/access-register/applications", headers=h))]
    assert names == ["Payroll"]
    assert [a["name"] for a in _ok(app_client.get("/api/access-register/applications?status=ACTIVE",
                                                  headers=h))] == []


# ------------------------------------------------------------------ grants and history

def test_grant_crud_writes_one_event_per_change_and_history_is_append_only(app_client):
    tid, h = _org(app_client)
    pid = _person(tid, "grace.placeholder@example.com", "Grace Placeholder")
    aid = _app(app_client, h, "Core banking", privileged_roles=["Teller supervisor"])
    gid = _grant(app_client, h, aid, "gplaceholder", email="Grace.Placeholder@example.com",
                 role="Teller", granted_at=OLD)
    g = _grants(app_client, h, aid)["gplaceholder"]
    assert (g["person_id"], g["person_name"], g["email"], g["status"], g["source"], g["privileged"]) == \
        (pid, "Grace Placeholder", "grace.placeholder@example.com", "ACTIVE", "MANUAL", False)
    # one live record per account per application, case-insensitive
    assert app_client.post("/api/access-register/grants", headers=h,
                           json={"application_id": aid, "account_name": "GPLACEHOLDER"}).status_code == 409
    for bad in [{"privilege_level": "GOD"}, {"access_type": "ROBOT"}, {"mfa_status": "MAYBE"},
                {"email": "not-an-email"}]:
        r = app_client.post("/api/access-register/grants", headers=h,
                            json={"application_id": aid, "account_name": "x", **bad})
        assert r.status_code == 400, bad
    assert app_client.post("/api/access-register/grants", headers=h,
                           json={"application_id": aid}).status_code == 400
    # an edit: one UPDATED event with the old and new value of each changed field only
    _ok(app_client.patch(f"/api/access-register/grants/{gid}", headers=h,
                         json={"role": "Teller supervisor", "mfa_status": "UNKNOWN", "reason": "Promoted"}))
    ev = _events(gid)
    assert [e["kind"] for e in ev] == ["CREATED", "UPDATED"]
    assert ev[1]["field_changes"] == {"role": ["Teller", "Teller supervisor"]} and ev[1]["reason"] == "Promoted"
    assert _grants(app_client, h, aid)["gplaceholder"]["privileged"] is True   # via privileged_roles
    # an edit that changes nothing writes nothing
    _ok(app_client.patch(f"/api/access-register/grants/{gid}", headers=h, json={"role": "Teller supervisor"}))
    assert len(_events(gid)) == 2
    # status by hand: ACTIVE <-> PENDING_REVOKE only
    assert app_client.patch(f"/api/access-register/grants/{gid}", headers=h,
                            json={"status": "REVOKED"}).status_code == 400
    _ok(app_client.patch(f"/api/access-register/grants/{gid}", headers=h,
                         json={"status": "PENDING_REVOKE", "reason": "Moving team"}))
    assert _events(gid)[-1]["to_status"] == "PENDING_REVOKE"
    assert app_client.post(f"/api/access-register/grants/{gid}/revoke", headers=h,
                           json={"reason": ""}).status_code == 422
    r = _ok(app_client.post(f"/api/access-register/grants/{gid}/revoke", headers=h,
                            json={"reason": "Removed in the admin console", "revoked_at": PAST}))
    assert r["status"] == "REVOKED" and r["revoked_at"] == PAST
    assert app_client.post(f"/api/access-register/grants/{gid}/revoke", headers=h,
                           json={"reason": "again"}).status_code == 409
    assert app_client.patch(f"/api/access-register/grants/{gid}", headers=h,
                            json={"role": "x"}).status_code == 409
    d = _ok(app_client.get(f"/api/access-register/grants/{gid}", headers=h))
    assert [e["kind"] for e in d["events"]] == ["CREATED", "UPDATED", "STATUS", "STATUS"]
    assert d["events"][-1]["actor_name"] == "Owner" and d["reviews"] == []
    # the same account can be granted again once the old record is revoked
    _grant(app_client, h, aid, "gplaceholder")
    with _owner().connect() as c, pytest.raises(Exception, match="append-only"):
        c.execute(sqltext("UPDATE application_access_events SET reason='x' WHERE grant_id=:g"), {"g": gid})
    with _owner().connect() as c, pytest.raises(Exception):
        c.execute(sqltext("UPDATE application_access_grants SET status='REVOKED', revoked_at=NULL "
                          "WHERE id=:g"), {"g": gid})


def test_by_person_and_by_application_views(app_client):
    tid, h = _org(app_client)
    pid = _person(tid, "multi.app@example.com", "Multi App")
    a1, a2 = _app(app_client, h, "Alpha"), _app(app_client, h, "Beta")
    g1 = _grant(app_client, h, a1, "multi", person_id=pid, privilege_level="ADMIN")
    _grant(app_client, h, a2, "multi.app", person_id=pid)
    _grant(app_client, h, a2, "svc-backup", access_type="SERVICE_ACCOUNT")
    _ok(app_client.post(f"/api/access-register/grants/{g1}/revoke", headers=h, json={"reason": "x"}))
    v = _ok(app_client.get(f"/api/access-register/people/{pid}/grants", headers=h))
    assert (v["person"]["full_name"], v["person"]["inactive"], v["applications"], v["live_grants"]) == \
        ("Multi App", False, 1, 1)
    assert sorted((g["application_name"], g["status"]) for g in v["grants"]) == \
        [("Alpha", "REVOKED"), ("Beta", "ACTIVE")]
    by_app = _grants(app_client, h, a2)
    assert set(by_app) == {"multi.app", "svc-backup"} and by_app["svc-backup"]["person_id"] is None
    assert set(_grants(app_client, h, a2, q="SVC")) == {"svc-backup"}
    assert set(_grants(app_client, h, a1, status="REVOKED")) == {"multi"}
    apps = {a["name"]: a for a in _ok(app_client.get("/api/access-register/applications", headers=h))}
    assert apps["Alpha"]["counts"] == {"active": 0, "pending_revoke": 0, "privileged": 0,
                                       "unmatched": 0, "expired": 0}
    assert apps["Beta"]["counts"]["active"] == 2 and apps["Beta"]["counts"]["unmatched"] == 0
    s = _ok(app_client.get("/api/access-register/summary", headers=h))
    assert (s["applications"], s["active_grants"], s["leavers"]) == (2, 2, 0)
    ppl = _ok(app_client.get("/api/access-register/people", headers=h))
    assert ppl["unmatched"] == 1
    assert [(p["full_name"], p["applications"], p["live_grants"]) for p in ppl["people"]] == [("Multi App", 1, 1)]
    assert app_client.get(f"/api/access-register/people/{uuid.uuid4()}/grants", headers=h).status_code == 404


def test_leavers_are_inactive_people_or_past_contract_end_with_live_access(app_client):
    tid, h = _org(app_client)
    gone = _person(tid, "gone@example.com", "Gone Person", state="INACTIVE")
    ended = _person(tid, "ended@example.com", "Ended Contract", contract_end=PAST)
    staying = _person(tid, "staying@example.com", "Staying", contract_end=FUTURE)
    aid = _app(app_client, h, "Mail")
    _grant(app_client, h, aid, "gone", person_id=gone)
    _grant(app_client, h, aid, "ended", person_id=ended)
    _grant(app_client, h, aid, "staying", person_id=staying)
    revoked = _grant(app_client, h, aid, "gone-old", person_id=gone)
    _ok(app_client.post(f"/api/access-register/grants/{revoked}/revoke", headers=h, json={"reason": "x"}))
    rows = _ok(app_client.get("/api/access-register/leavers", headers=h))
    assert sorted(r["account_name"] for r in rows) == ["ended", "gone"]
    assert all(r["person_inactive"] for r in rows)
    v = _ok(app_client.get(f"/api/access-register/people/{ended}/grants", headers=h))
    assert v["person"]["inactive"] is True
    assert _ok(app_client.get("/api/access-register/summary", headers=h))["leavers"] == 2


# ------------------------------------------------------------------ import and reconcile

def test_template_is_an_xlsx_with_the_import_columns(app_client):
    from openpyxl import load_workbook
    _tid, h = _org(app_client)
    r = app_client.get("/api/access-register/import/template.xlsx", headers=h)
    assert r.status_code == 200 and r.content[:2] == b"PK"
    ws = load_workbook(io.BytesIO(r.content)).active
    assert [c.value for c in ws[1]][:4] == ["account_name", "email", "role", "privilege_level"]


def test_import_reconciles_new_changed_unchanged_and_missing(app_client):
    tid, h = _org(app_client)
    pid = _person(tid, "matched.one@example.com", "Matched One")
    aid = _app(app_client, h, "Ledger")
    keep = _grant(app_client, h, aid, "keeper", email="keeper@example.org", role="Viewer")
    change = _grant(app_client, h, aid, "changer", role="Viewer", mfa_status="DISABLED")
    gone = _grant(app_client, h, aid, "leaver", role="Viewer")
    already = _grant(app_client, h, aid, "pending", role="Viewer")
    _ok(app_client.patch(f"/api/access-register/grants/{already}", headers=h, json={"status": "PENDING_REVOKE"}))
    data = _file("keeper,keeper@example.org,Viewer,,,unknown,,",
                 "CHANGER,,Approver,privileged,,enabled,,",
                 f"newbie,Matched.One@example.com,Viewer,admin,user,disabled,{OLD},2026-01-15",
                 ",nobody@example.org,Viewer,,service,,,")
    p = _ok(_import(app_client, h, aid, data, preview=True))
    assert (p["new"], p["changed"], p["unchanged"], p["invalid"], p["matched"]) == (2, 1, 1, 0, 1)
    rows = {r["account_name"]: r for r in p["rows"]}
    assert rows["CHANGER"]["changes"] == {"role": ["Viewer", "Approver"],
                                          "privilege_level": ["STANDARD", "PRIVILEGED"],
                                          "mfa_status": ["DISABLED", "ENABLED"],
                                          "account_name": ["changer", "CHANGER"]}
    assert rows["newbie"]["person_id"] == pid and rows["newbie"]["privilege_level"] == "ADMIN"
    assert {f["code"] for f in rows["newbie"]["flags"]} == {"ADMIN_NO_MFA", "DORMANT_90D"}
    assert rows["nobody@example.org"]["access_type"] == "SERVICE_ACCOUNT"
    assert {f["code"] for f in rows["nobody@example.org"]["flags"]} == {"ORPHANED"}
    assert sorted((m["account_name"], m["proposed"]) for m in p["missing"]) == \
        [("leaver", "PENDING_REVOKE"), ("pending", None)]
    # the preview wrote nothing
    assert set(_grants(app_client, h, aid)) == {"keeper", "changer", "leaver", "pending"}
    out = _ok(_import(app_client, h, aid, data, mark_missing=True), 201)
    assert out == {"created": 2, "updated": 1, "unchanged": 1, "missing": 2,
                   "marked_pending_revoke": 1, "matched": 1}
    gs = _grants(app_client, h, aid)
    assert gs["leaver"]["status"] == "PENDING_REVOKE" and gs["pending"]["status"] == "PENDING_REVOKE"
    assert gs["newbie"]["source"] == "IMPORT" and gs["newbie"]["person_id"] == pid
    assert gs["CHANGER"]["role"] == "Approver" and gs["keeper"]["email"] == "keeper@example.org"
    assert [e["kind"] for e in _events(change)] == ["CREATED", "UPDATED"]
    assert _events(keep)[-1]["kind"] == "CREATED"
    assert _events(gone)[-1]["reason"] == "Not in the imported account list"
    # a second import of the same file changes nothing
    again = _ok(_import(app_client, h, aid, data, mark_missing=True), 201)
    assert (again["created"], again["updated"], again["marked_pending_revoke"]) == (0, 0, 0)
    # a file without a column never blanks that field
    _ok(_import(app_client, h, aid, _file("keeper", header="account_name\n")), 201)
    assert _grants(app_client, h, aid)["keeper"]["email"] == "keeper@example.org"


def test_import_is_all_or_nothing_and_reads_xlsx(app_client):
    _tid, h = _org(app_client)
    aid = _app(app_client, h, "Wiki")
    bad = _file("ok1,,,,,,,", "dup,,,,,,,", "DUP,,,,,,,", "x,not-an-email,,,,,,",
                "y,,,god,,,,", f"z,,,,,,{FUTURE},")
    p = _ok(_import(app_client, h, aid, bad, preview=True))
    assert p["invalid"] == 4
    r = _import(app_client, h, aid, bad)
    assert r.status_code == 400 and "nothing was imported" in r.json()["detail"]
    assert _grants(app_client, h, aid) == {}
    for data, needle in [(b"foo,bar\n1,2\n", "account_name or email"), (b"account_name\n", "no data rows")]:
        r = _import(app_client, h, aid, data, preview=True)
        assert r.status_code == 400 and needle in r.json()["detail"], r.text
    wb = Workbook()
    ws = wb.active
    ws.append(["Username", "Email Address", "Roles", "is_admin", "MFA"])
    ws.append(["xl-user", "xl@example.com", "Editor", "yes", "on"])
    buf = io.BytesIO()
    wb.save(buf)
    out = _ok(_import(app_client, h, aid, buf.getvalue(), filename="export.xlsx"), 201)
    assert out["created"] == 1
    g = _grants(app_client, h, aid)["xl-user"]
    assert (g["role"], g["privilege_level"], g["mfa_status"]) == ("Editor", "ADMIN", "ENABLED")


def test_import_needs_edit_to_change_or_mark_existing_records(app_client):
    tid, oh = _org(app_client)
    aid = _app(app_client, oh, "Ticketing")
    _grant(app_client, oh, aid, "existing", role="Agent")
    h, uid = _member_with_role(app_client, tid, "Viewer")
    _custom_role(tid, uid, ["access_register.view", "access_register.add"])
    assert _import(app_client, h, aid, _file("fresh,,,,,,,"), preview=True).status_code == 200
    assert _import(app_client, h, aid, _file("existing,,Lead,,,,,")).status_code == 403
    assert _import(app_client, h, aid, _file("fresh,,,,,,,"), mark_missing=True).status_code == 403
    assert _import(app_client, h, aid, _file("existing,,Agent,,,,,", "fresh,,,,,,,")).status_code == 201


# ------------------------------------------------------------------ reports

def test_csv_report_guards_formulas_and_pdf_renders(app_client):
    tid, h = _org(app_client)
    aid = _app(app_client, h, "=Danger app")
    _grant(app_client, h, aid, "+cmd", role="@SUM(A1)", notes="-1")
    _grant(app_client, h, aid, "plain", role="Viewer")
    gone = _grant(app_client, h, aid, "old", role="Viewer")
    _ok(app_client.post(f"/api/access-register/grants/{gone}/revoke", headers=h, json={"reason": "x"}))
    r = app_client.get("/api/access-register/report.csv", headers=h, params={"application_id": aid})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    body = r.content.decode("utf-8-sig")
    assert "'=Danger app" in body and "'+cmd" in body and "'@SUM(A1)" in body
    assert "plain" in body and ",old," not in body
    full = app_client.get("/api/access-register/report.csv", headers=h,
                          params={"include_revoked": "true"}).content.decode("utf-8-sig")
    assert ",old," in full
    pdf = app_client.get("/api/access-register/report.pdf", headers=h, params={"application_id": aid})
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    pid = _person(tid, "report.person@example.com", "Report Person")
    _grant(app_client, h, aid, "rp", person_id=pid)
    assert app_client.get("/api/access-register/report.pdf", headers=h,
                          params={"person_id": pid}).content[:4] == b"%PDF"
    assert app_client.get("/api/access-register/report.csv", headers=h,
                          params={"application_id": str(uuid.uuid4())}).status_code == 404
    with _owner().connect() as c:
        n = c.execute(sqltext("SELECT count(*) FROM activity_log WHERE tenant_id=:t "
                              "AND action='access_register.report_exported'"), {"t": tid}).scalar()
    assert n == 4


# ------------------------------------------------------------------ access reviews integration

def _register_world(client, h, tid):
    pid = _person(tid, "reviewed.person@example.com", "Reviewed Person")
    left = _person(tid, "left.person@example.com", "Left Person", state="INACTIVE")
    aid = _app(client, h, "Finance ERP")
    grants = {
        "rperson": _grant(client, h, aid, "rperson", person_id=pid, role="Clerk", mfa_status="ENABLED",
                          last_login=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
        "radmin": _grant(client, h, aid, "radmin", email="r.admin@example.org", privilege_level="ADMIN",
                         mfa_status="DISABLED"),
        "rleft": _grant(client, h, aid, "rleft", person_id=left, role="Clerk", mfa_status="ENABLED"),
        "svc-sync": _grant(client, h, aid, "svc-sync", access_type="SERVICE_ACCOUNT", mfa_status="ENABLED"),
    }
    gone = _grant(client, h, aid, "rgone")
    _ok(client.post(f"/api/access-register/grants/{gone}/revoke", headers=h, json={"reason": "x"}))
    return aid, grants


def test_from_register_builds_sources_entries_flags_and_links(app_client):
    tid, h = _org(app_client)
    aid, grants = _register_world(app_client, h, tid)
    empty = _app(app_client, h, "No access yet")
    cid, out = _register_campaign(app_client, h, [aid])
    assert out == {"sources": 1, "created": 4, "matched": 2, "flagged": 3, "skipped_applications": 0}
    d = _ok(app_client.get(f"/api/access-reviews/{cid}", headers=h))
    src = d["sources"][0]
    assert (src["name"], src["connector_ref"], src["source_file_id"], src["entry_count"]) == \
        ("Finance ERP", f"register:{aid}", None, 4)
    es = _by_account(_entries(app_client, h, cid))
    assert set(es) == {"rperson", "r.admin@example.org", "rleft", "svc-sync"}   # never the revoked one
    assert {f["code"] for f in es["r.admin@example.org"]["flags"]} == {"ORPHANED", "ADMIN_NO_MFA"}
    assert es["r.admin@example.org"]["is_admin"] is True
    assert {f["code"] for f in es["rleft"]["flags"]} == {"INACTIVE_PERSON"}
    assert es["svc-sync"]["account_type"] == "SERVICE_ACCOUNT"
    assert es["rperson"]["roles"] == ["Clerk"] and es["rperson"]["flags"] == []
    with _owner().connect() as c:
        links = dict(c.execute(sqltext("SELECT entry_id, grant_id FROM application_access_review_links "
                                       "WHERE tenant_id=:t"), {"t": tid}).all())
    assert {links[e["id"]] for e in es.values()} == set(grants.values())
    # the uploaded-file route has nothing to serve for a register source
    assert app_client.get(f"/api/access-reviews/{cid}/sources/{src['id']}/file", headers=h).status_code == 404
    # the same application twice is refused; "all" skips what is already there
    r = app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h,
                        json={"application_ids": [aid]})
    assert r.status_code == 409
    r = app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h,
                        json={"application_ids": "all"})
    assert r.status_code == 409   # only the empty application is left
    for bad in [{"application_ids": []}, {"application_ids": "some"}]:
        assert app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h,
                               json=bad).status_code == 400
    assert app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h,
                           json={"application_ids": [str(uuid.uuid4())]}).status_code == 404
    _ok(app_client.patch(f"/api/access-register/applications/{empty}", headers=h, json={"status": "RETIRED"}))
    assert app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h,
                           json={"application_ids": [empty]}).status_code == 409
    # a draft source from the register can be removed like any other (links cascade)
    _ok(app_client.delete(f"/api/access-reviews/{cid}/sources/{src['id']}", headers=h))
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM application_access_review_links WHERE tenant_id=:t"),
                         {"t": tid}).scalar() == 0
    # start, then add more from the register while in progress; closed reviews refuse
    cid2, out2 = _register_campaign(app_client, h, "all")
    assert out2["created"] == 4
    _ok(app_client.post(f"/api/access-reviews/{cid2}/start", headers=h))
    _ok(app_client.post(f"/api/access-reviews/{cid2}/cancel", headers=h))
    assert app_client.post(f"/api/access-reviews/{cid2}/sources/from-register", headers=h,
                           json={"application_ids": "all"}).status_code == 409


def test_revoke_decision_moves_the_grant_and_actioning_revokes_it(app_client):
    tid, h = _org(app_client)
    ep = _ok(app_client.post("/api/webhooks", headers=h, json={
        "url": "https://ex.invalid/h", "description": "reg", "event_types": ["access_grant.revoked"]}), 201)
    aid, grants = _register_world(app_client, h, tid)
    cid, _out = _register_campaign(app_client, h, [aid])
    _ok(app_client.post(f"/api/access-reviews/{cid}/start", headers=h))
    es = _by_account(_entries(app_client, h, cid))
    e_admin, e_person = es["r.admin@example.org"]["id"], es["rperson"]["id"]
    g_admin, g_person = grants["radmin"], grants["rperson"]

    r = _ok(_decide(app_client, h, cid, e_admin, "REVOKE", note="Orphaned admin"))
    assert r["grant_status"] == "PENDING_REVOKE"
    assert _grants(app_client, h, aid)["radmin"]["status"] == "PENDING_REVOKE"
    last = _events(g_admin)[-1]
    assert (last["kind"], last["from_status"], last["to_status"], last["access_review_entry_id"],
            last["reason"]) == ("STATUS", "ACTIVE", "PENDING_REVOKE", e_admin, "Orphaned admin")
    # deciding REVOKE again changes nothing on the grant (no empty event)
    n = len(_events(g_admin))
    assert _ok(_decide(app_client, h, cid, e_admin, "REVOKE", note="Still"))["grant_status"] is None
    assert len(_events(g_admin)) == n

    # un-revoke before it is actioned: back to ACTIVE
    _ok(_decide(app_client, h, cid, e_person, "REVOKE", note="Check"))
    r = _ok(_decide(app_client, h, cid, e_person, "APPROVED", note=None))
    assert r["grant_status"] == "ACTIVE"
    assert _grants(app_client, h, aid)["rperson"]["status"] == "ACTIVE"
    assert [e["to_status"] for e in _events(g_person) if e["kind"] == "STATUS"] == ["PENDING_REVOKE", "ACTIVE"]

    for acct in ("rleft", "svc-sync"):
        _ok(_decide(app_client, h, cid, es[acct]["id"], "APPROVED"))
    assert _ok(app_client.post(f"/api/access-reviews/{cid}/complete", headers=h))["status"] == "PENDING_ACTIONS"
    r = _ok(app_client.post(f"/api/access-reviews/{cid}/entries/{e_admin}/revoke-actioned", headers=h,
                            json={"note": "Removed in the ERP console"}))
    assert (r["campaign_status"], r["grant_status"]) == ("COMPLETED", "REVOKED")
    g = _grants(app_client, h, aid, status="REVOKED")["radmin"]
    assert g["revoked_at"] == r["revocation_actioned_at"]
    last = _events(g_admin)[-1]
    assert (last["to_status"], last["access_review_entry_id"], last["reason"]) == \
        ("REVOKED", e_admin, "Removed in the ERP console")
    d = _ok(app_client.get(f"/api/access-register/grants/{g_admin}", headers=h))
    assert d["reviews"][0]["campaign_id"] == cid and d["reviews"][0]["decision"] == "REVOKE"
    # the person view shows it revoked; the application counts the review
    v = _ok(app_client.get("/api/access-register/applications", headers=h))
    assert next(a for a in v if a["id"] == aid)["last_review"]
    # still no task (Decision 8), the webhook carries ids only
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM tasks WHERE tenant_id=:t"), {"t": tid}).scalar() == 0
        rows = c.execute(sqltext("SELECT event_type, payload FROM webhook_deliveries WHERE endpoint_id=:e"),
                         {"e": ep["id"]}).all()
    revoked = [json.loads(p)["data"] for et, p in rows if et == "access_grant.revoked"]
    assert len(revoked) == 2   # the "rgone" set-up revoke, then this one
    mine = next(x for x in revoked if x["grant_id"] == g_admin)
    assert mine == {"grant_id": g_admin, "application_id": aid, "person_id": None,
                    "access_review_entry_id": e_admin, "campaign_id": cid}
    assert "example.org" not in json.dumps(revoked) and "radmin" not in json.dumps(revoked)


def test_unrevoke_never_withdraws_a_pending_revoke_someone_else_set(app_client):
    tid, h = _org(app_client)
    aid, grants = _register_world(app_client, h, tid)
    cid, _out = _register_campaign(app_client, h, [aid])
    _ok(app_client.post(f"/api/access-reviews/{cid}/start", headers=h))
    es = _by_account(_entries(app_client, h, cid))
    # set by hand in the register (an import reconcile is the same path)
    _ok(app_client.patch(f"/api/access-register/grants/{grants['rleft']}", headers=h,
                         json={"status": "PENDING_REVOKE", "reason": "Leaver"}))
    assert _ok(_decide(app_client, h, cid, es["rleft"]["id"], "REVOKE", note="Leaver"))["grant_status"] is None
    assert _ok(_decide(app_client, h, cid, es["rleft"]["id"], "DEFER", note="Later"))["grant_status"] is None
    assert _grants(app_client, h, aid)["rleft"]["status"] == "PENDING_REVOKE"
    # revoked in the register while the review runs: the decision no longer touches it
    _ok(app_client.post(f"/api/access-register/grants/{grants['svc-sync']}/revoke", headers=h,
                        json={"reason": "Decommissioned"}))
    assert _ok(_decide(app_client, h, cid, es["svc-sync"]["id"], "REVOKE", note="x"))["grant_status"] is None
    r = _ok(app_client.post(f"/api/access-reviews/{cid}/entries/{es['svc-sync']['id']}/revoke-actioned",
                            headers=h, json={"note": "done"}))
    assert r["grant_status"] is None


def test_csv_sourced_campaigns_behave_exactly_as_before(app_client):
    """Existing-behaviour regression: a CSV entry whose account also exists in the register is
    not linked, so its decisions never touch the register."""
    tid, h = _org(app_client)
    aid = _app(app_client, h, "Cloud console")
    gid = _grant(app_client, h, aid, "a@example.com", email="a@example.com")
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    eid = rows["a@example.com"]["id"]
    r = _ok(_decide(app_client, h, cid, eid, "REVOKE", note="x"))
    assert r["grant_status"] is None
    _ok(app_client.post(f"/api/access-reviews/{cid}/complete", headers=h))
    r = _ok(app_client.post(f"/api/access-reviews/{cid}/entries/{eid}/revoke-actioned", headers=h,
                            json={"note": "removed"}))
    assert r["campaign_status"] == "COMPLETED" and r["grant_status"] is None
    assert _grants(app_client, h, aid)["a@example.com"]["status"] == "ACTIVE"
    assert [e["kind"] for e in _events(gid)] == ["CREATED"]
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM application_access_review_links WHERE tenant_id=:t"),
                         {"t": tid}).scalar() == 0
    # mixing both kinds of source in one campaign is fine
    cid2 = _ok(app_client.post("/api/access-reviews", headers=h, json={"name": "Mixed"}), 201)["id"]
    assert _upload(app_client, h, cid2, _csv("b@example.com,,V,no,enabled,user,")).status_code == 201
    _ok(app_client.post(f"/api/access-reviews/{cid2}/sources/from-register", headers=h,
                        json={"application_ids": [aid]}), 201)
    assert len(_ok(app_client.get(f"/api/access-reviews/{cid2}", headers=h))["sources"]) == 2


# ------------------------------------------------------------------ the daily expiry job

def test_expired_access_rings_the_owner_once_per_expiry_date(app_client):
    from api.core.database import engine, tenant_scope
    from api.jobs import access_register as job
    tid, h = _org(app_client)
    me = _ok(app_client.get("/api/auth/me", headers=h))
    with _owner().begin() as c:
        owner_uid = me["user_id"]
        pid = c.execute(sqltext("SELECT id FROM people WHERE tenant_id=:t AND user_id=:u"),
                        {"t": tid, "u": owner_uid}).scalar()
    if not pid:
        pid = _person(tid, "expiry.owner@example.com", "Expiry Owner")
    aid = _app(app_client, h, "Contractor VPN", technical_owner_person_id=pid)
    g1 = _grant(app_client, h, aid, "temp1", access_type="TEMPORARY", expires_at=PAST)
    _grant(app_client, h, aid, "temp2", access_type="TEMPORARY", expires_at=PAST)
    _grant(app_client, h, aid, "later", expires_at=FUTURE)

    def run():
        with tenant_scope(tid), engine.begin() as c:
            return job.run_for_tenant(c, tid)

    def bells():
        with _owner().connect() as c:
            return c.execute(sqltext("SELECT title, entity_type, entity_id FROM notifications "
                                     "WHERE tenant_id=:t AND type='access_grant_expired'"), {"t": tid}).all()

    assert run() == {"grants": 2, "notified": 1}
    b = bells()
    assert len(b) == 1 and b[0][1:] == ("application", aid) and "2 expired" in b[0][0]
    assert run() == {"grants": 0, "notified": 0} and len(bells()) == 1
    # extending re-arms; a revoked one never rings
    _ok(app_client.patch(f"/api/access-register/grants/{g1}", headers=h,
                         json={"expires_at": (TODAY - dt.timedelta(days=1)).isoformat()}))
    assert run() == {"grants": 1, "notified": 1}
    _ok(app_client.post(f"/api/access-register/grants/{g1}/revoke", headers=h, json={"reason": "x"}))
    _ok(app_client.patch(f"/api/access-register/grants/{_grants(app_client, h, aid)['temp2']['id']}",
                         headers=h, json={"expires_at": (TODAY - dt.timedelta(days=2)).isoformat()}))
    assert run() == {"grants": 1, "notified": 1}
    assert [k for k in ("EXPIRY_NOTIFIED",) if k in {e["kind"] for e in _events(g1)}] == ["EXPIRY_NOTIFIED"]
    assert any(j[0].__name__ == "run_daily" and j[1]["hour"] == 6 and j[1]["minute"] == 30 for j in job.JOBS)
    # the scheduler entry point runs every tenant without raising
    job.run_daily()


def test_expired_access_without_an_owner_login_rings_the_super_admin(app_client):
    from api.core.database import engine, tenant_scope
    from api.jobs import access_register as job
    tid, h = _org(app_client)
    aid = _app(app_client, h, "Orphan app")
    _grant(app_client, h, aid, "old-temp", expires_at=PAST)
    with tenant_scope(tid), engine.begin() as c:
        assert job.run_for_tenant(c, tid)["notified"] == 1
    with _owner().connect() as c:
        su = c.execute(sqltext("SELECT super_admin_user_id FROM tenants WHERE id=:t"), {"t": tid}).scalar()
        assert c.execute(sqltext("SELECT user_id FROM notifications WHERE tenant_id=:t "
                                 "AND type='access_grant_expired'"), {"t": tid}).scalar() == su


# ------------------------------------------------------------------ RBAC

def test_system_roles_carry_the_module_like_access_reviews(app_client):
    from api.core.permissions import MODULE_LABELS, MODULES, SYSTEM_ROLES
    assert MODULES["access_register"] == ("view", "add", "edit", "delete")
    assert MODULE_LABELS["access_register"] == "Access register"
    perms = {name: {a for m, a in spec["permissions"]() if m == "access_register"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}
    from api.core.webhooks import EVENT_TYPES
    from api.domain.vocabularies import KINDS
    assert "access_grant.revoked" in EVENT_TYPES
    assert KINDS["application_category"][1][0] == "Business app"


def test_rbac_matrix_for_system_roles(app_client):
    tid, oh = _org(app_client)
    aid = _app(app_client, oh, "Matrix app")
    gid = _grant(app_client, oh, aid, "matrix")
    vh, _ = _member_with_role(app_client, tid, "Viewer")
    eh, _ = _member_with_role(app_client, tid, "Editor")
    ah, _ = _member_with_role(app_client, tid, "Admin")
    reads = ["/api/access-register/summary", "/api/access-register/applications",
             f"/api/access-register/applications/{aid}", f"/api/access-register/applications/{aid}/grants",
             f"/api/access-register/grants/{gid}", "/api/access-register/leavers",
             "/api/access-register/report.csv", "/api/access-register/report.pdf"]
    for h in (vh, eh, ah):
        for path in reads:
            assert app_client.get(path, headers=h).status_code == 200, path
    assert app_client.get("/api/access-register/import/template.xlsx", headers=vh).status_code == 403
    for method, path, kw in [
        ("post", "/api/access-register/applications", {"json": {"name": "V"}}),
        ("patch", f"/api/access-register/applications/{aid}", {"json": {"description": "x"}}),
        ("delete", f"/api/access-register/applications/{aid}", {}),
        ("post", "/api/access-register/grants", {"json": {"application_id": aid, "account_name": "v"}}),
        ("patch", f"/api/access-register/grants/{gid}", {"json": {"role": "x"}}),
        ("post", f"/api/access-register/grants/{gid}/revoke", {"json": {"reason": "x"}}),
    ]:
        r = getattr(app_client, method)(path, headers=vh, **kw)
        assert r.status_code == 403 and "Access register" in r.json()["detail"], (path, r.text)
    # Editor: add and edit, never delete
    eapp = _app(app_client, eh, "Editor app")
    _grant(app_client, eh, eapp, "e1")
    _ok(app_client.patch(f"/api/access-register/applications/{eapp}", headers=eh, json={"description": "x"}))
    assert app_client.delete(f"/api/access-register/applications/{eapp}", headers=eh).status_code == 403
    empty = _app(app_client, ah, "Admin app")
    _ok(app_client.delete(f"/api/access-register/applications/{empty}", headers=ah))


def test_launching_from_the_register_needs_both_modules(app_client):
    tid, oh = _org(app_client)
    aid = _app(app_client, oh, "Two modules")
    _grant(app_client, oh, aid, "acct")
    cid = _ok(app_client.post("/api/access-reviews", headers=oh, json={"name": "Perm check"}), 201)["id"]
    body = {"application_ids": [aid]}
    # access_reviews.edit without access_register.view cannot pull the register
    h1, u1 = _member_with_role(app_client, tid, "Viewer")
    _custom_role(tid, u1, ["access_reviews.view", "access_reviews.add", "access_reviews.edit"])
    r = app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h1, json=body)
    assert r.status_code == 403 and "Access register" in r.json()["detail"]
    # the register alone cannot add to a review
    h2, u2 = _member_with_role(app_client, tid, "Viewer")
    _custom_role(tid, u2, ["access_register.view", "access_register.edit"])
    r = app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=h2, json=body)
    assert r.status_code == 403 and "Access reviews" in r.json()["detail"]
    assert app_client.post("/api/access-reviews", headers=h2, json={"name": "x"}).status_code == 403
    # the system Editor holds both
    eh, _ = _member_with_role(app_client, tid, "Editor")
    _ok(app_client.post(f"/api/access-reviews/{cid}/sources/from-register", headers=eh, json=body), 201)
    # a role without the module: 403 on every register route
    h3, u3 = _member_with_role(app_client, tid, "Viewer")
    _custom_role(tid, u3, ["people.view"])
    for path in ["/api/access-register/applications", "/api/access-register/leavers",
                 f"/api/access-register/applications/{aid}/grants"]:
        assert app_client.get(path, headers=h3).status_code == 403, path


def test_api_token_scopes(app_client):
    _tid, oh = _org(app_client)
    aid = _app(app_client, oh, "Token app")
    r = _ok(app_client.post("/api/api-tokens", headers=oh,
                            json={"name": "reg", "permissions": ["access_register.view"]}), 201)
    th = {"Authorization": f"Bearer {r['token']}"}
    assert app_client.get(f"/api/access-register/applications/{aid}/grants", headers=th).status_code == 200
    assert app_client.post("/api/access-register/grants", headers=th,
                           json={"application_id": aid, "account_name": "t"}).status_code == 403


# ------------------------------------------------------------------ PII

def test_activity_log_holds_ids_and_counts_never_account_names_or_emails(app_client):
    tid, h = _org(app_client)
    aid, grants = _register_world(app_client, h, tid)
    _ok(_import(app_client, h, aid, _file("pii-import-acct,pii.import@example.org,Clerk,,,,,"),
                mark_missing=True), 201)
    _ok(app_client.patch(f"/api/access-register/grants/{grants['rperson']}", headers=h,
                         json={"email": "pii.patch@example.org", "account_name": "pii-patch-acct"}))
    cid, _out = _register_campaign(app_client, h, [aid])
    _ok(app_client.post(f"/api/access-reviews/{cid}/start", headers=h))
    e = _by_account(_entries(app_client, h, cid))["pii.import@example.org"]["id"]
    _ok(_decide(app_client, h, cid, e, "REVOKE", note="x"))
    app_client.get("/api/access-register/report.csv", headers=h)
    details = _activity_details(tid)
    actions = {a for a, _ in details}
    assert {"access_register.grant_created", "access_register.imported", "access_register.grant_updated",
            "access_register.grant_status_changed", "access_register.report_exported"} <= actions
    blob = " ".join(d for a, d in details if a.startswith("access_register."))
    for needle in ("example.org", "example.com", "pii-import-acct", "pii-patch-acct", "radmin", "rperson"):
        assert needle not in blob, needle
