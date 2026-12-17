"""#32 — access review campaigns, CSV first: campaigns, CSV preview/import, matching and flags,
append-only decisions, revoke-actioned, close rules, evidence pack (PDF/DOCX/document), RBAC
(`access_reviews` module), API-token scopes, tenant isolation (API + RLS), webhook, activity
log, review-started / reminder mail behind the switch, and the hand migration.

Every email address here is a placeholder on example.com / example.org."""

import datetime as dt
import io
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "32-access-reviews.sql"
TODAY = dt.date.today()
OLD = (TODAY - dt.timedelta(days=200)).isoformat()
RECENT = (TODAY - dt.timedelta(days=5)).isoformat()
HEADER = "email,account_name,roles,is_admin,mfa_status,account_type,last_login\n"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _h(client, email, pw="Passw0rdOne"):
    r = client.post("/api/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _org(client):
    """A fresh organisation: (tenant_id, Super Admin headers)."""
    org, email = _signup(client)
    return org["tenant_id"], _h(client, email)


def _person(tid, email, full_name="Placeholder Person", state="ACTIVE", contract_end=None):
    pid = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO people (id,tenant_id,full_name,email,state,contract_end_date) "
                          "VALUES (:i,:t,:n,:e,:s,:ce)"),
                  {"i": pid, "t": tid, "n": full_name, "e": email, "s": state, "ce": contract_end})
    return pid


def _campaign(client, h, **over):
    body = {"name": f"Q4 review {uuid.uuid4().hex[:6]}", "description": "Quarterly check"}
    body.update(over)
    r = client.post("/api/access-reviews", json=body, headers=h)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _csv(*lines):
    return (HEADER + "".join(l + "\n" for l in lines)).encode()


def _upload(client, h, cid, data, name="Cloud console", filename="accounts.csv", preview=False):
    files = {"file": (filename, io.BytesIO(data), "text/csv")}
    if preview:
        return client.post(f"/api/access-reviews/{cid}/sources/preview", headers=h, files=files)
    return client.post(f"/api/access-reviews/{cid}/sources", headers=h, files=files,
                       data={"name": name})


def _entries(client, h, cid, **params):
    r = client.get(f"/api/access-reviews/{cid}/entries", headers=h, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def _by_account(entries):
    return {e["email"] or e["account_name"]: e for e in entries}


def _decide(client, h, cid, eid, decision, note="reason"):
    return client.post(f"/api/access-reviews/{cid}/entries/{eid}/decide", headers=h,
                       json={"decision": decision, "note": note})


def _started(client, h, *lines):
    """A campaign with one imported source, started. Returns (cid, {account: entry})."""
    cid = _campaign(client, h)
    r = _upload(client, h, cid, _csv(*lines))
    assert r.status_code == 201, r.text
    assert client.post(f"/api/access-reviews/{cid}/start", headers=h).status_code == 200
    return cid, _by_account(_entries(client, h, cid))


def _activity(entity_id):
    with _owner().connect() as c:
        return [r[0] for r in c.execute(sqltext(
            "SELECT action FROM activity_log WHERE entity_id=:e ORDER BY created_at, id"),
            {"e": entity_id})]


# ------------------------------------------------------------------ campaigns

def test_create_list_and_patch_a_draft(app_client):
    tid, h = _org(app_client)
    owner = _person(tid, "owner.pl@example.com", "Owner Placeholder")
    cid = _campaign(app_client, h, name="Privileged access Q4", due_at="2026-12-31",
                    owner_person_id=owner)
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    assert (d["status"], d["name"], d["due_at"], d["owner_name"]) == \
        ("DRAFT", "Privileged access Q4", "2026-12-31", "Owner Placeholder")
    assert d["counts"]["total"] == 0 and d["sources"] == [] and d["document"] is None
    r = app_client.patch(f"/api/access-reviews/{cid}", headers=h,
                         json={"name": "Renamed", "due_at": "", "owner_person_id": None})
    assert r.status_code == 200, r.text
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    assert (d["name"], d["due_at"], d["owner_person_id"]) == ("Renamed", None, None)
    listing = app_client.get("/api/access-reviews", headers=h).json()
    assert [c["id"] for c in listing["campaigns"]] == [cid]
    assert listing["summary"] == {"open_campaigns": 0, "awaiting_decision": 0,
                                  "revoke_to_action": 0, "completed_this_year": 0}
    assert sorted(_activity(cid)) == ["access_review.created", "access_review.updated"]


def test_create_validation(app_client):
    tid, h = _org(app_client)
    for body in [{"name": ""}, {"name": "x", "due_at": "31/12/2026"}, {"name": "x", "bogus": 1}]:
        assert app_client.post("/api/access-reviews", json=body, headers=h).status_code == 422, body
    assert app_client.post("/api/access-reviews", json={"name": "   "}, headers=h).status_code == 400
    other_tid, _ = _org(app_client)
    foreign = _person(other_tid, "foreign.pl@example.com")
    r = app_client.post("/api/access-reviews", json={"name": "x", "owner_person_id": foreign}, headers=h)
    assert r.status_code == 400 and "owner" in r.json()["detail"]


def test_template_lists_every_column_and_only_placeholders(app_client):
    _tid, h = _org(app_client)
    r = app_client.get("/api/access-reviews/import/template.csv", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert r.text.splitlines()[0] == HEADER.strip()
    assert "example.com" in r.text and "attachment" in r.headers["content-disposition"]


# ------------------------------------------------------------------ CSV preview / import

def test_preview_matches_people_flags_and_writes_nothing(app_client):
    tid, h = _org(app_client)
    _person(tid, "kept.user@example.com", "Kept User")
    _person(tid, "leaver.pl@example.com", "Leaver", state="INACTIVE")
    _person(tid, "ended.pl@example.com", "Ended", contract_end="2020-01-01")
    cid = _campaign(app_client, h)
    data = _csv(f"Kept.User@Example.COM,,Admin;Billing,yes,disabled,user,{RECENT}",
                f"leaver.pl@example.com,,Viewer,no,enabled,user,{OLD}",
                f"ended.pl@example.com,,Viewer,no,off,user,{RECENT}",
                f",svc-backup,Read-only,no,unknown,service_account,",
                f"stranger@example.org,,Viewer|Ops,n,on,user,{RECENT}")
    r = _upload(app_client, h, cid, data, preview=True)
    assert r.status_code == 200, r.text
    p = r.json()
    assert (p["total"], p["valid"], p["invalid"], p["matched"]) == (5, 5, 0, 3)
    rows = {x["email"] or x["account_name"]: x for x in p["rows"]}
    codes = {k: sorted(f["code"] for f in v["flags"]) for k, v in rows.items()}
    assert codes == {
        "kept.user@example.com": ["ADMIN_NO_MFA"],
        "leaver.pl@example.com": ["DORMANT_90D", "INACTIVE_PERSON"],
        "ended.pl@example.com": ["INACTIVE_PERSON", "NO_MFA"],
        "svc-backup": ["ORPHANED"],
        "stranger@example.org": ["ORPHANED"],
    }
    assert rows["kept.user@example.com"]["person_name"] == "Kept User"
    assert rows["kept.user@example.com"]["roles"] == ["Admin", "Billing"]
    assert rows["stranger@example.org"]["roles"] == ["Viewer", "Ops"]
    assert rows["svc-backup"]["account_type"] == "SERVICE_ACCOUNT"
    assert rows["svc-backup"]["mfa_status"] == "UNKNOWN"
    assert app_client.get(f"/api/access-reviews/{cid}", headers=h).json()["counts"]["total"] == 0


def test_bad_rows_are_reported_by_row_and_the_file_is_refused(app_client):
    _tid, h = _org(app_client)
    cid = _campaign(app_client, h)
    data = _csv(f"ok@example.com,,Viewer,no,enabled,user,{RECENT}",
                "not-an-email,,Viewer,no,enabled,user,",
                ",,Viewer,no,enabled,user,",
                "ok@example.com,,Viewer,no,enabled,user,",
                "x2@example.com,,Viewer,maybe,enabled,user,",
                "x3@example.com,,Viewer,no,sometimes,user,",
                "x4@example.com,,Viewer,no,enabled,robot,",
                "x5@example.com,,Viewer,no,enabled,user,30/11/2026",
                "x6@example.com,,Viewer,no,enabled,user,2999-01-01")
    p = _upload(app_client, h, cid, data, preview=True).json()
    errors = {x["row"]: x["error"] for x in p["rows"] if x["error"]}
    assert (p["valid"], p["invalid"]) == (1, 8)
    assert "not a valid email" in errors[3]
    assert "email or an account_name" in errors[4]
    assert "same account as row 2" in errors[5]
    assert "is_admin" in errors[6] and "mfa_status" in errors[7] and "account_type" in errors[8]
    assert "date like" in errors[9] and "future" in errors[10]
    r = _upload(app_client, h, cid, data)
    assert r.status_code == 400
    assert "8 row(s) have problems" in r.json()["detail"] and "row 3" in r.json()["detail"]
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    assert d["counts"]["total"] == 0 and d["sources"] == []


@pytest.mark.parametrize("data,needle", [
    (b"", "empty"),
    (b"name,department\nA,B\n", "email or account_name"),
    (HEADER.encode(), "no data rows"),
    (b"\x00\x01PK-not-really", ""),
])
def test_malformed_files_are_refused_whole(app_client, data, needle):
    _tid, h = _org(app_client)
    cid = _campaign(app_client, h)
    r = _upload(app_client, h, cid, data, preview=True)
    assert r.status_code == 400, r.text
    assert needle in r.json()["detail"]


def test_oversized_file_is_refused(app_client):
    _tid, h = _org(app_client)
    cid = _campaign(app_client, h)
    big = _csv(*[f"u{i}@example.com,,Viewer,no,enabled,user," for i in range(1)]) + b"#" * (2 * 1024 * 1024)
    assert _upload(app_client, h, cid, big, preview=True).status_code == 413


def test_import_stores_the_file_in_the_vault_and_creates_entries_and_flags(app_client):
    tid, h = _org(app_client)
    _person(tid, "match.pl@example.com", "Matched Placeholder")
    cid = _campaign(app_client, h)
    data = _csv(f"MATCH.pl@example.com,,Admin,yes,enabled,user,{RECENT}",
                f"ghost@example.org,,Viewer,no,disabled,user,{OLD}")
    r = _upload(app_client, h, cid, data, name="Core banking")
    assert r.status_code == 201, r.text
    assert (r.json()["created"], r.json()["matched"], r.json()["flagged"]) == (2, 1, 1)
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    src = d["sources"][0]
    import hashlib
    assert (src["name"], src["file_name"], src["entry_count"]) == ("Core banking", "accounts.csv", 2)
    assert src["sha256"] == hashlib.sha256(data).hexdigest()
    got = app_client.get(f"/api/access-reviews/{cid}/sources/{src['id']}/file", headers=h)
    assert got.status_code == 200 and got.content == data
    rows = _by_account(_entries(app_client, h, cid))
    assert rows["match.pl@example.com"]["person_name"] == "Matched Placeholder"
    assert rows["match.pl@example.com"]["flags"] == [] and rows["match.pl@example.com"]["flag_count"] == 0
    ghost = rows["ghost@example.org"]
    assert ghost["person_id"] is None and ghost["flag_count"] == 3
    assert {f["code"] for f in ghost["flags"]} == {"ORPHANED", "NO_MFA", "DORMANT_90D"}
    assert [e["email"] for e in _entries(app_client, h, cid)][0] == "ghost@example.org"   # unmatched first
    assert "access_review.source_imported" in _activity(cid)


def test_xlsx_and_aliased_headers_import(app_client):
    from openpyxl import Workbook
    _tid, h = _org(app_client)
    cid = _campaign(app_client, h)
    wb = Workbook()
    ws = wb.active
    ws.append(["Email Address", "Role", "Admin", "MFA", "Type", "Last Login", "System"])
    ws.append(["xl.pl@example.com", "Owner", "TRUE", "Enabled", "user", dt.datetime(2026, 11, 1), "ERP"])
    buf = io.BytesIO()
    wb.save(buf)
    r = _upload(app_client, h, cid, buf.getvalue(), filename="accounts.xlsx")
    assert r.status_code == 201, r.text
    e = _entries(app_client, h, cid)[0]
    assert (e["email"], e["roles"], e["is_admin"], e["mfa_status"], e["last_login"]) == \
        ("xl.pl@example.com", ["Owner"], True, "ENABLED", "2026-11-01T00:00:00Z")


def test_sources_can_be_removed_only_in_draft(app_client):
    _tid, h = _org(app_client)
    cid = _campaign(app_client, h)
    _upload(app_client, h, cid, _csv("a@example.com,,V,no,enabled,user,"), name="One")
    _upload(app_client, h, cid, _csv("b@example.com,,V,no,enabled,user,"), name="Two")
    srcs = sorted(app_client.get(f"/api/access-reviews/{cid}", headers=h).json()["sources"],
                  key=lambda x: x["name"])
    with _owner().connect() as c:
        key = c.execute(sqltext("SELECT f.storage_key FROM files f JOIN access_review_sources s "
                                "ON s.source_file_id=f.id WHERE s.id=:s"), {"s": srcs[0]["id"]}).scalar()
    from api.core import storage
    assert storage.path_for(key).exists()
    assert app_client.delete(f"/api/access-reviews/{cid}/sources/{srcs[0]['id']}", headers=h).status_code == 200
    assert not storage.path_for(key).exists()
    assert [e["email"] for e in _entries(app_client, h, cid)] == ["b@example.com"]
    app_client.post(f"/api/access-reviews/{cid}/start", headers=h)
    r = app_client.delete(f"/api/access-reviews/{cid}/sources/{srcs[1]['id']}", headers=h)
    assert r.status_code == 409
    # importing more accounts into a running review is allowed
    assert _upload(app_client, h, cid, _csv("c@example.com,,V,no,enabled,user,"), name="Late").status_code == 201


# ------------------------------------------------------------------ status machine and decisions

def test_start_needs_entries_and_only_from_draft(app_client):
    _tid, h = _org(app_client)
    cid = _campaign(app_client, h)
    r = app_client.post(f"/api/access-reviews/{cid}/start", headers=h)
    assert r.status_code == 409 and "import" in r.json()["detail"]
    _upload(app_client, h, cid, _csv("a@example.com,,V,no,enabled,user,"))
    eid = _entries(app_client, h, cid)[0]["id"]
    assert _decide(app_client, h, cid, eid, "APPROVED").status_code == 409   # not started yet
    r = app_client.post(f"/api/access-reviews/{cid}/start", headers=h)
    assert r.status_code == 200 and r.json() == {"status": "IN_PROGRESS", "entries": 1}
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    assert d["status"] == "IN_PROGRESS" and d["started_at"]
    assert app_client.post(f"/api/access-reviews/{cid}/start", headers=h).status_code == 409


def test_decision_appends_history_and_syncs_the_entry(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,Admin,yes,disabled,user,")
    eid = rows["a@example.com"]["id"]
    r = _decide(app_client, h, cid, eid, "APPROVED", note="")
    assert r.status_code == 200, r.text
    r = _decide(app_client, h, cid, eid, "REVOKE", note="Admin without MFA")
    assert r.status_code == 200, r.text
    e = _by_account(_entries(app_client, h, cid))["a@example.com"]
    assert (e["decision"], e["decision_note"]) == ("REVOKE", "Admin without MFA")
    assert e["decided_by_name"] == "Owner" and e["decided_at"]
    hist = app_client.get(f"/api/access-reviews/{cid}/entries/{eid}/history", headers=h).json()
    assert [(x["decision"], x["note"]) for x in hist] == [("APPROVED", None), ("REVOKE", "Admin without MFA")]
    assert hist[0]["seq"] < hist[1]["seq"]
    assert _activity(eid) == ["access_review.decided", "access_review.decided"]


def test_history_rows_cannot_be_updated_even_by_the_owner(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    eid = rows["a@example.com"]["id"]
    _decide(app_client, h, cid, eid, "APPROVED")
    with _owner().connect() as c, pytest.raises(Exception, match="append-only|denied|immutable|not allowed"):
        with c.begin():
            c.execute(sqltext("UPDATE access_review_decisions SET decision='REVOKE' WHERE entry_id=:e"),
                      {"e": eid})


def test_decision_rules(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    eid = rows["a@example.com"]["id"]
    assert _decide(app_client, h, cid, eid, "KEEP").status_code == 400
    for d in ("REVOKE", "DEFER", "ESCALATE"):
        r = _decide(app_client, h, cid, eid, d, note="  ")
        assert r.status_code == 400 and "needs a note" in r.json()["detail"], d
    assert _decide(app_client, h, cid, "nope", "APPROVED").status_code == 404
    other = _campaign(app_client, h)
    assert _decide(app_client, h, other, eid, "APPROVED").status_code == 404   # wrong campaign


def test_complete_is_blocked_by_pending_and_escalated_but_not_deferred(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,",
                         "b@example.com,,V,no,enabled,user,")
    a, b = rows["a@example.com"]["id"], rows["b@example.com"]["id"]
    r = app_client.post(f"/api/access-reviews/{cid}/complete", headers=h)
    assert r.status_code == 409 and "2 account(s) still have no decision" in r.json()["detail"]
    _decide(app_client, h, cid, a, "APPROVED")
    _decide(app_client, h, cid, b, "ESCALATE", note="Ask the system owner")
    r = app_client.post(f"/api/access-reviews/{cid}/complete", headers=h)
    assert r.status_code == 409 and "escalated" in r.json()["detail"]
    _decide(app_client, h, cid, b, "DEFER", note="Next quarter")
    r = app_client.post(f"/api/access-reviews/{cid}/complete", headers=h)
    assert r.status_code == 200 and r.json()["status"] == "COMPLETED"
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    assert d["status"] == "COMPLETED" and d["completed_at"]
    # closed: read-only
    assert _decide(app_client, h, cid, a, "REVOKE").status_code == 409
    assert app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"name": "x"}).status_code == 409
    assert app_client.post(f"/api/access-reviews/{cid}/cancel", headers=h).status_code == 409
    assert _upload(app_client, h, cid, _csv("z@example.com,,V,no,enabled,user,")).status_code == 409
    assert app_client.get("/api/access-reviews", headers=h).json()["summary"]["completed_this_year"] == 1


def test_revoke_then_actioned_moves_pending_actions_to_completed(app_client):
    tid, h = _org(app_client)
    ep = app_client.post("/api/webhooks", headers=h, json={
        "url": "https://ex.invalid/h", "description": "ar", "event_types": ["access_review.completed"]})
    assert ep.status_code == 201, ep.text
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,",
                         "b@example.com,,V,no,enabled,user,")
    a, b = rows["a@example.com"]["id"], rows["b@example.com"]["id"]
    _decide(app_client, h, cid, a, "REVOKE", note="Left the team")
    _decide(app_client, h, cid, b, "APPROVED")
    assert app_client.post(f"/api/access-reviews/{cid}/entries/{b}/revoke-actioned", headers=h,
                           json={"note": "x"}).status_code == 409   # not a revoke
    r = app_client.post(f"/api/access-reviews/{cid}/complete", headers=h)
    assert r.json() == {"status": "PENDING_ACTIONS", "revoke_to_action": 1}
    s = app_client.get("/api/access-reviews", headers=h).json()["summary"]
    assert (s["open_campaigns"], s["revoke_to_action"]) == (1, 1)
    assert _entries(app_client, h, cid, to_action="true")[0]["id"] == a
    assert app_client.post(f"/api/access-reviews/{cid}/entries/{a}/revoke-actioned", headers=h,
                           json={"note": ""}).status_code == 422
    r = app_client.post(f"/api/access-reviews/{cid}/entries/{a}/revoke-actioned", headers=h,
                        json={"note": "Removed in the console, ticket OPS-1"})
    assert r.status_code == 200 and r.json()["campaign_status"] == "COMPLETED"
    e = _by_account(_entries(app_client, h, cid))["a@example.com"]
    assert e["revocation_note"] == "Removed in the console, ticket OPS-1"
    assert e["actioned_by_name"] == "Owner" and e["revocation_actioned_at"]
    assert app_client.post(f"/api/access-reviews/{cid}/entries/{a}/revoke-actioned", headers=h,
                           json={"note": "again"}).status_code == 409
    # no follow-up task was created (decision 2)
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM tasks WHERE tenant_id=:t"), {"t": tid}).scalar() == 0
        rows_ = c.execute(sqltext("SELECT event_type, payload FROM webhook_deliveries WHERE endpoint_id=:e"),
                          {"e": ep.json()["id"]}).all()
    assert [r_[0] for r_ in rows_] == ["access_review.completed"]
    assert json.loads(rows_[0][1])["data"]["campaign_id"] == cid
    assert "access_review.revoke_actioned" in _activity(a)
    assert _activity(cid).count("access_review.completed") == 2   # pending actions, then completed


def test_actioned_revoke_freezes_the_decision_while_in_progress(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    a = rows["a@example.com"]["id"]
    _decide(app_client, h, cid, a, "REVOKE", note="not needed")
    assert app_client.post(f"/api/access-reviews/{cid}/entries/{a}/revoke-actioned", headers=h,
                           json={"note": "removed early"}).status_code == 200
    r = _decide(app_client, h, cid, a, "APPROVED")
    assert r.status_code == 409 and "actioned" in r.json()["detail"]
    r = app_client.post(f"/api/access-reviews/{cid}/complete", headers=h)
    assert r.json()["status"] == "COMPLETED"   # nothing left to action


def test_actioned_columns_are_checked_by_the_database(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    with _owner().connect() as c, pytest.raises(Exception, match="are_actioned_needs_revoke"):
        with c.begin():
            c.execute(sqltext("UPDATE access_review_entries SET revocation_actioned_at='2026-12-01' "
                              "WHERE id=:e"), {"e": rows["a@example.com"]["id"]})


def test_cancel_and_delete(app_client):
    _tid, h = _org(app_client)
    draft = _campaign(app_client, h)
    _upload(app_client, h, draft, _csv("a@example.com,,V,no,enabled,user,"))
    assert app_client.delete(f"/api/access-reviews/{draft}", headers=h).status_code == 200
    assert app_client.get(f"/api/access-reviews/{draft}", headers=h).status_code == 404
    cid, _ = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    assert app_client.delete(f"/api/access-reviews/{cid}", headers=h).status_code == 409
    r = app_client.post(f"/api/access-reviews/{cid}/cancel", headers=h)
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    assert app_client.post(f"/api/access-reviews/{cid}/complete", headers=h).status_code == 409


def test_entry_filters(app_client):
    tid, h = _org(app_client)
    _person(tid, "known@example.com", "Known Placeholder")
    cid = _campaign(app_client, h)
    _upload(app_client, h, cid, _csv("known@example.com,,V,no,enabled,user,"), name="A")
    _upload(app_client, h, cid, _csv("other@example.org,,V,no,enabled,user,"), name="B")
    src_b = [s for s in app_client.get(f"/api/access-reviews/{cid}", headers=h).json()["sources"]
             if s["name"] == "B"][0]["id"]
    assert [e["email"] for e in _entries(app_client, h, cid, unmatched="true")] == ["other@example.org"]
    assert [e["email"] for e in _entries(app_client, h, cid, flagged="true")] == ["other@example.org"]
    assert [e["email"] for e in _entries(app_client, h, cid, source_id=src_b)] == ["other@example.org"]
    assert [e["email"] for e in _entries(app_client, h, cid, q="known placeholder")] == ["known@example.com"]
    assert len(_entries(app_client, h, cid, status="PENDING")) == 2
    r = app_client.get(f"/api/access-reviews/{cid}/entries", headers=h, params={"status": "KEEP"})
    assert r.status_code == 400


# ------------------------------------------------------------------ evidence pack

def test_pack_downloads_as_pdf_and_docx(app_client):
    _tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,Admin,yes,disabled,user,",
                         ",svc-batch,Batch,no,unknown,service_account,")
    _decide(app_client, h, cid, rows["a@example.com"]["id"], "REVOKE", note="Admin <b>without</b> MFA")
    pdf = app_client.get(f"/api/access-reviews/{cid}/pack.pdf", headers=h)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    assert pdf.headers["content-type"] == "application/pdf"
    assert ".pdf" in pdf.headers["content-disposition"]
    docx = app_client.get(f"/api/access-reviews/{cid}/pack.docx", headers=h)
    assert docx.status_code == 200 and docx.content[:2] == b"PK"
    from docx import Document
    text = "\n".join(p.text for p in Document(io.BytesIO(docx.content)).paragraphs)
    tables = Document(io.BytesIO(docx.content)).tables
    cells = " ".join(c.text for tb in tables for row in tb.rows for c in row.cells)
    assert "Access review:" in text or "Access review:" in cells
    assert "a@example.com" in cells and "svc-batch" in cells
    assert "Admin <b>without</b> MFA" in cells   # escaped, not interpreted
    assert "Not yet actioned" in cells


def test_pack_html_escapes_everything():
    from api.domain.access_reviews import pack_html
    out = pack_html(campaign={"name": "<script>x</script>", "status": "DRAFT"}, owner_name=None,
                    sources=[], entries=[], history=[], generated_at="2026-12-17T00:00:00Z",
                    generated_by="<img src=x>")
    assert "<script>" not in out and "<img" not in out and "&lt;script&gt;" in out


def test_export_document_creates_and_versions_a_generated_report(app_client):
    tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    assert app_client.post(f"/api/access-reviews/{cid}/export-document", headers=h).status_code == 409
    _decide(app_client, h, cid, rows["a@example.com"]["id"], "APPROVED")
    app_client.post(f"/api/access-reviews/{cid}/complete", headers=h)
    r1 = app_client.post(f"/api/access-reviews/{cid}/export-document", headers=h)
    assert r1.status_code == 200, r1.text
    assert r1.json()["version_label"] == "1.0"
    r2 = app_client.post(f"/api/access-reviews/{cid}/export-document", headers=h)
    assert r2.json()["version_label"] == "1.1" and r2.json()["document_id"] == r1.json()["document_id"]
    doc_id = r1.json()["document_id"]
    with _owner().connect() as c:
        doc = c.execute(sqltext("SELECT write_mode, generator_key, document_type, classification, "
                                "current_published_version_id FROM documents WHERE id=:d"),
                        {"d": doc_id}).mappings().first()
        vers = c.execute(sqltext("SELECT major, minor, status, file_id IS NOT NULL AS has_pdf, content "
                                 "FROM document_versions WHERE document_id=:d ORDER BY minor"),
                         {"d": doc_id}).mappings().all()
    assert (doc["write_mode"], doc["generator_key"], doc["document_type"], doc["classification"]) == \
        ("GENERATED", "access_review", "REPORT", "CONFIDENTIAL")
    assert doc["current_published_version_id"] == r2.json()["version_id"]
    assert [(v["minor"], v["status"], v["has_pdf"]) for v in vers] == [(0, "SUPERSEDED", True), (1, "PUBLISHED", True)]
    assert "a@example.com" in vers[1]["content"]
    d = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()
    assert d["document"]["id"] == doc_id and d["document"]["version_label"] == "1.1"
    # the stored document is readable and renders through the documents API
    pdf = app_client.get(f"/api/documents/{doc_id}/versions/{r2.json()['version_id']}/render.pdf", headers=h)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"


# ------------------------------------------------------------------ RBAC

def test_system_roles_carry_the_module(app_client):
    from api.core.permissions import SYSTEM_ROLES
    perms = {name: {a for m, a in spec["permissions"]() if m == "access_reviews"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}


def test_editor_runs_a_campaign_and_their_decisions_link_a_person(app_client):
    tid, oh = _org(app_client)
    eh, uid = _member_with_role(app_client, tid, "Editor")
    cid = _campaign(app_client, eh)
    assert _upload(app_client, eh, cid, _csv("a@example.com,,V,no,enabled,user,")).status_code == 201
    assert app_client.post(f"/api/access-reviews/{cid}/start", headers=eh).status_code == 200
    eid = _entries(app_client, eh, cid)[0]["id"]
    # the Editor's login had no People row: deciding links one (rule of migration 43)
    assert _decide(app_client, eh, cid, eid, "APPROVED").status_code == 200
    with _owner().connect() as c:
        pid = c.execute(sqltext("SELECT id FROM people WHERE tenant_id=:t AND user_id=:u"),
                        {"t": tid, "u": uid}).scalar()
    assert pid and _entries(app_client, eh, cid)[0]["decided_by_person_id"] == pid
    assert _decide(app_client, eh, cid, eid, "DEFER", note="later").status_code == 200
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM people WHERE tenant_id=:t AND user_id=:u"),
                         {"t": tid, "u": uid}).scalar() == 1
    assert app_client.delete(f"/api/access-reviews/{cid}", headers=eh).status_code == 403   # no delete


def test_deciding_links_an_existing_unlinked_person_by_email(app_client):
    tid, oh = _org(app_client)
    eh, uid = _member_with_role(app_client, tid, "Editor")
    with _owner().connect() as c:
        email = c.execute(sqltext("SELECT email FROM users WHERE id=:u"), {"u": uid}).scalar()
    pid = _person(tid, email, "Existing Record")
    cid, rows = _started(app_client, oh, "a@example.com,,V,no,enabled,user,")
    assert _decide(app_client, eh, cid, rows["a@example.com"]["id"], "APPROVED").status_code == 200
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT user_id FROM people WHERE id=:p"), {"p": pid}).scalar() == uid


def test_viewer_reads_and_downloads_but_cannot_write(app_client):
    tid, oh = _org(app_client)
    cid, rows = _started(app_client, oh, "a@example.com,,V,no,enabled,user,")
    eid = rows["a@example.com"]["id"]
    _decide(app_client, oh, cid, eid, "REVOKE", note="x")
    vh, _ = _member_with_role(app_client, tid, "Viewer")
    for path in ["/api/access-reviews", f"/api/access-reviews/{cid}", f"/api/access-reviews/{cid}/entries",
                 f"/api/access-reviews/{cid}/entries/{eid}/history", f"/api/access-reviews/{cid}/pack.pdf",
                 f"/api/access-reviews/{cid}/pack.docx", "/api/access-reviews/import/template.csv"]:
        assert app_client.get(path, headers=vh).status_code == 200, path
    draft = _campaign(app_client, oh)
    files = {"file": ("a.csv", io.BytesIO(_csv("b@example.com,,V,no,enabled,user,")), "text/csv")}
    for method, path, kw in [
        ("post", "/api/access-reviews", {"json": {"name": "x"}}),
        ("patch", f"/api/access-reviews/{cid}", {"json": {"name": "x"}}),
        ("delete", f"/api/access-reviews/{draft}", {}),
        ("post", f"/api/access-reviews/{draft}/start", {}),
        ("post", f"/api/access-reviews/{cid}/complete", {}),
        ("post", f"/api/access-reviews/{cid}/cancel", {}),
        ("post", f"/api/access-reviews/{draft}/sources/preview", {"files": files}),
        ("post", f"/api/access-reviews/{cid}/entries/{eid}/decide", {"json": {"decision": "APPROVED"}}),
        ("post", f"/api/access-reviews/{cid}/entries/{eid}/revoke-actioned", {"json": {"note": "x"}}),
        ("post", f"/api/access-reviews/{cid}/export-document", {}),
    ]:
        r = getattr(app_client, method)(path, headers=vh, **kw)
        assert r.status_code == 403, (path, r.text)
    assert "Access reviews" in r.json()["detail"]


def test_a_role_without_the_module_gets_403_everywhere(app_client):
    tid, oh = _org(app_client)
    cid, rows = _started(app_client, oh, "a@example.com,,V,no,enabled,user,")
    nh, uid = _member_with_role(app_client, tid, "Editor")
    with _owner().begin() as c:
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'People only')"),
                  {"i": rid, "t": tid})
        c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES "
                          "(:r,'people','view'),(:r,'people','edit')"), {"r": rid})
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u"), {"r": rid, "u": uid})
    for path in ["/api/access-reviews", f"/api/access-reviews/{cid}", f"/api/access-reviews/{cid}/entries",
                 f"/api/access-reviews/{cid}/pack.pdf", "/api/access-reviews/import/template.csv"]:
        assert app_client.get(path, headers=nh).status_code == 403, path
    assert _decide(app_client, nh, cid, rows["a@example.com"]["id"], "APPROVED").status_code == 403


def test_export_document_also_needs_documents_add(app_client):
    tid, oh = _org(app_client)
    cid, rows = _started(app_client, oh, "a@example.com,,V,no,enabled,user,")
    _decide(app_client, oh, cid, rows["a@example.com"]["id"], "APPROVED")
    app_client.post(f"/api/access-reviews/{cid}/complete", headers=oh)
    h, uid = _member_with_role(app_client, tid, "Viewer")
    with _owner().begin() as c:
        rid = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Reviewer only')"),
                  {"i": rid, "t": tid})
        c.execute(sqltext("INSERT INTO role_permissions (role_id,module,action) VALUES "
                          "(:r,'access_reviews','view'),(:r,'access_reviews','edit')"), {"r": rid})
        c.execute(sqltext("UPDATE tenant_members SET role_id=:r WHERE user_id=:u"), {"r": rid, "u": uid})
    r = app_client.post(f"/api/access-reviews/{cid}/export-document", headers=h)
    assert r.status_code == 403 and "Documents" in r.json()["detail"]


def test_api_token_scopes(app_client):
    tid, oh = _org(app_client)
    me = app_client.get("/api/auth/me", headers=oh).json()
    cid, rows = _started(app_client, oh, "a@example.com,,V,no,enabled,user,")
    eid = rows["a@example.com"]["id"]

    def tok(perms, actor=None):
        body = {"name": "ar", "permissions": perms}
        if actor:
            body["actor_user_id"] = actor
        r = app_client.post("/api/api-tokens", headers=oh, json=body)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = tok(["access_reviews.view"])
    assert app_client.get(f"/api/access-reviews/{cid}/entries", headers=reader).status_code == 200
    assert _decide(app_client, reader, cid, eid, "APPROVED").status_code == 403
    writer = tok(["access_reviews.view", "access_reviews.edit"], me["user_id"])
    assert _decide(app_client, writer, cid, eid, "APPROVED").status_code == 200
    other = tok(["risks.view"])
    assert app_client.get("/api/access-reviews", headers=other).status_code == 403


# ------------------------------------------------------------------ tenant isolation

def test_another_tenant_cannot_see_or_decide(app_client):
    tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    eid = rows["a@example.com"]["id"]
    src = app_client.get(f"/api/access-reviews/{cid}", headers=h).json()["sources"][0]["id"]
    _other_tid, oh = _org(app_client)
    assert app_client.get("/api/access-reviews", headers=oh).json()["campaigns"] == []
    for method, path, kw in [
        ("get", f"/api/access-reviews/{cid}", {}),
        ("get", f"/api/access-reviews/{cid}/entries", {}),
        ("get", f"/api/access-reviews/{cid}/entries/{eid}/history", {}),
        ("get", f"/api/access-reviews/{cid}/sources/{src}/file", {}),
        ("get", f"/api/access-reviews/{cid}/pack.pdf", {}),
        ("patch", f"/api/access-reviews/{cid}", {"json": {"name": "x"}}),
        ("post", f"/api/access-reviews/{cid}/complete", {}),
        ("post", f"/api/access-reviews/{cid}/cancel", {}),
        ("post", f"/api/access-reviews/{cid}/entries/{eid}/decide", {"json": {"decision": "APPROVED"}}),
        ("post", f"/api/access-reviews/{cid}/entries/{eid}/revoke-actioned", {"json": {"note": "x"}}),
        ("delete", f"/api/access-reviews/{cid}", {}),
    ]:
        r = getattr(app_client, method)(path, headers=oh, **kw)
        assert r.status_code == 404, (method, path, r.status_code)
    assert _entries(app_client, h, cid)[0]["decision"] == "PENDING"


def test_rls_hides_other_tenants_rows_from_the_app_role(app_client):
    from api.core.database import engine, tenant_scope
    tid, h = _org(app_client)
    other_tid, oh = _org(app_client)
    mine, _ = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    theirs, trows = _started(app_client, oh, "b@example.com,,V,no,enabled,user,")
    _decide(app_client, oh, theirs, trows["b@example.com"]["id"], "APPROVED")
    with tenant_scope(tid), engine.begin() as c:
        for table in ("access_review_campaigns", "access_review_sources", "access_review_entries",
                      "access_review_entry_flags", "access_review_decisions"):
            tenants = set(c.execute(sqltext(f"SELECT tenant_id FROM {table}")).scalars())
            assert tenants <= {tid}, table
        assert c.execute(sqltext("SELECT count(*) FROM access_review_entries WHERE campaign_id=:c"),
                         {"c": theirs}).scalar() == 0
        with pytest.raises(Exception):
            c.execute(sqltext("INSERT INTO access_review_campaigns (id,tenant_id,name) VALUES (:i,:t,'x')"),
                      {"i": str(uuid.uuid4()), "t": other_tid})


def test_tables_have_rls_enabled_not_forced_and_app_rw_grants(app_client):
    with _owner().connect() as c:
        rows = c.execute(sqltext(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
            "WHERE relname LIKE 'access_review_%' AND relkind='r' ORDER BY relname")).all()
        assert [tuple(r) for r in rows] == [(n, True, False) for n in (
            "access_review_campaigns", "access_review_decisions", "access_review_entries",
            "access_review_entry_flags", "access_review_sources")]
        for n, *_ in rows:
            assert c.execute(sqltext("SELECT has_table_privilege('app_rw', :t, 'INSERT')"), {"t": n}).scalar()


# ------------------------------------------------------------------ mail behind the switch

class _Sink:
    def __init__(self):
        self.sent = []

    def send(self, mail):
        self.sent.append(mail)


@pytest.fixture
def mail_on(monkeypatch):
    from api.core import mailer
    sink = _Sink()
    monkeypatch.setattr(mailer, "is_configured", lambda: True)
    mailer.set_adapter(sink)
    yield sink
    mailer.set_adapter(None)


def _deliveries(tid, template):
    with _owner().connect() as c:
        return c.execute(sqltext("SELECT recipient, subject, body, dedupe_key FROM email_deliveries "
                                 "WHERE tenant_id=:t AND template=:p ORDER BY recipient"),
                         {"t": tid, "p": template}).mappings().all()


def test_no_mail_is_queued_when_mail_is_off(app_client, monkeypatch):
    from api.core import mailer
    monkeypatch.setattr(mailer, "is_configured", lambda: False)
    tid, h = _org(app_client)
    cid, _ = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    from api.core.database import engine, tenant_scope
    from api.domain.access_reviews import queue_reminders
    app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"due_at": TODAY.isoformat()})
    with tenant_scope(tid), engine.begin() as c:
        assert queue_reminders(c, tid) == 0
    with _owner().connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM email_deliveries WHERE tenant_id=:t"),
                         {"t": tid}).scalar() == 0


def test_review_started_mail_goes_to_reviewers_only(app_client, mail_on):
    tid, h = _org(app_client)
    owner_email = app_client.get("/api/auth/me", headers=h).json()["email"]
    _eh, euid = _member_with_role(app_client, tid, "Editor")
    _vh, vuid = _member_with_role(app_client, tid, "Viewer")
    with _owner().connect() as c:
        editor = c.execute(sqltext("SELECT email FROM users WHERE id=:u"), {"u": euid}).scalar()
        viewer = c.execute(sqltext("SELECT email FROM users WHERE id=:u"), {"u": vuid}).scalar()
    cid = _campaign(app_client, h, name="Mail review", due_at="2026-12-31")
    _upload(app_client, h, cid, _csv("a@example.com,,V,no,enabled,user,", "b@example.com,,V,no,enabled,user,"))
    assert app_client.post(f"/api/access-reviews/{cid}/start", headers=h).status_code == 200
    rows = _deliveries(tid, "access_review_started")
    assert sorted(r["recipient"] for r in rows) == sorted([owner_email, editor])
    assert viewer not in [r["recipient"] for r in rows]
    assert rows[0]["subject"] == "Access review started: Mail review"
    assert "2 account(s)" in rows[0]["body"] and f"/access-reviews/{cid}" in rows[0]["body"]
    assert "2026-12-31" in rows[0]["body"]
    from api.domain import email_outbox
    email_outbox.dispatch_pending()
    assert sorted(m.to for m in mail_on.sent if m.subject.startswith("Access review started")) == \
        sorted([owner_email, editor])


def test_reminder_window_dedupe_and_rearm(app_client, mail_on):
    from api.core.database import engine, tenant_scope
    from api.domain.access_reviews import queue_reminders
    tid, h = _org(app_client)
    cid, rows = _started(app_client, h, "a@example.com,,V,no,enabled,user,",
                         "b@example.com,,V,no,enabled,user,")
    today = TODAY.isoformat()

    def run():
        with tenant_scope(tid), engine.begin() as c:
            return queue_reminders(c, tid, today)

    far = (TODAY + dt.timedelta(days=10)).isoformat()
    app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"due_at": far})
    assert run() == 0                                           # outside the 3-day window
    near = (TODAY + dt.timedelta(days=2)).isoformat()
    app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"due_at": near})
    assert run() == 1                                           # the Super Admin
    assert run() == 0                                           # once per due date
    got = _deliveries(tid, "access_review_reminder")
    assert got[0]["subject"] == "Reminder: 2 account(s) to review in " + \
        app_client.get(f"/api/access-reviews/{cid}", headers=h).json()["name"]
    assert near in got[0]["body"]
    late = (TODAY - dt.timedelta(days=1)).isoformat()
    app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"due_at": late})
    assert run() == 1                                           # moved date re-arms; overdue counts
    for e in rows.values():
        _decide(app_client, h, cid, e["id"], "APPROVED")
    app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"due_at": today})
    assert run() == 0                                           # nothing pending


def test_scheduler_maintenance_runs_the_reminders(app_client, mail_on, monkeypatch):
    from api.domain import tasks_engine
    tid, h = _org(app_client)
    cid, _ = _started(app_client, h, "a@example.com,,V,no,enabled,user,")
    app_client.patch(f"/api/access-reviews/{cid}", headers=h, json={"due_at": TODAY.isoformat()})
    tasks_engine.run_maintenance()
    assert len(_deliveries(tid, "access_review_reminder")) == 1
    assert any(m.subject.startswith("Reminder:") for m in mail_on.sent)


def test_templates_link_to_the_campaign():
    from api.domain import email_templates
    s, b = email_templates.access_review_started("Q4", None, "cid-1", 3)
    assert s == "Access review started: Q4" and "/access-reviews/cid-1" in b and "due" not in b
    s, b = email_templates.access_review_reminder("Q4", "2026-12-20", "cid-1", 4)
    assert "4 account(s)" in s and "2026-12-20" in b and "/access-reviews/cid-1" in b


# ------------------------------------------------------------------ the hand migration

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_backfills_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 32')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='access_reviews' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        with _owner().connect() as c:
            return {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='access_reviews'"), {"t": tid})}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"), ("Admin", "delete"),
                             ("Editor", "view"), ("Editor", "add"), ("Editor", "edit"), ("Viewer", "view")}


def test_migration_adds_the_columns_to_a_1_2_0_database(app_client):
    """Drop the #32 columns (what a 1.2.0 database has), run the file, check, roll back."""
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("ALTER TABLE access_review_campaigns DROP COLUMN due_at, DROP COLUMN owner_person_id"))
            c.execute(sqltext("ALTER TABLE access_review_entries DROP COLUMN account_name, "
                              "DROP COLUMN revocation_actioned_at, DROP COLUMN revocation_actioned_by_person_id, "
                              "DROP COLUMN revocation_note"))
            c.execute(sqltext("ALTER TABLE access_review_decisions DROP COLUMN seq"))
            _apply_migration(c)
            _apply_migration(c)
            cols = set(c.execute(sqltext(
                "SELECT table_name || '.' || column_name FROM information_schema.columns "
                "WHERE table_name LIKE 'access_review_%'")).scalars())
            for col in ("access_review_campaigns.due_at", "access_review_campaigns.owner_person_id",
                        "access_review_entries.account_name", "access_review_entries.revocation_actioned_at",
                        "access_review_entries.revocation_actioned_by_person_id",
                        "access_review_entries.revocation_note", "access_review_decisions.seq"):
                assert col in cols, col
            names = set(c.execute(sqltext(
                "SELECT conname FROM pg_constraint WHERE conname IN "
                "('arc_owner_fk','are_actioned_by_fk','are_actioned_needs_revoke')")).scalars())
            assert names == {"arc_owner_fk", "are_actioned_by_fk", "are_actioned_needs_revoke"}
            assert c.execute(sqltext(
                "SELECT has_sequence_privilege('app_rw','access_review_decisions_seq_seq','USAGE')")).scalar()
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
    for key in [("access_review_campaigns", "due_at"), ("access_review_campaigns", "owner_person_id"),
                ("access_review_entries", "account_name"), ("access_review_entries", "revocation_actioned_at"),
                ("access_review_entries", "revocation_actioned_by_person_id"),
                ("access_review_entries", "revocation_note"), ("access_review_decisions", "seq")]:
        assert "32-access-reviews.sql" in hints[key]
