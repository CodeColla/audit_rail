"""#69 — vulnerability management end to end: report imports (dedupe, rescan auto-close, reopen,
the report kept as evidence), SLA defaults and overrides, the overdue filter, the decision
workflow (risk acceptance, false positive, retest-proven close), GRC links (controls, findings,
risks, tasks, evidence), the org-wide /findings register with CAPA, exports, the bundled VAPT
lifecycle against a mocked runner, the target allow-list and the runner's own deny-list, the SLA
job, RBAC (Admin / Editor / Viewer / API token / guest), tenant isolation (API and RLS), and the
hand migration."""

import csv
import datetime as dt
import importlib.util
import io
import ipaddress
import json
import sys
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).resolve().parent / "fixtures" / "vuln"
MIG = ROOT / "db" / "migrations" / "69-vulnerability-management.sql"
#: 1.6.0 migrations that ALTER these tables, applied after 69 in the shape test.
LATER_MIGRATIONS = (ROOT / "db" / "migrations" / "93-vapt-custom-scope.sql",
                    ROOT / "db" / "migrations" / "95-vapt-context-severity.sql")
TABLES = ("vuln_sla_policies", "vuln_scan_targets", "vuln_scan_schedules", "vuln_schedule_targets",
          "vuln_scans", "vuln_scan_scope", "vulnerabilities", "vulnerability_occurrences",
          "vulnerability_controls", "vulnerability_findings", "vulnerability_risks",
          "vulnerability_tasks", "vulnerability_evidence", "vulnerability_sla_marks")
RUNNER_URL = "http://audit-rail-vapt:8000"
PAIRING = "test-pairing-key-0123456789"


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


def _fixture(name: str) -> bytes:
    return (FIX / name).read_bytes()


def _import(client, h, name="scan1.nessus", data=None, *, scan_date=None, fmt="auto",
            include_info=True, expect=201):
    form = {"format": fmt, "include_info": "true" if include_info else "false"}
    if scan_date:
        form["scan_date"] = scan_date
    r = client.post("/api/vulnerabilities/imports", headers=h, data=form,
                    files={"file": (name, data if data is not None else _fixture(name),
                                    "application/octet-stream")})
    assert r.status_code == expect, r.text
    return r.json()


def _vulns(client, h, query=""):
    r = client.get(f"/api/vulnerabilities{query}", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _by_rule(client, h, query=""):
    return {(v["rule_id"], v["ip_address"] or v["host"]): v for v in _vulns(client, h, query)}


def _one(client, h, rule_id):
    hits = [v for v in _vulns(client, h) if v["rule_id"] == rule_id]
    assert len(hits) == 1, (rule_id, hits)
    return hits[0]


def _person(client, h, name="Vee Owner"):
    r = client.post("/api/people", headers=h, json={
        "full_name": name, "email": f"p-{uuid.uuid4().hex[:8]}@example.com"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _control(tid):
    return _q("SELECT id FROM controls WHERE tenant_id=:t ORDER BY code LIMIT 1", t=tid)[0]["id"]


def _activity(tid, **where):
    sql = "SELECT action, entity_type, entity_id FROM activity_log WHERE tenant_id=:t"
    for k in where:
        sql += f" AND {k}=:{k}"
    return [dict(r) for r in _q(sql + " ORDER BY created_at, id", t=tid, **where)]


# ── imports: dedupe, rescan auto-close, reopen ──────────────────────────────────────────

def test_the_same_file_twice_is_one_scan_and_no_duplicates(app_client):
    o = _org(app_client)
    first = _import(app_client, o["h"], scan_date=_day(-3))
    assert first["duplicate"] is False and first["format"] == "nessus"
    assert first["counts"]["new"] == 5 and first["counts"]["received"] == 5
    again = _import(app_client, o["h"], scan_date=_day(-1), expect=200)
    assert again == {"scan_id": first["scan_id"], "duplicate": True, "counts": again["counts"]}
    assert len(_vulns(app_client, o["h"])) == 5
    assert len(_q("SELECT id FROM vuln_scans WHERE tenant_id=:t", t=o["tid"])) == 1
    assert {v["times_seen"] for v in _vulns(app_client, o["h"])} == {1}
    # one activity entry for the import, none per vulnerability
    acts = _activity(o["tid"])
    assert [a["action"] for a in acts if a["action"].startswith("vulnerability.")] == \
        ["vulnerability.report_imported"]
    scans = app_client.get("/api/vulnerabilities/imports", headers=o["h"]).json()
    assert len(scans) == 1 and scans[0]["status"] == "COMPLETED" and scans[0]["source"] == "IMPORT_NESSUS"


def test_overlap_rescan_close_and_reopen(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, "scan1.nessus", scan_date=_day(-20))
    log4j = _one(app_client, h, "156860")
    second = _import(app_client, h, "scan2.nessus", scan_date=_day(-10))
    assert second["counts"]["new"] == 1                       # HTTP TRACE
    assert second["counts"]["seen_again"] == 4
    assert second["counts"]["closed"] == 1                    # Log4j not detected on rescan
    rows = _by_rule(app_client, h)
    assert rows[("42873", "10.20.0.5")]["times_seen"] == 2
    assert rows[("11213", "10.20.0.5")]["times_seen"] == 1
    d = app_client.get(f"/api/vulnerabilities/{log4j['id']}", headers=h).json()
    assert d["status"] == "CLOSED" and d["closed_reason"] == "NOT_DETECTED_ON_RESCAN"
    assert d["closed_at"][:10] == _day(-10)
    assert len(d["occurrences"]) == 1
    # The finding is back in a later report: reopened, SLA restarted from that sighting.
    third = _import(app_client, h, "scan1.nessus", _fixture("scan1.nessus") + b"\n<!-- rescan -->\n",
                    scan_date=_day(-2))
    assert third["counts"]["reopened"] == 1 and third["counts"]["closed"] == 1   # TRACE gone now
    d = app_client.get(f"/api/vulnerabilities/{log4j['id']}", headers=h).json()
    assert d["status"] == "OPEN" and d["reopened_count"] == 1 and d["closed_at"] is None
    assert d["times_seen"] == 2 and d["sla_due_at"][:10] == _day(13)
    assert len(d["occurrences"]) == 2
    assert _one(app_client, h, "11213")["status"] == "CLOSED"


def test_an_older_report_closes_nothing_and_another_tool_never_closes(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, "scan1.nessus", scan_date=_day(-5))
    # last month's report, imported late, is older than every sighting
    old = _import(app_client, h, "scan2.nessus", scan_date=_day(-30))
    assert old["counts"]["closed"] == 0
    assert _one(app_client, h, "156860")["status"] == "OPEN"
    # an Nmap import of the same host is a different scope: Nessus findings stay open
    _import(app_client, h, "nmap.xml", scan_date=_day(-1))
    assert _one(app_client, h, "156860")["status"] == "OPEN"


def test_the_owner_comes_from_the_matched_asset(app_client):
    o = _org(app_client)
    h = o["h"]
    owner = _person(app_client, h, "Dee Bee")
    r = app_client.post("/api/assets", headers=h, json={
        "name": "db-host", "asset_type": "VIRTUAL", "ip_address": "10.20.0.6",
        "owner_person_id": owner})
    assert r.status_code == 201, r.text
    asset = r.json()["id"]
    _import(app_client, h)
    rows = _by_rule(app_client, h)
    for rule in ("70658", "99999"):
        v = rows[(rule, "10.20.0.6")]
        assert v["asset_id"] == asset and v["owner_person_id"] == owner
        assert v["owner_name"] == "Dee Bee" and v["asset_name"] == "db-host"
    assert rows[("156860", "10.20.0.5")]["owner_person_id"] is None
    assert {v["id"] for v in _vulns(app_client, h, f"?asset_id={asset}")} == \
        {rows[("70658", "10.20.0.6")]["id"], rows[("99999", "10.20.0.6")]["id"]}
    unowned = _vulns(app_client, h, "?owner_person_id=none")
    assert len(unowned) == 3


def test_the_report_is_stored_as_read_only_evidence(app_client):
    o = _org(app_client)
    h = o["h"]
    res = _import(app_client, h, "burp.xml")
    ev = res["evidence_id"]
    src = _q("SELECT source_type, connector_type, source_ref FROM evidence_sources WHERE evidence_id=:e",
             e=ev)
    assert src == [{"source_type": "REPORT_IMPORT", "connector_type": "burp", "source_ref": "burp.xml"}]
    scan = app_client.get(f"/api/vulnerabilities/scans/{res['scan_id']}", headers=h).json()
    assert scan["report_evidence"]["id"] == ev and scan["findings"] == 3
    listed = app_client.get("/api/evidence?source=import", headers=h).json()
    assert ev in {e["id"] for e in listed}
    blob = app_client.get(f"/api/evidence/{ev}/file", headers=h)
    assert blob.status_code == 200 and blob.content == _fixture("burp.xml")
    r = app_client.patch(f"/api/evidence/{ev}", headers=h, json={"title": "renamed"})
    assert r.status_code == 409 and "Vulnerabilities" in r.json()["detail"]


def test_import_errors_are_clean_and_leave_nothing_behind(app_client, monkeypatch):
    o = _org(app_client)
    h = o["h"]
    for name in ("xxe.xml", "billion_laughs.xml"):
        r = app_client.post("/api/vulnerabilities/imports", headers=h, data={"format": "auto"},
                            files={"file": (name, _fixture(name), "text/xml")})
        assert r.status_code == 400 and "unsafe XML" in r.json()["detail"], r.text
    r = app_client.post("/api/vulnerabilities/imports", headers=h, data={"format": "csv"},
                        files={"file": ("x.csv", b"host\n1.2.3.4\n", "text/csv")})
    assert r.status_code == 400
    r = app_client.post("/api/vulnerabilities/imports", headers=h, data={"format": "qualys"},
                        files={"file": ("x", b"x", "text/plain")})
    assert r.status_code == 400
    r = app_client.post("/api/vulnerabilities/imports", headers=h, data={"format": "auto"},
                        files={"file": ("x", b"", "text/plain")})
    assert r.status_code == 400
    r = app_client.post("/api/vulnerabilities/imports", headers=h,
                        data={"format": "auto", "scan_date": "yesterday"},
                        files={"file": ("scan1.nessus", _fixture("scan1.nessus"), "text/xml")})
    assert r.status_code == 400
    monkeypatch.setattr("api.routers.vulnerabilities.MAX_IMPORT_BYTES", 1000)
    r = app_client.post("/api/vulnerabilities/imports", headers=h, data={"format": "auto"},
                        files={"file": ("scan1.nessus", _fixture("scan1.nessus"), "text/xml")})
    assert r.status_code == 413 and "25 MB" in r.json()["detail"]
    assert _q("SELECT id FROM vuln_scans WHERE tenant_id=:t", t=o["tid"]) == []
    assert _q("SELECT id FROM evidence WHERE tenant_id=:t", t=o["tid"]) == []


def test_the_real_limit_is_25_mb():
    from api.routers.vulnerabilities import MAX_IMPORT_BYTES
    assert MAX_IMPORT_BYTES == 25 * 1024 * 1024


# ── SLA ─────────────────────────────────────────────────────────────────────────────────

def test_sla_defaults_15_30_90_180_none(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, scan_date=_day(-1))
    due = {v["severity"]: (v["sla_due_at"] or "")[:10] or None for v in _vulns(app_client, h)}
    assert due == {"CRITICAL": _day(14), "HIGH": _day(29), "MEDIUM": _day(89), "LOW": _day(179),
                   "INFO": None}
    pol = app_client.get("/api/vulnerabilities/sla-policies", headers=h).json()["policies"]
    assert [(p["severity"], p["days"], p["overridden"]) for p in pol] == [
        ("CRITICAL", 15, False), ("HIGH", 30, False), ("MEDIUM", 90, False), ("LOW", 180, False),
        ("INFO", None, False)]


def test_sla_override_recomputes_and_reset_restores(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, scan_date=_day(0))
    r = app_client.put("/api/vulnerabilities/sla-policies", headers=h,
                       json={"days": {"CRITICAL": 7, "INFO": 365}})
    assert r.status_code == 200, r.text
    assert r.json()["recomputed"] == 2
    due = {v["severity"]: (v["sla_due_at"] or "")[:10] for v in _vulns(app_client, h)}
    assert due["CRITICAL"] == _day(7) and due["INFO"] == _day(365) and due["HIGH"] == _day(30)
    # a manual due date survives policy changes
    crit = _one(app_client, h, "156860")
    assert app_client.patch(f"/api/vulnerabilities/{crit['id']}", headers=h,
                            json={"sla_due_at": _day(3)}).status_code == 200
    r = app_client.put("/api/vulnerabilities/sla-policies", headers=h,
                       json={"reset": ["CRITICAL", "INFO"]})
    assert r.status_code == 200
    due = {v["severity"]: (v["sla_due_at"] or "")[:10] or None for v in _vulns(app_client, h)}
    assert due["CRITICAL"] == _day(3) and due["INFO"] is None
    # clearing the manual date goes back to the policy
    app_client.patch(f"/api/vulnerabilities/{crit['id']}", headers=h, json={"sla_due_at": None})
    assert _one(app_client, h, "156860")["sla_due_at"][:10] == _day(15)
    for bad in ({"days": {"HIGH": 0}}, {"days": {"HIGH": 5000}}, {"days": {"URGENT": 5}},
                {"reset": ["NOPE"]}):
        assert app_client.put("/api/vulnerabilities/sla-policies", headers=h,
                              json=bad).status_code == 400, bad
    assert app_client.put("/api/vulnerabilities/sla-policies", headers=h,
                          json={"extra": 1}).status_code == 422
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    assert app_client.put("/api/vulnerabilities/sla-policies", headers=editor,
                          json={"days": {"HIGH": 10}}).status_code == 403
    assert app_client.get("/api/vulnerabilities/sla-policies", headers=editor).status_code == 200


def test_overdue_and_due_soon_filters_and_summary(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, scan_date=_day(-40))
    overdue = {v["severity"] for v in _vulns(app_client, h, "?overdue=true")}
    assert overdue == {"CRITICAL", "HIGH"}
    assert all(v["sla_state"] == "overdue" for v in _vulns(app_client, h, "?sla=overdue"))
    assert _vulns(app_client, h, "?sla=due_soon") == []
    _import(app_client, h, "openvas.xml", scan_date=_day(-10))         # CRITICAL due in 5 days
    soon = _vulns(app_client, h, "?sla=due_soon")
    assert [v["severity"] for v in soon] == ["CRITICAL"] and soon[0]["days_to_sla"] == 5
    s = app_client.get("/api/vulnerabilities/summary", headers=h).json()
    assert s["overdue_total"] == 2 and s["due_soon_total"] == 1
    assert s["by_severity"]["CRITICAL"]["open"] == 2 and s["open_total"] == 9
    assert s["sla_days"]["CRITICAL"] == 15 and s["unassigned_open"] == 9
    # the other filters
    assert {v["severity"] for v in _vulns(app_client, h, "?severity=CRITICAL,HIGH")} == {"CRITICAL", "HIGH"}
    assert {v["rule_source"] for v in _vulns(app_client, h, "?source=openvas")} == {"openvas"}
    assert len(_vulns(app_client, h, "?cve=cve-2021-44228")) == 1
    assert len(_vulns(app_client, h, "?q=log4j")) == 1
    assert {v["ip_address"] for v in _vulns(app_client, h, "?host=10.20.0.6")} == {"10.20.0.6"}
    assert app_client.get("/api/vulnerabilities?severity=URGENT", headers=h).status_code == 400
    assert app_client.get("/api/vulnerabilities?status=BOGUS", headers=h).status_code == 400


# ── decisions: risk acceptance, false positive, retest-proven close ─────────────────────

def test_risk_acceptance_needs_approve_and_at_most_365_days(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, scan_date=_day(-40))
    vid = _one(app_client, h, "99999")["id"]
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    url = f"/api/vulnerabilities/{vid}/accept"
    assert app_client.post(url, headers=editor, json={"reason": "compensating control",
                                                     "accepted_until": _day(30)}).status_code == 403
    assert app_client.post(url, headers=h, json={"reason": "x long enough",
                                                "accepted_until": _day(366)}).status_code == 400
    assert app_client.post(url, headers=h, json={"reason": "x long enough",
                                                "accepted_until": _day(0)}).status_code == 400
    assert app_client.post(url, headers=h, json={"reason": "x long enough"}).status_code == 422
    assert app_client.post(url, headers=h, json={"accepted_until": _day(30)}).status_code == 422
    r = app_client.post(url, headers=h, json={"reason": "Segmented VLAN, MFA in front",
                                             "accepted_until": _day(365)})
    assert r.status_code == 200, r.text
    d = app_client.get(f"/api/vulnerabilities/{vid}", headers=h).json()
    assert d["status"] == "RISK_ACCEPTED" and d["accepted_until"][:10] == _day(365)
    assert d["accept_reason"] == "Segmented VLAN, MFA in front" and d["accepted_by_user_id"] == o["uid"]
    assert d["sla_state"] != "overdue"
    assert vid not in {v["id"] for v in _vulns(app_client, h, "?overdue=true")}
    # an editor cannot walk the acceptance back with a plain status change
    assert app_client.patch(f"/api/vulnerabilities/{vid}", headers=editor,
                            json={"status": "OPEN"}).status_code == 403
    # the acceptance lapses: the daily job reopens it
    from api.core.database import engine, tenant_scope
    from api.jobs.vapt import sla_watch_for
    with tenant_scope(o["tid"]), engine.begin() as conn:
        out = sla_watch_for(conn, o["tid"], _day(366))
    assert out["acceptances_lapsed"] == 1
    d = app_client.get(f"/api/vulnerabilities/{vid}", headers=h).json()
    assert d["status"] == "OPEN" and d["reopened_count"] == 1


def test_false_positive_needs_approve_and_records_the_reason(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h)
    vid = _one(app_client, h, "42873")["id"]
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    url = f"/api/vulnerabilities/{vid}/false-positive"
    assert app_client.post(url, headers=editor, json={"reason": "cipher disabled"}).status_code == 403
    assert app_client.post(url, headers=h, json={"reason": "Cipher disabled at the LB"}).status_code == 200
    d = app_client.get(f"/api/vulnerabilities/{vid}", headers=h).json()
    assert d["status"] == "FALSE_POSITIVE" and d["decision_note"] == "Cipher disabled at the LB"
    assert d["closed_reason"] == "FALSE_POSITIVE"
    # neither status is reachable through PATCH
    for st in ("RISK_ACCEPTED", "FALSE_POSITIVE"):
        assert app_client.patch(f"/api/vulnerabilities/{_one(app_client, h, '99999')['id']}",
                                headers=h, json={"status": st}).status_code == 400
    # an admin can reverse it
    assert app_client.patch(f"/api/vulnerabilities/{vid}", headers=h,
                            json={"status": "OPEN"}).status_code == 200
    assert app_client.get(f"/api/vulnerabilities/{vid}", headers=h).json()["reopened_count"] == 1


def test_manual_close_requires_retest_evidence(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h)
    vid = _one(app_client, h, "156860")["id"]
    url = f"/api/vulnerabilities/{vid}"
    assert app_client.patch(url, headers=h, json={"status": "IN_PROGRESS"}).status_code == 200
    assert app_client.patch(url, headers=h, json={"status": "FIXED_PENDING_RETEST"}).status_code == 200
    r = app_client.patch(url, headers=h, json={"status": "CLOSED"})
    assert r.status_code == 409 and "retest" in r.json()["detail"]
    r = app_client.post(f"{url}/retest-evidence", headers=h, data={"note": "re-scanned, clean"},
                        files={"file": ("retest.pdf", b"%PDF-1.4 retest", "application/pdf")})
    assert r.status_code == 201, r.text
    ev = r.json()["evidence_id"]
    d = app_client.get(url, headers=h).json()
    assert d["has_retest_evidence"] and d["evidence"][0]["id"] == ev and d["evidence"][0]["kind"] == "RETEST"
    assert d["status"] == "FIXED_PENDING_RETEST"
    assert app_client.patch(url, headers=h, json={"status": "CLOSED"}).status_code == 200
    d = app_client.get(url, headers=h).json()
    assert d["status"] == "CLOSED" and d["closed_reason"] == "RETEST_VERIFIED"
    assert d["closed_by_user_id"] == o["uid"]
    # upload-and-close in one step
    other = _one(app_client, h, "99999")["id"]
    r = app_client.post(f"/api/vulnerabilities/{other}/retest-evidence", headers=h,
                        data={"close": "true"},
                        files={"file": ("r.txt", b"port closed", "text/plain")})
    assert r.status_code == 201 and r.json()["closed"] is True
    assert app_client.get(f"/api/vulnerabilities/{other}", headers=h).json()["status"] == "CLOSED"
    # a failed retest: the next scan still sees a FIXED_PENDING_RETEST item → OPEN again
    third = _one(app_client, h, "70658")["id"]
    app_client.patch(f"/api/vulnerabilities/{third}", headers=h, json={"status": "FIXED_PENDING_RETEST"})
    _import(app_client, h, "scan2.nessus", scan_date=_day(1))
    assert app_client.get(f"/api/vulnerabilities/{third}", headers=h).json()["status"] == "OPEN"


# ── GRC links ───────────────────────────────────────────────────────────────────────────

def test_controls_findings_risks_tasks_and_evidence_links(app_client):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    _import(app_client, h, scan_date=_day(0))
    vid = _one(app_client, h, "156860")["id"]
    ctl = _control(tid)
    base = f"/api/vulnerabilities/{vid}"
    assert app_client.post(f"{base}/controls/{ctl}", headers=h).status_code == 201
    assert app_client.post(f"{base}/controls/{ctl}", headers=h).status_code == 201       # idempotent
    assert app_client.post(f"{base}/controls/{uuid.uuid4()}", headers=h).status_code == 404

    f1 = app_client.post(f"{base}/finding", headers=h, json={})
    assert f1.status_code == 201, f1.text
    f2 = app_client.post(f"{base}/finding", headers=h, json={"title": "Second view"})
    assert (f1.json()["reference"], f2.json()["reference"]) == ("VF-0001", "VF-0002")
    row = _q("SELECT tenant_id, risk_rating, control_id, due_at, status FROM findings WHERE id=:i",
             i=f1.json()["id"])[0]
    assert row["tenant_id"] == tid and row["risk_rating"] == "high" and row["control_id"] == ctl
    assert row["due_at"][:10] == _day(15) and row["status"] == "open"

    rk = app_client.post(f"{base}/risk", headers=h, json={})
    assert rk.status_code == 201, rk.text
    risk = _q("SELECT inherent_likelihood l, inherent_impact i, status, treatment FROM risks WHERE id=:i",
              i=rk.json()["id"])[0]
    assert (risk["l"], risk["i"], risk["status"], risk["treatment"]) == (4, 5, "OPEN", "PENDING")

    tk = app_client.post(f"{base}/task", headers=h, json={})
    assert tk.status_code == 201, tk.text
    task = _q("SELECT title, next_due_at, status FROM tasks WHERE id=:i", i=tk.json()["id"])[0]
    assert task["title"].startswith("Remediate:") and task["next_due_at"][:10] == _day(15)
    assert len(_q("SELECT id FROM task_runs WHERE task_id=:i", i=tk.json()["id"])) == 1

    ev = app_client.post("/api/evidence", headers=h, data={"title": "Patch ticket", "evidence_type": "report"},
                         files={"file": ("t.pdf", b"%PDF-1.4", "application/pdf")}).json()["id"]
    assert app_client.post(f"{base}/evidence/{ev}", headers=h, json={"kind": "REPORT"}).status_code == 201
    assert app_client.post(f"{base}/evidence/{ev}", headers=h, json={"kind": "WEIRD"}).status_code == 400

    d = app_client.get(base, headers=h).json()
    assert [c["id"] for c in d["controls"]] == [ctl]
    assert {f["reference"] for f in d["findings"]} == {"VF-0001", "VF-0002"}
    assert [r["id"] for r in d["risks"]] == [rk.json()["id"]]
    assert [t_["id"] for t_ in d["tasks"]] == [tk.json()["id"]]
    assert [(e["id"], e["kind"]) for e in d["evidence"]] == [(ev, "REPORT")]
    assert not d["has_retest_evidence"]

    for kind, other in (("controls", ctl), ("risks", rk.json()["id"]), ("tasks", tk.json()["id"]),
                        ("evidence", ev)):
        assert app_client.delete(f"{base}/{kind}/{other}", headers=h).status_code == 200, kind
        assert app_client.delete(f"{base}/{kind}/{other}", headers=h).status_code == 404, kind
    assert app_client.post(f"{base}/risks/{rk.json()['id']}", headers=h).status_code == 201
    assert app_client.post(f"{base}/tasks/{tk.json()['id']}", headers=h).status_code == 201
    d = app_client.get(base, headers=h).json()
    assert d["controls"] == [] and len(d["risks"]) == 1 and len(d["tasks"]) == 1 and d["evidence"] == []

    # creating a risk or a task also needs that module's add permission
    r = app_client.post("/api/roles", headers=h, json={
        "name": "Vuln triage", "permissions": ["vulnerabilities.view", "vulnerabilities.edit"]})
    assert r.status_code == 201, r.text
    triage, _ = _member_with_role(app_client, tid, "Vuln triage")
    assert app_client.post(f"{base}/risk", headers=triage, json={}).status_code == 403
    assert app_client.post(f"{base}/task", headers=triage, json={}).status_code == 403
    assert app_client.post(f"{base}/finding", headers=triage, json={}).status_code == 201


# ── the org-wide findings register ──────────────────────────────────────────────────────

def _assessment(client, h, tid):
    tpl = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO templates (id,tenant_id,bank_name,title,version_label,status,"
                          "created_at) VALUES (:i,:t,'Bank','VRA','V1','active',:n)"),
                  {"i": tpl, "t": tid, "n": "2026-07-01T00:00:00Z"})
    r = client.post("/api/assessments", headers=h, json={"template_id": tpl, "title": "Bank audit"})
    assert r.status_code in (200, 201), r.text
    return r.json()["id"]


def test_findings_register_lists_details_and_patches_capa(app_client):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    _import(app_client, h)
    vid = _one(app_client, h, "156860")["id"]
    vf = app_client.post(f"/api/vulnerabilities/{vid}/finding", headers=h, json={}).json()["id"]
    aid = _assessment(app_client, h, tid)
    af = app_client.post(f"/api/assessments/{aid}/findings", headers=h,
                         json={"title": "No DR test evidence"})
    assert af.status_code == 201, af.text
    af = af.json()["id"]
    manual = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO findings (id, tenant_id, title, status) "
                          "VALUES (:i, :t, 'Walk-in observation', 'open')"), {"i": manual, "t": tid})

    rows = app_client.get("/api/findings", headers=h).json()
    src = {r["id"]: r["source"] for r in rows}
    assert src == {vf: "vulnerability", af: "audit", manual: "manual"}
    for s, want in (("vulnerability", vf), ("audit", af), ("manual", manual)):
        assert [r["id"] for r in app_client.get(f"/api/findings?source={s}", headers=h).json()] == [want]
    ctl = _control(tid)
    owner = _person(app_client, h, "Cap A")
    r = app_client.patch(f"/api/findings/{vf}", headers=h, json={
        "owner_person_id": owner, "due_at": _day(-1), "control_id": ctl, "status": "remediation",
        "root_cause": "Patch window skipped", "corrective_action": "Monthly patch SLA",
        "effectiveness_check": "Rescan after patch shows clean"})
    assert r.status_code == 200, r.text
    d = app_client.get(f"/api/findings/{vf}", headers=h).json()
    assert d["root_cause"] == "Patch window skipped" and d["corrective_action"] == "Monthly patch SLA"
    assert d["effectiveness_checked_at"] and d["owner_name"] == "Cap A" and d["overdue"] is True
    assert d["control_id"] == ctl and [v["id"] for v in d["vulnerabilities"]] == [vid]
    assert app_client.get(f"/api/findings/{af}", headers=h).json()["assessments"][0]["id"] == aid
    assert [r["id"] for r in app_client.get(f"/api/findings?control_id={ctl}", headers=h).json()] == [vf]
    assert [r["id"] for r in app_client.get(f"/api/findings?owner={owner}", headers=h).json()] == [vf]
    assert [r["id"] for r in app_client.get("/api/findings?overdue=true", headers=h).json()] == [vf]
    assert {r["id"] for r in app_client.get("/api/findings?status=active", headers=h).json()} == {vf, af, manual}
    app_client.patch(f"/api/findings/{vf}", headers=h, json={"status": "closed"})
    d = app_client.get(f"/api/findings/{vf}", headers=h).json()
    assert d["status"] == "closed" and d["closed_at"] and d["overdue"] is False
    app_client.patch(f"/api/findings/{vf}", headers=h, json={"status": "open"})
    assert app_client.get(f"/api/findings/{vf}", headers=h).json()["closed_at"] is None
    # validation
    assert app_client.patch(f"/api/findings/{vf}", headers=h, json={"status": "done"}).status_code == 400
    assert app_client.patch(f"/api/findings/{vf}", headers=h, json={}).status_code == 400
    assert app_client.patch(f"/api/findings/{vf}", headers=h,
                            json={"owner_person_id": str(uuid.uuid4())}).status_code == 400
    assert app_client.patch(f"/api/findings/{vf}", headers=h, json={"bogus": 1}).status_code == 422
    assert app_client.get("/api/findings?source=email", headers=h).status_code == 422
    # RBAC: audits.view reads, audits.edit patches
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    assert app_client.get("/api/findings", headers=viewer).status_code == 200
    assert app_client.patch(f"/api/findings/{vf}", headers=viewer,
                            json={"root_cause": "x"}).status_code == 403
    # the assessment views over findings still work
    assert _q("SELECT count(*) n FROM v_assessment_findings WHERE id=:f", f=af)[0]["n"] == 1
    # another organisation
    b = _org(app_client)
    assert app_client.get("/api/findings", headers=b["h"]).json() == []
    assert app_client.get(f"/api/findings/{vf}", headers=b["h"]).status_code == 404
    assert app_client.patch(f"/api/findings/{vf}", headers=b["h"],
                            json={"root_cause": "x"}).status_code == 404


# ── exports ─────────────────────────────────────────────────────────────────────────────

def test_csv_xlsx_and_pdf_exports(app_client):
    o = _org(app_client)
    h = o["h"]
    evil = b'title,severity,host\n"=HYPERLINK(""http://x"")",HIGH,10.9.9.9\n'
    _import(app_client, h, scan_date=_day(-40))
    _import(app_client, h, "evil.csv", evil, fmt="csv")
    r = app_client.get("/api/vulnerabilities/export.csv", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert len(rows) == 6 and {"Severity", "Title", "Status", "CVE", "Host"} <= set(rows[0])
    assert any(x["Title"].startswith("'=") for x in rows)          # formula neutralised
    r = app_client.get("/api/vulnerabilities/export.csv?overdue=true", headers=h)
    assert len(list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))) == 2

    import openpyxl
    r = app_client.get("/api/vulnerabilities/export.xlsx?severity=CRITICAL", headers=h)
    assert r.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(r.content))
    assert wb.sheetnames == ["Vulnerabilities", "Summary"]
    assert wb["Vulnerabilities"].max_row == 2

    r = app_client.get("/api/vulnerabilities/sla-report.pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    scan = app_client.get("/api/vulnerabilities/imports", headers=h).json()[-1]["id"]
    r = app_client.get(f"/api/vulnerabilities/scans/{scan}/report.pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    acts = [a["action"] for a in _activity(o["tid"]) if a["action"] == "vulnerability.exported"]
    assert len(acts) == 4


# ── bundled VAPT, against a mocked runner ───────────────────────────────────────────────

class FakeRunner:
    """Just enough of _docker/vapt/runner.py's API to drive the lifecycle."""

    def __init__(self):
        self.tokens: set[str] = set()
        self.jobs: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []
        self.next_status = "RUNNING"
        self.progress = 40
        self.reject = None
        self.results = {"tools": {"nuclei": _fixture("nuclei.jsonl").decode(),
                                  "naabu": _fixture("naabu.jsonl").decode()},
                        "versions": {"nuclei": "3.3.7", "naabu": "2.3.3",
                                     "nuclei_templates": "10.1.1"}}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.calls.append((request.method, path))
        if path == "/v1/pair":
            if request.headers.get("X-Pairing-Key") != PAIRING:
                return httpx.Response(403, json={"error": "bad pairing key"})
            tok = uuid.uuid4().hex
            self.tokens.add(tok)
            return httpx.Response(201, json={"token": tok})
        if request.headers.get("Authorization", "")[7:] not in self.tokens:
            return httpx.Response(401, json={"error": "unauthorised"})
        if path == "/v1/health":
            return httpx.Response(200, json={"status": "ok", "versions": self.results["versions"]})
        if path == "/v1/jobs" and request.method == "POST":
            body = json.loads(request.content)
            jid = str(uuid.uuid4())
            if self.reject:
                return httpx.Response(200, json={"id": jid, "status": "REJECTED", "error": self.reject})
            self.jobs[jid] = {"body": body, "status": "QUEUED"}
            return httpx.Response(201, json={"id": jid, "status": "QUEUED"})
        parts = path.strip("/").split("/")
        job = self.jobs.get(parts[2]) if len(parts) >= 3 else None
        if job is None:
            return httpx.Response(404, json={"error": "no such job"})
        if len(parts) == 4 and parts[3] == "cancel":
            job["status"] = "CANCELLED"
            return httpx.Response(200, json={"status": "CANCELLED"})
        if len(parts) == 4 and parts[3] == "results":
            return httpx.Response(200, json=self.results)
        if job["status"] != "CANCELLED":
            job["status"] = self.next_status
        return httpx.Response(200, json={"status": job["status"], "progress": self.progress,
                                         "error": "nuclei crashed" if job["status"] == "FAILED" else None})


@pytest.fixture
def runner(monkeypatch):
    from api.core.config import settings
    from api.integrations import vapt_runner
    fake = FakeRunner()
    monkeypatch.setattr(settings, "vapt_runner_url", RUNNER_URL)
    monkeypatch.setattr(settings, "vapt_pairing_key", PAIRING)
    monkeypatch.setattr(vapt_runner, "TRANSPORT", httpx.MockTransport(fake))
    return fake


def _target(client, h, kind="HOST", value="intranet.acme.test", expect=201, **extra):
    body = {"name": f"{kind} {value}", "kind": kind, "value": value, "authorised": True, **extra}
    r = client.post("/api/vulnerabilities/targets", headers=h, json=body)
    assert r.status_code == expect, r.text
    return r.json().get("id")


def _scan(o, sid):
    return _q("SELECT * FROM vuln_scans WHERE id=:i", i=sid)[0]


def test_vapt_lifecycle_queued_running_completed(app_client, runner):
    from api.domain import vapt
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    st = app_client.get("/api/vulnerabilities/vapt/status", headers=h).json()
    assert st["installed"] is True and st["enabled"] is False
    t1 = _target(app_client, h, "HOST", "intranet.acme.test")
    t2 = _target(app_client, h, "HOST", "10.40.0.9")
    body = {"name": "Weekly edge", "profile": "TLS_WEB", "target_ids": [t1, t2], "run_now": True}
    r = app_client.post("/api/vulnerabilities/scans", headers=h, json=body)
    assert r.status_code == 409 and "not enabled" in r.json()["detail"]
    r = app_client.post("/api/vulnerabilities/vapt/enable", headers=h)
    assert r.status_code == 201, r.text
    assert app_client.post("/api/vulnerabilities/vapt/enable", headers=h).status_code == 409
    st = app_client.get("/api/vulnerabilities/vapt/status", headers=h).json()
    assert st["enabled"] is True and st["health"]["status"] == "ok"
    conn_row = _q("SELECT connector_type, mode, status, credentials_ciphertext FROM connectors "
                  "WHERE tenant_id=:t", t=tid)[0]
    assert (conn_row["connector_type"], conn_row["mode"], conn_row["status"]) == ("vapt", "BUNDLED", "ACTIVE")
    assert conn_row["credentials_ciphertext"] and not any(
        tok in conn_row["credentials_ciphertext"] for tok in runner.tokens)

    r = app_client.post("/api/vulnerabilities/scans", headers=h, json=body)
    assert r.status_code == 201, r.text
    sid = r.json()["scan_id"]
    # the BackgroundTask has already handed it to the runner
    s = _scan(o, sid)
    assert s["status"] == "RUNNING" and s["runner_job_id"] in runner.jobs
    sent = runner.jobs[s["runner_job_id"]]["body"]
    assert sent["profile"] == "TLS_WEB" and {x["value"] for x in sent["targets"]} == \
        {"intranet.acme.test", "10.40.0.9"}
    assert vapt.poll(tid, sid) == "RUNNING" and _scan(o, sid)["progress_pct"] == 40
    runner.next_status = "COMPLETED"
    assert vapt.poll(tid, sid) == "COMPLETED"
    s = _scan(o, sid)
    assert s["status"] == "COMPLETED" and s["progress_pct"] == 100 and s["finished_at"]
    assert s["tool_versions"]["nuclei_templates"] == "10.1.1"
    assert s["counts"]["new"] == 7
    vulns = _vulns(app_client, h, f"?scan_id={sid}")
    assert len(vulns) == 7 and {v["rule_source"] for v in vulns} == {"nuclei", "naabu"}
    src = _q("SELECT es.source_type, es.connector_type FROM evidence_sources es "
             "WHERE es.evidence_id=:e", e=s["report_evidence_id"])
    assert src == [{"source_type": "BUNDLED_VAPT", "connector_type": "vapt"}]
    d = app_client.get(f"/api/vulnerabilities/scans/{sid}", headers=h).json()
    assert {x["value"] for x in d["targets"]} == {"intranet.acme.test", "10.40.0.9"}
    assert d["findings"] == 7 and d["report_evidence"]["id"] == s["report_evidence_id"]
    acts = sorted(a["action"] for a in _activity(tid, entity_id=sid))
    assert acts == ["vulnerability.scan_completed", "vulnerability.scan_started"]
    assert app_client.get("/api/vulnerabilities/scans?kind=bundled", headers=h).json()[0]["id"] == sid
    # a second run that no longer sees the exposed .git closes it (same profile = same scope)
    runner.results["tools"]["nuclei"] = "\n".join(
        x for x in _fixture("nuclei.jsonl").decode().splitlines() if "exposed-git" not in x)
    sid2 = app_client.post("/api/vulnerabilities/scans", headers=h, json=body).json()["scan_id"]
    assert vapt.poll(tid, sid2) == "COMPLETED"
    assert _one(app_client, h, "exposed-git")["status"] == "CLOSED"
    assert _scan(o, sid2)["counts"]["closed"] == 1


def test_vapt_failed_rejected_and_cancel(app_client, runner):
    from api.domain import vapt
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    app_client.post("/api/vulnerabilities/vapt/enable", headers=h)
    t1 = _target(app_client, h, "HOST", "intranet.acme.test")
    body = {"name": "s", "profile": "PORTS", "target_ids": [t1]}
    sid = app_client.post("/api/vulnerabilities/scans", headers=h, json=body).json()["scan_id"]
    runner.next_status = "FAILED"
    assert vapt.poll(tid, sid) == "FAILED"
    s = _scan(o, sid)
    assert s["status"] == "FAILED" and "nuclei crashed" in s["error"]
    assert sorted(a["action"] for a in _activity(tid, entity_id=sid)) == \
        ["vulnerability.scan_failed", "vulnerability.scan_started"]
    assert app_client.post(f"/api/vulnerabilities/scans/{sid}/cancel", headers=h).status_code == 409

    runner.next_status = "RUNNING"
    sid = app_client.post("/api/vulnerabilities/scans", headers=h, json=body).json()["scan_id"]
    job = _scan(o, sid)["runner_job_id"]
    assert app_client.delete(f"/api/vulnerabilities/scans/{sid}", headers=h).status_code == 409
    r = app_client.post(f"/api/vulnerabilities/scans/{sid}/cancel", headers=h)
    assert r.status_code == 200 and r.json()["status"] == "CANCELLED"
    assert runner.jobs[job]["status"] == "CANCELLED" and ("POST", f"/v1/jobs/{job}/cancel") in runner.calls
    assert _scan(o, sid)["status"] == "CANCELLED"
    assert vapt.poll(tid, sid) == "CANCELLED"                       # nothing more happens
    assert app_client.delete(f"/api/vulnerabilities/scans/{sid}", headers=h).status_code == 200

    runner.reject = "10.0.0.1: resolves to a denied address"
    sid = app_client.post("/api/vulnerabilities/scans", headers=h, json=body).json()["scan_id"]
    s = _scan(o, sid)
    assert s["status"] == "FAILED" and "denied address" in s["error"]


def test_vapt_without_the_runner_installed(app_client, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "vapt_runner_url", "")
    o = _org(app_client)
    h = o["h"]
    assert app_client.get("/api/vulnerabilities/vapt/status", headers=h).json()["installed"] is False
    assert app_client.post("/api/vulnerabilities/vapt/enable", headers=h).status_code == 409
    t1 = _target(app_client, h, "HOST", "intranet.acme.test")
    r = app_client.post("/api/vulnerabilities/scans", headers=h,
                        json={"name": "x", "profile": "PORTS", "target_ids": [t1]})
    assert r.status_code == 409
    from api.jobs.vapt import poll_running_scans, run_due_schedules
    assert poll_running_scans() == {"submitted": 0, "polled": 0} and run_due_schedules() == 0


def test_target_allow_list_is_enforced(app_client, runner):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    app_client.post("/api/vulnerabilities/vapt/enable", headers=h)
    r = app_client.post("/api/vulnerabilities/targets", headers=h,
                        json={"name": "x", "kind": "HOST", "value": "a.acme.test"})
    assert r.status_code == 400 and "authorised" in r.json()["detail"]
    for kind, value in (("HOST", "169.254.169.254"), ("CIDR", "10.0.0.0/8"), ("HOST", "127.0.0.1"),
                        ("CIDR", "224.0.0.0/24"), ("URL", "ftp://x.acme.test"), ("HOST", "bad host!"),
                        ("NETWORK", "1.2.3.4")):
        _target(app_client, h, kind, value, expect=400)
    host = _target(app_client, h, "HOST", "Web.Acme.Test")
    _target(app_client, h, "HOST", "web.acme.test", expect=409)          # normalised duplicate
    image = _target(app_client, h, "IMAGE", "registry.acme.test/payments:1.4")
    cidr = _target(app_client, h, "CIDR", "10.50.0.0/24")
    tg = {t_["id"]: t_ for t_ in app_client.get("/api/vulnerabilities/targets", headers=h).json()}
    assert tg[host]["value"] == "web.acme.test" and tg[host]["approved_by_user_id"] == o["uid"]
    assert tg[cidr]["enabled"] is True

    def start(profile, ids):
        return app_client.post("/api/vulnerabilities/scans", headers=h,
                               json={"name": "s", "profile": profile, "target_ids": ids})
    assert start("PORTS", [image]).status_code == 400                    # IMAGE needs CONTAINER_IMAGE
    assert start("CONTAINER_IMAGE", [host]).status_code == 400
    assert start("CONTAINER_IMAGE", [image]).status_code == 201
    assert start("PORTS", [str(uuid.uuid4())]).status_code == 400        # not on the allow-list
    assert start("PORTS", []).status_code == 400
    assert start("NUKE", [host]).status_code == 400
    b = _org(app_client)
    b_target = _target(app_client, b["h"], "HOST", "b.example.test")
    assert start("PORTS", [b_target]).status_code == 400                 # another org's target
    assert app_client.patch(f"/api/vulnerabilities/targets/{cidr}", headers=h,
                            json={"enabled": False}).status_code == 200
    r = start("PORTS", [cidr])
    assert r.status_code == 400 and "disabled" in r.json()["detail"]
    # kind and value are immutable once approved
    assert app_client.patch(f"/api/vulnerabilities/targets/{host}", headers=h,
                            json={"value": "evil.test"}).status_code == 422
    editor, _ = _member_with_role(app_client, tid, "Editor")
    assert app_client.post("/api/vulnerabilities/targets", headers=editor, json={
        "name": "x", "kind": "HOST", "value": "e.acme.test", "authorised": True}).status_code == 403
    r = app_client.post("/api/vulnerabilities/scans", headers=editor,
                        json={"name": "s", "profile": "PORTS", "target_ids": [host]})
    assert r.status_code == 403
    assert app_client.get("/api/vulnerabilities/targets", headers=editor).status_code == 200
    assert app_client.delete(f"/api/vulnerabilities/targets/{host}", headers=h).status_code == 200


def test_schedules_queue_scans_when_due(app_client, runner):
    from api.core.database import engine, tenant_scope
    from api.domain import vapt
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    app_client.post("/api/vulnerabilities/vapt/enable", headers=h)
    t1 = _target(app_client, h, "HOST", "intranet.acme.test")
    r = app_client.post("/api/vulnerabilities/scans", headers=h, json={
        "name": "Monthly ports", "profile": "PORTS", "target_ids": [t1], "run_now": False,
        "frequency": "MONTHLY", "next_run_at": _day(1)})
    assert r.status_code == 201 and r.json()["scan_id"] is None
    sched = r.json()["schedule_id"]
    with tenant_scope(tid), engine.begin() as conn:
        assert vapt.run_due_schedules_for(conn, tid, now=_day(0) + "T12:00:00Z") == []
    with tenant_scope(tid), engine.begin() as conn:
        queued = vapt.run_due_schedules_for(conn, tid, now=_day(2) + "T00:00:00Z")
    assert len(queued) == 1
    s = _scan(o, queued[0])
    assert s["status"] == "QUEUED" and s["schedule_id"] == sched and s["profile"] == "PORTS"
    row = app_client.get("/api/vulnerabilities/schedules", headers=h).json()[0]
    assert row["next_run_at"][:10] > _day(2) and row["target_ids"] == [t1]
    assert vapt.submit(tid, queued[0]) == "RUNNING"
    for bad in ({"frequency": "DAILY"}, {"target_ids": [str(uuid.uuid4())]}, {"enabled": None}):
        assert app_client.patch(f"/api/vulnerabilities/schedules/{sched}", headers=h,
                                json=bad).status_code == 400, bad
    assert app_client.delete(f"/api/vulnerabilities/schedules/{sched}", headers=h).status_code == 200


def _load_runner_module():
    spec = importlib.util.spec_from_file_location("vapt_runner_container", ROOT / "_docker" / "vapt" / "runner.py")
    mod = importlib.util.module_from_spec(spec)
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


def test_runner_deny_list_unit():
    r = _load_runner_module()
    denied = [ipaddress.ip_network(n) for n in r.ALWAYS_DENIED + r.DOCKER_DEFAULTS]
    denied.append(ipaddress.ip_network("10.99.0.7/32"))              # what audit-rail-api resolves to
    names = r.denied_names()
    dns = {"metadata.evil.test": {"169.254.169.254"}, "api.internal.test": {"10.99.0.7"},
           "split.test": {"203.0.113.9", "172.17.0.3"}, "ok.acme.test": {"203.0.113.10"}}

    def check(kind, value):
        return r.check_target(kind, value, denied=denied, names=names, resolve=lambda h: dns.get(h, set()))

    for kind, value in [("HOST", "169.254.169.254"), ("HOST", "metadata.evil.test"),
                        ("HOST", "audit-rail-api"), ("HOST", "audit-rail-postgres"),
                        ("HOST", "api.internal.test"), ("HOST", "split.test"),
                        ("HOST", "127.0.0.1"), ("HOST", "224.0.0.251"), ("HOST", "::1"),
                        ("CIDR", "172.17.0.0/24"), ("CIDR", "169.254.0.0/24"), ("CIDR", "10.0.0.0/16"),
                        ("URL", "http://audit-rail-ui:8080/"), ("URL", "http://169.254.169.254/latest"),
                        ("URL", "file:///etc/passwd"), ("HOST", "unresolvable.test"),
                        ("IMAGE", "audit-rail-api.local/x"), ("WHAT", "x")]:
        with pytest.raises(r.Refused):
            check(kind, value)
    assert check("HOST", "ok.acme.test") == "ok.acme.test"
    assert check("HOST", "203.0.113.5") == "203.0.113.5"
    assert check("CIDR", "10.20.0.0/24") == "10.20.0.0/24"
    assert check("URL", "https://ok.acme.test/login") == "https://ok.acme.test/login"
    assert check("IMAGE", "nginx:1.27") == "nginx:1.27"
    assert r.NUCLEI_RATE == ["-rl", "50", "-c", "10"] and r.NAABU_RATE[:2] == ["-rate", "500"]


def test_the_scanner_image_never_contains_nmap():
    for path in (ROOT / "_docker" / "dockerfile" / "audit-rail-vapt.Dockerfile",
                 ROOT / "_docker" / "vapt" / "runner.py",
                 ROOT / "_docker" / "compose" / "audit-rail-vapt.compose.yml"):
        assert "nmap" not in path.read_text().lower(), path.name
    compose = (ROOT / "_docker" / "compose" / "audit-rail-vapt.compose.yml").read_text()
    assert 'profiles: ["vapt"]' in compose and "\n    ports:" not in compose
    assert "read_only: true" in compose and "mem_limit: 1g" in compose and "cpus: 1" in compose


# ── the SLA job ─────────────────────────────────────────────────────────────────────────

def test_sla_watch_bells_once_per_threshold(app_client, monkeypatch):
    from api.core.database import engine, tenant_scope
    from api.jobs.vapt import sla_watch_for
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    _import(app_client, h, "openvas.xml", scan_date=_day(-10))       # CRITICAL due in 5 days
    _import(app_client, h, "burp.xml", scan_date=_day(-31))          # HIGH breached yesterday

    def run(today):
        with tenant_scope(tid), engine.begin() as conn:
            return sla_watch_for(conn, tid, today)
    first = run(_day(0))
    assert first["due_soon"] == 1 and first["breached"] == 1
    assert run(_day(0)) == {"due_soon": 0, "breached": 0, "acceptances_lapsed": 0}
    notes = _q("SELECT type, entity_type, entity_id, user_id FROM notifications WHERE tenant_id=:t",
               t=tid)
    assert len(notes) == 2 and {n["type"] for n in notes} == {"vulnerability_sla"}
    assert {n["entity_type"] for n in notes} == {"vulnerability"} and {n["user_id"] for n in notes} == {o["uid"]}
    marks = _q("SELECT kind FROM vulnerability_sla_marks WHERE tenant_id=:t ORDER BY kind", t=tid)
    assert [m["kind"] for m in marks] == ["BREACHED", "DUE_SOON"]
    # the due-soon one breaches later: one more bell
    assert run(_day(6))["breached"] == 1
    assert _q("SELECT count(*) n FROM email_deliveries WHERE tenant_id=:t", t=tid)[0]["n"] == 0


# ── RBAC ────────────────────────────────────────────────────────────────────────────────

def test_rbac_matrix(app_client):
    o = _org(app_client)
    tid = o["tid"]
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    r = app_client.post("/api/roles", headers=o["h"], json={"name": "Assets only",
                                                            "permissions": ["assets.view"]})
    nobody, _ = _member_with_role(app_client, tid, "Assets only")
    _import(app_client, o["h"])
    vids = [v["id"] for v in _vulns(app_client, o["h"])]

    def can_do(h, vid):
        return {
            "view": app_client.get("/api/vulnerabilities", headers=h).status_code,
            "detail": app_client.get(f"/api/vulnerabilities/{vid}", headers=h).status_code,
            "summary": app_client.get("/api/vulnerabilities/summary", headers=h).status_code,
            "export": app_client.get("/api/vulnerabilities/export.csv", headers=h).status_code,
            "import": app_client.post("/api/vulnerabilities/imports", headers=h, data={"format": "csv"},
                                      files={"file": ("x.csv", f"title,severity\nT {uuid.uuid4()},LOW\n".encode(),
                                                      "text/csv")}).status_code,
            "edit": app_client.patch(f"/api/vulnerabilities/{vid}", headers=h,
                                     json={"notes": "x"}).status_code,
            "approve": app_client.post(f"/api/vulnerabilities/{vid}/false-positive", headers=h,
                                       json={"reason": "not real"}).status_code,
            "delete": app_client.delete(f"/api/vulnerabilities/{vid}", headers=h).status_code,
        }

    ok = {"view": 200, "detail": 200, "summary": 200, "export": 200, "import": 201, "edit": 200}
    assert can_do(o["h"], vids[0]) == {**ok, "approve": 200, "delete": 200}
    assert can_do(admin, vids[1]) == {**ok, "approve": 200, "delete": 200}
    assert can_do(editor, vids[2]) == {**ok, "approve": 403, "delete": 403}
    ro = {"view": 200, "detail": 200, "summary": 200, "export": 200}
    assert can_do(viewer, vids[3]) == {**ro, "import": 403, "edit": 403, "approve": 403, "delete": 403}
    assert set(can_do(nobody, vids[3]).values()) == {403}


def test_system_roles_hold_the_module():
    from api.core.permissions import MODULE_LABELS, MODULES, SYSTEM_ROLES
    assert MODULES["vulnerabilities"] == ("view", "add", "edit", "delete", "approve")
    assert MODULE_LABELS["vulnerabilities"] == "Vulnerabilities"
    perms = {name: {a for m, a in spec["permissions"]() if m == "vulnerabilities"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete", "approve"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}


def test_api_token_scopes_and_guests(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h)
    vid = _vulns(app_client, h)[0]["id"]

    def tok(perms):
        body = {"name": "siem", "permissions": perms}
        if any(not p.endswith(".view") for p in perms):
            body["actor_user_id"] = o["uid"]
        r = app_client.post("/api/api-tokens", headers=h, json=body)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = tok(["vulnerabilities.view"])
    assert app_client.get("/api/vulnerabilities", headers=reader).status_code == 200
    assert app_client.get(f"/api/vulnerabilities/{vid}", headers=reader).status_code == 200
    assert app_client.patch(f"/api/vulnerabilities/{vid}", headers=reader,
                            json={"notes": "x"}).status_code == 403
    assert app_client.get("/api/vulnerabilities", headers=tok(["assets.view"])).status_code == 403
    writer = tok(["vulnerabilities.view", "vulnerabilities.add"])
    assert _import(app_client, writer, "naabu.jsonl")["counts"]["new"] == 3
    assert app_client.delete(f"/api/vulnerabilities/{vid}", headers=writer).status_code == 403

    aid = _assessment(app_client, h, o["tid"])
    inv = app_client.post(f"/api/assessments/{aid}/guests", headers=h, json={
        "email": f"auditor-{uuid.uuid4().hex[:6]}@bank.example", "full_name": "A. Auditor",
        "firm": "Bank", "expires_at": "2027-12-31"})
    assert inv.status_code == 201, inv.text
    guest = {"Authorization": f"Bearer {inv.json()['access_token']}"}
    for path in ("/api/vulnerabilities", f"/api/vulnerabilities/{vid}", "/api/vulnerabilities/summary",
                 "/api/findings"):
        assert app_client.get(path, headers=guest).status_code in (401, 403), path


# ── tenant isolation ────────────────────────────────────────────────────────────────────

def test_another_organisation_sees_and_touches_nothing(app_client, runner):
    a, b = _org(app_client), _org(app_client)
    ah, bh = a["h"], b["h"]
    res = _import(app_client, ah)
    vid = _one(app_client, ah, "156860")["id"]
    app_client.post("/api/vulnerabilities/vapt/enable", headers=ah)
    target = _target(app_client, ah)
    assert _vulns(app_client, bh) == []
    assert app_client.get("/api/vulnerabilities/summary", headers=bh).json()["open_total"] == 0
    assert app_client.get("/api/vulnerabilities/imports", headers=bh).json() == []
    assert app_client.get("/api/vulnerabilities/targets", headers=bh).json() == []
    assert "Log4j" not in app_client.get("/api/vulnerabilities/export.csv", headers=bh).content.decode("utf-8-sig")
    b_ctl = _control(b["tid"])
    for method, path, kw in [
        ("get", f"/api/vulnerabilities/{vid}", {}),
        ("patch", f"/api/vulnerabilities/{vid}", {"json": {"notes": "x"}}),
        ("delete", f"/api/vulnerabilities/{vid}", {}),
        ("post", f"/api/vulnerabilities/{vid}/accept", {"json": {"reason": "nope nope",
                                                                  "accepted_until": _day(10)}}),
        ("post", f"/api/vulnerabilities/{vid}/false-positive", {"json": {"reason": "nope"}}),
        ("post", f"/api/vulnerabilities/{vid}/controls/{b_ctl}", {}),
        ("post", f"/api/vulnerabilities/{vid}/finding", {"json": {}}),
        ("post", f"/api/vulnerabilities/{vid}/risk", {"json": {}}),
        ("post", f"/api/vulnerabilities/{vid}/task", {"json": {}}),
        ("post", f"/api/vulnerabilities/{vid}/retest-evidence",
         {"files": {"file": ("x", b"x", "text/plain")}}),
        ("get", f"/api/vulnerabilities/scans/{res['scan_id']}", {}),
        ("get", f"/api/vulnerabilities/scans/{res['scan_id']}/report.pdf", {}),
        ("delete", f"/api/vulnerabilities/scans/{res['scan_id']}", {}),
        ("post", f"/api/vulnerabilities/scans/{res['scan_id']}/cancel", {}),
        ("patch", f"/api/vulnerabilities/targets/{target}", {"json": {"enabled": False}}),
        ("delete", f"/api/vulnerabilities/targets/{target}", {}),
    ]:
        assert getattr(app_client, method)(path, headers=bh, **kw).status_code == 404, (method, path)
    # a's own control cannot be linked from b, and b's control cannot be linked to a's vuln
    a_vid = vid
    assert app_client.post(f"/api/vulnerabilities/{a_vid}/controls/{b_ctl}", headers=ah).status_code == 404
    # b importing the very same file is its own scan, not a duplicate of a's
    assert _import(app_client, bh)["duplicate"] is False
    assert app_client.post("/api/vulnerabilities/bulk-assign", headers=bh,
                           json={"ids": [vid]}).json()["updated"] == 0


def test_rls_hides_other_tenants_rows_from_the_app_role(app_client, runner):
    from api.core.database import engine, tenant_scope
    from api.domain import vapt
    from api.jobs.vapt import sla_watch_for
    a, b = _org(app_client), _org(app_client)
    h, tid = a["h"], a["tid"]
    app_client.put("/api/vulnerabilities/sla-policies", headers=h, json={"days": {"HIGH": 5}})
    app_client.post("/api/vulnerabilities/vapt/enable", headers=h)
    t1 = _target(app_client, h)
    runner.next_status = "COMPLETED"
    sid = app_client.post("/api/vulnerabilities/scans", headers=h, json={
        "name": "s", "profile": "TLS_WEB", "target_ids": [t1], "frequency": "WEEKLY"}).json()["scan_id"]
    vapt.poll(tid, sid)
    _import(app_client, h, scan_date=_day(-40))
    vid = _one(app_client, h, "156860")["id"]
    for kind in ("finding", "risk", "task"):
        app_client.post(f"/api/vulnerabilities/{vid}/{kind}", headers=h, json={})
    app_client.post(f"/api/vulnerabilities/{vid}/controls/{_control(tid)}", headers=h)
    app_client.post(f"/api/vulnerabilities/{vid}/retest-evidence", headers=h,
                    files={"file": ("r.txt", b"retest", "text/plain")})
    with tenant_scope(tid), engine.begin() as conn:
        sla_watch_for(conn, tid, _day(0))
    for scope, want_rows in ((tid, True), (b["tid"], False)):
        with tenant_scope(scope), engine.connect() as c:
            for table in TABLES:
                n = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"),
                              {"t": tid}).scalar()
                assert (n > 0) is want_rows, (table, scope, n)
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO vuln_sla_policies (tenant_id, severity, days) "
                                  "VALUES (:t, 'LOW', 10)"), {"t": tid})
    rls = {r["relname"]: (r["relrowsecurity"], r["relforcerowsecurity"]) for r in _q(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(:t)",
        t=list(TABLES))}
    assert rls == {t_: (True, True) for t_ in TABLES}


# ── the hand migration and the boot guard ───────────────────────────────────────────────

def _apply_migration(conn, path=None):
    from _db import split_sql
    for stmt in split_sql((path or MIG).read_text()):
        conn.execute(sqltext(stmt))


def _drop_69(c):
    for tbl in reversed(TABLES):
        c.execute(sqltext(f"DROP TABLE {tbl}"))
    # the #36 shape of the evidence_sources check, before BUNDLED_VAPT existed
    c.execute(sqltext("ALTER TABLE evidence_sources DROP CONSTRAINT evidence_sources_source_type_check"))
    c.execute(sqltext("ALTER TABLE evidence_sources ADD CONSTRAINT evidence_sources_source_type_check "
                      "CHECK (source_type IN ('CONNECTOR', 'REPORT_IMPORT')) NOT VALID"))


def test_migration_creates_everything_on_a_pre_69_database_twice(app_client):
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _drop_69(c)
            _apply_migration(c)
            _apply_migration(c)
            have = set(c.execute(sqltext(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename = ANY(:t)"),
                {"t": list(TABLES)}).scalars())
            assert have == set(TABLES)
            check = c.execute(sqltext(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint "
                "WHERE conname='evidence_sources_source_type_check'")).scalar()
            assert "BUNDLED_VAPT" in check and "REPORT_IMPORT" in check
            pols = c.execute(sqltext(
                "SELECT count(*) FROM pg_policies WHERE policyname='tenant_isolation' "
                "AND tablename = ANY(:t)"), {"t": list(TABLES)}).scalar()
            assert pols == len(TABLES)
            forced = c.execute(sqltext(
                "SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class "
                "WHERE relname = ANY(:t)"), {"t": list(TABLES)}).scalar()
            assert forced
            for tbl in TABLES:
                assert c.execute(sqltext(f"SELECT has_table_privilege('app_rw','{tbl}','DELETE')")).scalar()
            trg = set(c.execute(sqltext(
                "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid::regclass::text = ANY(:t)"),
                {"t": list(TABLES)}).scalars())
            assert len(trg) == 4
            idx = set(c.execute(sqltext(
                "SELECT indexname FROM pg_indexes WHERE indexname LIKE 'ix_vuln%' OR indexname LIKE 'uq_vuln%'"
            )).scalars())
            assert {"ix_vuln_open", "ix_vuln_cves", "uq_vuln_scan_external", "ix_vuln_occ_scan"} <= idx
            cons = set(c.execute(sqltext(
                "SELECT conname FROM pg_constraint WHERE conrelid = 'vulnerabilities'::regclass")).scalars())
            assert {"vuln_accepted_has_terms", "vuln_closed_has_when"} <= cons
        finally:
            tx.rollback()


def test_migration_matches_schema_sql_columns(app_client):
    def shape(c):
        return sorted(tuple(r) for r in c.execute(sqltext(
            "SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default,'') "
            "FROM information_schema.columns WHERE table_name = ANY(:t)"), {"t": list(TABLES)}))

    def constraints(c):
        return sorted(tuple(r) for r in c.execute(sqltext(
            "SELECT conrelid::regclass::text, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid::regclass::text = ANY(:t)"), {"t": list(TABLES)}))
    with _owner().connect() as c:
        tx = c.begin()
        try:
            fresh, fresh_cons = shape(c), constraints(c)
            _drop_69(c)
            _apply_migration(c)
            # The 1.6.0 ALTERs of these tables, in the 1.6.0 order, so the comparison is with
            # today's schema.sql: #93 (CUSTOM profile + scope), then #95 (severity in context).
            for later in LATER_MIGRATIONS:
                _apply_migration(c, later)
            assert shape(c) == fresh
            assert constraints(c) == fresh_cons
        finally:
            tx.rollback()


def test_migration_backfills_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 69')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='vulnerabilities' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        return {(r["name"], r["action"]) for r in _q(
            "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
            "WHERE r.tenant_id=:t AND rp.module='vulnerabilities'", t=tid)}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", a) for a in ("view", "add", "edit", "delete", "approve")} | \
            {("Editor", "view"), ("Editor", "add"), ("Editor", "edit"), ("Viewer", "view")}


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_creates_no_view_and_old_migrations_are_untouched():
    body = MIG.read_text().upper()
    assert "CREATE VIEW" not in body and "CREATE OR REPLACE VIEW" not in body


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    tables = {tb for tb, _c in hints if tb in TABLES}
    assert tables == set(TABLES)
    for (tb, _col), hint in hints.items():
        if tb in TABLES:
            # a 1.6.0 column on one of these tables names its own migration instead
            assert any(m.name in hint for m in (MIG, *LATER_MIGRATIONS)), hint
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE vulnerability_sla_marks RENAME COLUMN notified_at TO na_x"))
    try:
        with pytest.raises(RuntimeError, match="69-vulnerability-management.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE vulnerability_sla_marks RENAME COLUMN na_x TO notified_at"))


def test_static_routes_are_not_captured_as_ids(app_client):
    h = _org(app_client)["h"]
    for path in ("/api/vulnerabilities/summary", "/api/vulnerabilities/export.csv",
                 "/api/vulnerabilities/export.xlsx", "/api/vulnerabilities/sla-report.pdf",
                 "/api/vulnerabilities/sla-policies", "/api/vulnerabilities/scans",
                 "/api/vulnerabilities/targets", "/api/vulnerabilities/schedules",
                 "/api/vulnerabilities/imports", "/api/vulnerabilities/imports/formats",
                 "/api/vulnerabilities/vapt/status"):
        assert app_client.get(path, headers=h).status_code == 200, path


def test_webhook_events_and_job_registration():
    from api.core.webhooks import EVENT_TYPES
    assert {"vulnerability.sla_breached", "vulnerability.scan_completed"} <= set(EVENT_TYPES)
    from api.jobs import vapt as job
    names = {f.__name__ for f, _kw in job.JOBS}
    assert names == {"poll_running_scans", "run_due_schedules", "sla_watch"}
    from api.integrations import registry
    assert "vapt" in {ct.key for ct in registry.all_types()}
