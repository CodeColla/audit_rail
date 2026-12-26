"""#34 — two organisations: every privacy table is invisible across tenants to the app role (RLS),
a cross-tenant write is refused by the policy, every list/report/summary hides the other org's
rows, every by-id route answers 404, and links to another org's data items, vendors, evidence,
risks or people are refused."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_34_privacy import (_activity, _approve, _data_item, _dpia, _evidence, _ok, _org,
                                   _person, _ready_for_review, _request, _risk, _run_job, _vendor,
                                   _day, _today)
from tests.test_34_migration import TABLES


def _world(client):
    """One of everything, in one organisation, so every table has a row."""
    o = _org(client)
    h = o["h"]
    signer = _person(client, h, "Sig Ner")
    item, vendor = _data_item(client, h, "Secret item"), _vendor(client, h, "Secret vendor")
    pa = _activity(client, h, name="Secret activity", data_item_ids=[item],
                   third_parties=[{"third_party_id": vendor, "role": "PROCESSOR"}])["id"]
    dpia = _dpia(client, h, title="Secret DPIA", processing_activity_id=pa)["id"]
    ev, risk = _evidence(client, h), _risk(client, h)
    _ok(client.post(f"/api/privacy/dpias/{dpia}/evidence", headers=h, json={"evidence_id": ev}))
    _ok(client.post(f"/api/privacy/dpias/{dpia}/risks", headers=h, json={"risk_id": risk}))
    finding = _ok(client.post(f"/api/privacy/dpias/{dpia}/findings", headers=h,
                              json={"title": "Secret finding"}), 201)["id"]
    _ready_for_review(client, h, dpia, signer)
    _approve(client, h, h, dpia, signer)
    rr = _request(client, h, received_at=_day(-29))["id"]
    _ok(client.post(f"/api/privacy/rights-requests/{rr}/evidence", headers=h, json={"evidence_id": ev}))
    _run_job(o["tid"], _today())
    _ok(client.get("/api/privacy/deadline-policies", headers=h))
    return {**o, "pa": pa, "dpia": dpia, "rr": rr, "ev": ev, "risk": risk, "finding": finding,
            "item": item, "vendor": vendor, "signer": signer}


def test_rls_hides_every_table_from_the_other_tenant(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    from api.core.database import engine, tenant_scope
    a = _world(app_client)
    b = _org(app_client)
    for tid, should_see in ((a["tid"], True), (b["tid"], False)):
        with tenant_scope(tid), engine.connect() as c:
            for table in TABLES:
                n = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"),
                              {"t": a["tid"]}).scalar()
                assert (n > 0) is should_see, (table, tid, n)
                # and with no WHERE at all: only the scoped tenant's own rows come back
                others = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id <> :t"),
                                   {"t": tid}).scalar()
                assert others == 0, (table, tid)
        with tenant_scope(tid), engine.connect() as c:
            q = c.execute(sqltext("SELECT count(*) FROM v_work_queue WHERE entity_id IN (:d, :r)"),
                          {"d": a["dpia"], "r": a["rr"]}).scalar()
            assert (q > 0) is should_see
    # a cross-tenant write is refused by the policy, not just by the app
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO processing_activities (id, tenant_id, reference, name, "
                                  "purpose, regime) VALUES (:i, :t, 'PA-9999', 'probe', 'p', 'GDPR')"),
                          {"i": str(uuid.uuid4()), "t": a["tid"]})
        with engine.begin() as c:
            for table, col in (("rights_requests", "id"), ("dpias", "id"),
                               ("rights_request_deadline_marks", "request_id")):
                n = c.execute(sqltext(f"DELETE FROM {table} WHERE {col} IN (:r, :d)"),
                              {"r": a["rr"], "d": a["dpia"]}).rowcount
                assert n == 0, table


def test_every_route_is_tenant_scoped(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    a, b = _world(app_client), _org(app_client)
    bh = b["h"]
    # lists, reports and summaries: nothing of A's
    assert _ok(app_client.get("/api/privacy/processing-activities", headers=bh)) == []
    assert _ok(app_client.get(f"/api/privacy/processing-activities?data_item_id={a['item']}", headers=bh)) == []
    assert _ok(app_client.get("/api/privacy/dpias?all_versions=true", headers=bh)) == []
    assert _ok(app_client.get("/api/privacy/rights-requests", headers=bh)) == []
    assert _ok(app_client.get("/api/privacy/data-item-usage", headers=bh)) == {}
    s = _ok(app_client.get("/api/privacy/summary", headers=bh))
    assert s["requests_total"] == {"open": 0, "overdue": 0, "due_7d": 0}
    card = _ok(app_client.get("/api/dashboard", headers=bh))["privacy"]
    assert card["open_requests"] == 0 and card["dpias_awaiting_signoff"] == 0
    for path in ("/api/privacy/processing-activities/report.csv", "/api/privacy/rights-requests/report.csv"):
        body = app_client.get(path, headers=bh).content.decode("utf-8-sig")
        assert "Secret" not in body and "DSR-0001" not in body and "PA-0001" not in body
    assert a["finding"] not in {f["id"] for f in _ok(app_client.get("/api/findings?source=privacy", headers=bh))}
    # B's own numbering starts fresh
    assert _activity(app_client, bh)["reference"] == "PA-0001"
    assert _request(app_client, bh)["reference"] == "DSR-0001"

    pa, d, rr, ev, risk = a["pa"], a["dpia"], a["rr"], a["ev"], a["risk"]
    for method, path, kw in [
        ("get", f"/api/privacy/processing-activities/{pa}", {}),
        ("patch", f"/api/privacy/processing-activities/{pa}", {"json": {"sources": "x"}}),
        ("delete", f"/api/privacy/processing-activities/{pa}", {}),
        ("put", f"/api/privacy/processing-activities/{pa}/data-items", {"json": {"data_item_ids": []}}),
        ("put", f"/api/privacy/processing-activities/{pa}/third-parties", {"json": {"links": []}}),
        ("get", f"/api/privacy/dpias/{d}", {}),
        ("patch", f"/api/privacy/dpias/{d}", {"json": {"next_review_at": _day(5)}}),
        ("delete", f"/api/privacy/dpias/{d}", {}),
        ("put", f"/api/privacy/dpias/{d}/answers", {"json": {"answers": []}}),
        ("post", f"/api/privacy/dpias/{d}/submit", {}),
        ("post", f"/api/privacy/dpias/{d}/withdraw", {}),
        ("post", f"/api/privacy/dpias/{d}/decide", {"json": {"decision": "REJECTED", "note": "x"}}),
        ("post", f"/api/privacy/dpias/{d}/amend", {"json": {"reason": "x"}}),
        ("post", f"/api/privacy/dpias/{d}/evidence", {"json": {"evidence_id": ev}}),
        ("delete", f"/api/privacy/dpias/{d}/evidence/{ev}", {}),
        ("post", f"/api/privacy/dpias/{d}/risks", {"json": {"risk_id": risk}}),
        ("delete", f"/api/privacy/dpias/{d}/risks/{risk}", {}),
        ("post", f"/api/privacy/dpias/{d}/findings", {"json": {"title": "x"}}),
        ("delete", f"/api/privacy/dpias/{d}/findings/{a['finding']}", {}),
        ("get", f"/api/privacy/dpias/{d}/export.pdf", {}),
        ("get", f"/api/privacy/rights-requests/{rr}", {}),
        ("patch", f"/api/privacy/rights-requests/{rr}", {"json": {"channel": "Phone"}}),
        ("post", f"/api/privacy/rights-requests/{rr}/extend", {"json": {"extended_due_at": _day(20), "reason": "x"}}),
        ("post", f"/api/privacy/rights-requests/{rr}/notes", {"json": {"body": "x"}}),
        ("post", f"/api/privacy/rights-requests/{rr}/complete", {"json": {"outcome": "FULFILLED"}}),
        ("post", f"/api/privacy/rights-requests/{rr}/reject", {"json": {"reason": "x"}}),
        ("post", f"/api/privacy/rights-requests/{rr}/evidence", {"json": {"evidence_id": ev}}),
        ("delete", f"/api/privacy/rights-requests/{rr}/evidence/{ev}", {}),
        ("delete", f"/api/privacy/rights-requests/{rr}", {}),
    ]:
        assert getattr(app_client, method)(path, headers=bh, **kw).status_code == 404, (method, path)
    # A's records are untouched
    assert _ok(app_client.get(f"/api/privacy/dpias/{d}", headers=a["h"]))["status"] == "APPROVED"
    assert _ok(app_client.get(f"/api/privacy/rights-requests/{rr}", headers=a["h"]))["status"] == "OPEN"
    assert len(_ok(app_client.get(f"/api/privacy/processing-activities/{pa}", headers=a["h"]))["data_items"]) == 1

    # B cannot point its own records at A's items, vendors, evidence, risks or people
    b_pa = _activity(app_client, bh)["id"]
    b_dpia = _dpia(app_client, bh)["id"]
    b_rr = _request(app_client, bh)["id"]
    for method, path, body in [
        ("put", f"/api/privacy/processing-activities/{b_pa}/data-items", {"data_item_ids": [a["item"]]}),
        ("put", f"/api/privacy/processing-activities/{b_pa}/third-parties",
         {"links": [{"third_party_id": a["vendor"], "role": "PROCESSOR"}]}),
        ("patch", f"/api/privacy/processing-activities/{b_pa}", {"owner_person_id": a["signer"]}),
        ("post", f"/api/privacy/dpias/{b_dpia}/evidence", {"evidence_id": ev}),
        ("post", f"/api/privacy/dpias/{b_dpia}/risks", {"risk_id": risk}),
        ("patch", f"/api/privacy/dpias/{b_dpia}", {"processing_activity_id": pa}),
        ("patch", f"/api/privacy/dpias/{b_dpia}", {"reviewer_person_id": a["signer"]}),
        ("post", f"/api/privacy/rights-requests/{b_rr}/evidence", {"evidence_id": ev}),
        ("patch", f"/api/privacy/rights-requests/{b_rr}", {"assignee_person_id": a["signer"]}),
        ("patch", f"/api/privacy/rights-requests/{b_rr}", {"processing_activity_id": pa}),
    ]:
        r = getattr(app_client, method)(path, headers=bh, json=body)
        assert r.status_code in (400, 404), (method, path, r.status_code, r.text)
    r = app_client.post("/api/privacy/processing-activities", headers=bh, json={
        "name": "x", "purpose": "p", "regime": "GDPR", "data_item_ids": [a["item"]]})
    assert r.status_code in (400, 404)
    r = app_client.post("/api/privacy/rights-requests", headers=bh, json={
        "regime": "GDPR", "request_type": "t", "requester_name": "n", "processing_activity_id": pa})
    assert r.status_code in (400, 404)
    # deadline policies are per organisation
    _ok(app_client.put("/api/privacy/deadline-policies/GDPR", headers=bh, json={
        "due_days": 10, "max_extension_days": 0, "reminder_days_before": 1}))
    assert _ok(app_client.get("/api/privacy/deadline-policies", headers=a["h"]))["GDPR"]["due_days"] == 30
