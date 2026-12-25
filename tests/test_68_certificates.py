"""#68 — certificate, licence and subscription tracking: CRUD for every kind and every list
filter, badge boundaries, the summary, the renewal chain, asset/data links (tenant-checked), the
attachment, the 90/60/30/0 expiry job (once per threshold, again for a new expiry date, Super
Admin fallback, webhook, no mail while SMTP is off), the notification bell endpoints, the CSV/PDF
expiry report, RBAC and API-token scopes, tenant isolation (API and RLS), and the hand migration."""

import csv
import datetime as dt
import io
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

MIG = Path(__file__).resolve().parent.parent / "db" / "migrations" / "68-certificates-licenses.sql"
TABLES = ("certificates_licenses", "certificate_assets", "certificate_data_items",
          "certificate_expiry_marks")


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _today() -> dt.date:
    return dt.datetime.now(dt.timezone.utc).date()


def _day(offset: int) -> str:
    return (_today() + dt.timedelta(days=offset)).isoformat()


def _q(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).mappings().all()


def _org(client):
    org, _ = _signup(client)
    h = {"Authorization": f"Bearer {org['access_token']}"}
    me = client.get("/api/auth/me", headers=h).json()
    return {"tid": org["tenant_id"], "h": h, "uid": me["user_id"]}


def _cert(client, h, **over):
    body = {"name": f"cert-{uuid.uuid4().hex[:6]}", "kind": "TLS_CERTIFICATE"}
    body.update(over)
    r = client.post("/api/certificates", headers=h, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _person(client, h, name="Renny Owner"):
    r = client.post("/api/people", headers=h, json={
        "full_name": name, "email": f"p-{uuid.uuid4().hex[:8]}@example.com"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _asset(client, h, name="cms-prod-01"):
    r = client.post("/api/assets", headers=h, json={"name": name, "asset_type": "VIRTUAL"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _data_item(client, h, name="Customer PII"):
    r = client.post("/api/data-items", headers=h, json={"name": name, "classification": "CONFIDENTIAL"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _vendor(client, h, name="DigiCert"):
    r = client.post("/api/third-parties", headers=h, json={"name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _ids(client, h, query=""):
    r = client.get(f"/api/certificates{query}", headers=h)
    assert r.status_code == 200, r.text
    return {c["id"] for c in r.json()}


def _activity(entity_id):
    return [r["action"] for r in _q("SELECT action FROM activity_log WHERE entity_id=:e "
                                    "ORDER BY created_at, id", e=entity_id)]


# ── CRUD and filters ────────────────────────────────────────────────────────────────────

def test_crud_for_every_kind(app_client):
    o = _org(app_client)
    h = o["h"]
    owner = _person(app_client, h)
    vendor = _vendor(app_client, h)
    made = {}
    for kind in ("TLS_CERTIFICATE", "SOFTWARE_LICENSE", "SUBSCRIPTION", "OTHER"):
        made[kind] = _cert(app_client, h, name=f"{kind} one", kind=kind, issuer_vendor="Acme",
                           vendor_third_party_id=vendor, version="v2", reference="SN-1",
                           common_name="cms.example.com",
                           subject_alt_names=["www.example.com", " ", "www.example.com"],
                           seats=25, start_date=_day(-10), expiry_date=_day(200),
                           renewal_owner_person_id=owner, auto_renew=True,
                           cost_amount="1200.50", cost_currency="inr", notes="first")
    d = app_client.get(f"/api/certificates/{made['SOFTWARE_LICENSE']}", headers=h).json()
    assert d["kind"] == "SOFTWARE_LICENSE" and d["badge"] == "valid" and d["days_left"] == 200
    assert d["subject_alt_names"] == ["www.example.com"]       # blanks and duplicates dropped
    assert d["cost_currency"] == "INR" and float(d["cost_amount"]) == 1200.50
    assert d["renewal_owner_name"] == "Renny Owner" and d["vendor_name"] == "DigiCert"
    assert d["created_by_user_id"] == o["uid"] and d["lifecycle_status"] == "ACTIVE"
    assert d["assets"] == [] and d["data_items"] == [] and d["renewed_by"] is None
    assert d["renews"] == [] and d["alerts"] == [] and d["file"] is None

    cid = made["TLS_CERTIFICATE"]
    r = app_client.patch(f"/api/certificates/{cid}", headers=h,
                         json={"version": "v3", "expiry_date": _day(20), "notes": ""})
    assert r.status_code == 200, r.text
    d = app_client.get(f"/api/certificates/{cid}", headers=h).json()
    assert (d["version"], d["badge"], d["notes"]) == ("v3", "expiring_30", None)
    assert app_client.patch(f"/api/certificates/{cid}", headers=h,
                            json={"lifecycle_status": "RETIRED"}).json() == {"ok": True}
    assert app_client.get(f"/api/certificates/{cid}", headers=h).json()["badge"] == "retired"

    assert app_client.delete(f"/api/certificates/{cid}", headers=h).status_code == 200
    assert app_client.get(f"/api/certificates/{cid}", headers=h).status_code == 404
    assert app_client.delete(f"/api/certificates/{cid}", headers=h).status_code == 404
    assert len(_ids(app_client, h)) == 3
    assert sorted(_activity(cid)) == ["certificate.created", "certificate.deleted",
                                      "certificate.updated", "certificate.updated"]


def test_validation_is_a_clean_400_or_422(app_client):
    o, other = _org(app_client), _org(app_client)
    h = o["h"]
    post = lambda **b: app_client.post("/api/certificates", headers=h,
                                       json={"name": "x", "kind": "TLS_CERTIFICATE", **b})
    assert post(kind="PASSWORD").status_code == 400
    assert post(start_date=_day(5), expiry_date=_day(1)).status_code == 400
    assert post(seats=-1).status_code == 400
    assert post(cost_amount="-3").status_code == 400
    assert post(cost_currency="rupees").status_code == 400
    assert post(lifecycle_status="RENEWED").status_code == 400
    assert post(expiry_date="2026-13-45").status_code == 422
    assert post(licence_key="AAAA-BBBB").status_code == 422          # StrictModel
    assert post(name="  ").status_code == 400
    # references from another organisation are 400, never a 500 from the composite FK
    assert post(renewal_owner_person_id=_person(app_client, other["h"])).status_code == 400
    assert post(vendor_third_party_id=_vendor(app_client, other["h"])).status_code == 400
    assert post(asset_ids=[_asset(app_client, other["h"])]).status_code == 400
    assert post(data_item_ids=[_data_item(app_client, other["h"])]).status_code == 400
    assert _ids(app_client, h) == set()                               # nothing half-created

    cid = _cert(app_client, h, start_date=_day(-5), expiry_date=_day(5))
    patch = lambda **b: app_client.patch(f"/api/certificates/{cid}", headers=h, json=b)
    assert patch().status_code == 400
    assert patch(expiry_date=_day(-6)).status_code == 400            # before the stored start
    assert patch(name=None).status_code == 400
    assert patch(auto_renew=None).status_code == 400
    assert patch(lifecycle_status="RENEWED").status_code == 400
    assert patch(file_id="x").status_code == 422


def test_every_list_filter(app_client):
    o = _org(app_client)
    h = o["h"]
    alice, bob = _person(app_client, h, "Alice"), _person(app_client, h, "Bob")
    v1, v2 = _vendor(app_client, h, "Sectigo"), _vendor(app_client, h, "Microsoft")
    a1, a2 = _asset(app_client, h, "web-01"), _asset(app_client, h, "db-01")
    d1 = _data_item(app_client, h, "Card data")
    tls = _cert(app_client, h, name="Portal TLS", kind="TLS_CERTIFICATE", expiry_date=_day(10),
                renewal_owner_person_id=alice, vendor_third_party_id=v1, asset_ids=[a1],
                common_name="portal.example.com")
    lic = _cert(app_client, h, name="Office 365", kind="SOFTWARE_LICENSE", expiry_date=_day(45),
                renewal_owner_person_id=bob, vendor_third_party_id=v2, asset_ids=[a1, a2],
                data_item_ids=[d1], reference="LIC-778")
    sub = _cert(app_client, h, name="Status page", kind="SUBSCRIPTION", expiry_date=_day(-3))
    other = _cert(app_client, h, name="Code signing", kind="OTHER")
    later = _cert(app_client, h, name="Wildcard", expiry_date=_day(400), version="2026.1")

    rows = app_client.get("/api/certificates", headers=h).json()
    # soonest expiry first, perpetual last
    assert [r["id"] for r in rows] == [sub, tls, lic, later, other]
    by_id = {r["id"]: r for r in rows}
    assert by_id[lic]["asset_count"] == 2 and by_id[lic]["data_item_count"] == 1
    assert by_id[lic]["linked_count"] == 3 and by_id[lic]["renewal_owner_name"] == "Bob"
    assert by_id[lic]["asset_ids"] == sorted([a1, a2]) and by_id[lic]["data_item_ids"] == [d1]
    assert by_id[other]["asset_ids"] == [] and by_id[other]["linked_count"] == 0
    assert by_id[tls]["vendor_name"] == "Sectigo"

    assert _ids(app_client, h, "?kind=SOFTWARE_LICENSE") == {lic}
    assert _ids(app_client, h, "?kind=SUBSCRIPTION") == {sub}
    assert _ids(app_client, h, "?badge=expired") == {sub}
    assert _ids(app_client, h, "?badge=expiring_30") == {tls}
    assert _ids(app_client, h, "?badge=expiring_60") == {lic}
    assert _ids(app_client, h, "?badge=no_expiry") == {other}
    assert _ids(app_client, h, "?badge=valid") == {later}
    assert _ids(app_client, h, f"?owner_person_id={alice}") == {tls}
    assert _ids(app_client, h, f"?vendor_id={v2}") == {lic}
    assert _ids(app_client, h, f"?asset_id={a1}") == {tls, lic}
    assert _ids(app_client, h, f"?asset_id={a2}") == {lic}
    assert _ids(app_client, h, f"?data_item_id={d1}") == {lic}
    assert _ids(app_client, h, "?expiring_within=30") == {sub, tls}   # expired ones included
    assert _ids(app_client, h, "?expiring_within=60") == {sub, tls, lic}
    assert _ids(app_client, h, "?q=office") == {lic}
    assert _ids(app_client, h, "?q=lic-778") == {lic}                 # reference
    assert _ids(app_client, h, "?q=portal.example") == {tls}          # common name
    assert _ids(app_client, h, "?q=2026.1") == {later}                # version
    assert _ids(app_client, h, f"?kind=SOFTWARE_LICENSE&asset_id={a2}&q=office") == {lic}
    assert app_client.get("/api/certificates?kind=NOPE", headers=h).status_code == 400
    assert app_client.get("/api/certificates?badge=nope", headers=h).status_code == 400
    assert app_client.get("/api/certificates?expiring_within=-1", headers=h).status_code == 422


# ── badges and the summary ──────────────────────────────────────────────────────────────

@pytest.mark.parametrize("offset,expected", [
    (-1, "expired"), (0, "expiring_30"), (30, "expiring_30"), (31, "expiring_60"),
    (60, "expiring_60"), (61, "expiring_90"), (90, "expiring_90"), (91, "valid"),
])
def test_badge_boundaries_pure(offset, expected):
    from api.domain.certificates import badge
    today = dt.date(2026, 12, 25)
    expiry = (today + dt.timedelta(days=offset)).isoformat()
    assert badge("ACTIVE", expiry, today) == expected
    assert badge("ACTIVE", expiry + "T00:00:00Z", today) == expected   # full iso_ts too


def test_badge_lifecycle_and_perpetual_pure():
    from api.domain.certificates import badge
    today = dt.date(2026, 12, 25)
    assert badge("ACTIVE", None, today) == "no_expiry"
    assert badge("RENEWED", "2026-01-01", today) == "renewed"
    assert badge("RETIRED", "2026-01-01", today) == "retired"
    assert badge("RETIRED", None, today) == "retired"


def test_badges_and_summary_through_the_api(app_client):
    o = _org(app_client)
    h = o["h"]
    want = {}
    for offset, expected in [(-1, "expired"), (0, "expiring_30"), (30, "expiring_30"),
                             (31, "expiring_60"), (60, "expiring_60"), (61, "expiring_90"),
                             (90, "expiring_90"), (91, "valid")]:
        want[_cert(app_client, h, expiry_date=_day(offset))] = expected
    want[_cert(app_client, h, kind="SUBSCRIPTION")] = "no_expiry"
    retired = _cert(app_client, h, kind="SUBSCRIPTION", expiry_date=_day(5), lifecycle_status="RETIRED")
    want[retired] = "retired"
    old = _cert(app_client, h, kind="SUBSCRIPTION", expiry_date=_day(3))
    r = app_client.post(f"/api/certificates/{old}/renew", headers=h, json={"expiry_date": _day(368)})
    want[old], want[r.json()["id"]] = "renewed", "valid"

    got = {c["id"]: c["badge"] for c in app_client.get("/api/certificates", headers=h).json()}
    assert got == want
    s = app_client.get("/api/certificates/summary", headers=h).json()
    assert s == {"expired": 1, "expiring_30": 2, "expiring_60": 2, "expiring_90": 2, "valid": 2,
                 "no_expiry": 1, "renewed": 1, "retired": 1, "total": 12}
    s = app_client.get("/api/certificates/summary?kind=SUBSCRIPTION", headers=h).json()
    assert (s["no_expiry"], s["retired"], s["renewed"], s["valid"], s["total"]) == (1, 1, 1, 1, 4)
    assert app_client.get("/api/certificates/summary?kind=X", headers=h).status_code == 400


# ── renewal ─────────────────────────────────────────────────────────────────────────────

def test_renew_creates_the_successor_and_copies_links(app_client):
    o = _org(app_client)
    h = o["h"]
    a, d = _asset(app_client, h), _data_item(app_client, h)
    owner = _person(app_client, h)
    old = _cert(app_client, h, name="Portal TLS", issuer_vendor="Sectigo", version="2025",
                reference="SN-OLD", start_date=_day(-355), expiry_date=_day(10),
                renewal_owner_person_id=owner, asset_ids=[a], data_item_ids=[d],
                subject_alt_names=["portal.example.com"], cost_amount="99.00", cost_currency="USD")
    app_client.post(f"/api/certificates/{old}/file", headers=h,
                    files={"file": ("old.pem", b"-----BEGIN CERTIFICATE-----", "text/plain")})

    r = app_client.post(f"/api/certificates/{old}/renew", headers=h, json={
        "start_date": _day(9), "expiry_date": _day(374), "version": "2026", "reference": "SN-NEW",
        "notes": "renewed early"})
    assert r.status_code == 201, r.text
    new = r.json()["id"]
    assert r.json()["renewed_id"] == old

    o_ = app_client.get(f"/api/certificates/{old}", headers=h).json()
    n_ = app_client.get(f"/api/certificates/{new}", headers=h).json()
    assert (o_["lifecycle_status"], o_["renewed_by_id"], o_["badge"]) == ("RENEWED", new, "renewed")
    assert o_["renewed_by"]["id"] == new and o_["renewed_by"]["badge"] == "valid"
    assert n_["renews"] == [{"id": old, "name": "Portal TLS", "version": "2025",
                             "expiry_date": _day(10), "lifecycle_status": "RENEWED",
                             "badge": "renewed"}]
    # pre-filled from the old record, with the caller's overrides
    assert (n_["name"], n_["issuer_vendor"], n_["version"], n_["reference"]) == \
        ("Portal TLS", "Sectigo", "2026", "SN-NEW")
    assert (n_["expiry_date"], n_["notes"], n_["renewal_owner_person_id"]) == \
        (_day(374), "renewed early", owner)
    assert n_["subject_alt_names"] == ["portal.example.com"] and n_["cost_currency"] == "USD"
    assert [x["id"] for x in n_["assets"]] == [a] and [x["id"] for x in n_["data_items"]] == [d]
    assert n_["file"] is None and o_["file"] is not None     # the old PEM stays with the old record
    assert "certificate.renewed" in _activity(old)

    # only an ACTIVE record renews; RENEWED status is never settable by hand
    assert app_client.post(f"/api/certificates/{old}/renew", headers=h, json={}).status_code == 409
    assert app_client.patch(f"/api/certificates/{old}", headers=h,
                            json={"lifecycle_status": "ACTIVE"}).status_code == 409
    assert app_client.post(f"/api/certificates/{new}/renew", headers=h,
                           json={"expiry_date": _day(1)}).status_code == 400   # before start
    # the asset drawer sees both generations
    assert _ids(app_client, h, f"?asset_id={a}") == {old, new}


def test_deleting_a_successor_reactivates_its_predecessor(app_client):
    h = _org(app_client)["h"]
    old = _cert(app_client, h, expiry_date=_day(5))
    new = app_client.post(f"/api/certificates/{old}/renew", headers=h,
                          json={"expiry_date": _day(370)}).json()["id"]
    assert app_client.delete(f"/api/certificates/{new}", headers=h).status_code == 200
    d = app_client.get(f"/api/certificates/{old}", headers=h).json()
    assert (d["lifecycle_status"], d["renewed_by_id"], d["badge"]) == ("ACTIVE", None, "expiring_30")
    # and deleting a predecessor leaves the successor intact
    new = app_client.post(f"/api/certificates/{old}/renew", headers=h, json={}).json()["id"]
    assert app_client.delete(f"/api/certificates/{old}", headers=h).status_code == 200
    assert app_client.get(f"/api/certificates/{new}", headers=h).json()["renews"] == []


# ── links ───────────────────────────────────────────────────────────────────────────────

def test_link_and_unlink_assets_and_data_items(app_client):
    o, other = _org(app_client), _org(app_client)
    h = o["h"]
    cid = _cert(app_client, h, expiry_date=_day(20))
    a, d = _asset(app_client, h), _data_item(app_client, h)
    foreign_a, foreign_d = _asset(app_client, other["h"]), _data_item(app_client, other["h"])

    assert app_client.post(f"/api/certificates/{cid}/assets/{a}", headers=h).status_code == 201
    assert app_client.post(f"/api/certificates/{cid}/assets/{a}", headers=h).status_code == 201  # idempotent
    assert app_client.post(f"/api/certificates/{cid}/data-items/{d}", headers=h).status_code == 201
    r = app_client.post(f"/api/certificates/{cid}/assets/{foreign_a}", headers=h)
    assert r.status_code == 400 and "not found in this organisation" in r.json()["detail"]
    assert app_client.post(f"/api/certificates/{cid}/data-items/{foreign_d}", headers=h).status_code == 400
    assert app_client.post(f"/api/certificates/{cid}/assets/{uuid.uuid4()}", headers=h).status_code == 400
    assert app_client.post(f"/api/certificates/{uuid.uuid4()}/assets/{a}", headers=h).status_code == 404

    d_ = app_client.get(f"/api/certificates/{cid}", headers=h).json()
    assert [x["id"] for x in d_["assets"]] == [a] and [x["id"] for x in d_["data_items"]] == [d]
    assert d_["data_items"][0]["classification"] == "CONFIDENTIAL"
    rows = app_client.get(f"/api/certificates?asset_id={a}", headers=h).json()
    assert [r["id"] for r in rows] == [cid] and rows[0]["badge"] == "expiring_30"
    assert _ids(app_client, h, f"?data_item_id={d}") == {cid}

    assert app_client.delete(f"/api/certificates/{cid}/assets/{a}", headers=h).status_code == 200
    assert app_client.delete(f"/api/certificates/{cid}/assets/{a}", headers=h).status_code == 404
    assert app_client.delete(f"/api/certificates/{cid}/data-items/{d}", headers=h).status_code == 200
    assert _ids(app_client, h, f"?asset_id={a}") == set()
    acts = _activity(cid)
    for action in ("certificate.asset_linked", "certificate.asset_unlinked",
                   "certificate.data_item_linked", "certificate.data_item_unlinked"):
        assert action in acts

    # deleting the asset or data item drops the link, not the certificate
    app_client.post(f"/api/certificates/{cid}/assets/{a}", headers=h)
    assert app_client.delete(f"/api/assets/{a}", headers=h).status_code == 200
    assert app_client.get(f"/api/certificates/{cid}", headers=h).json()["assets"] == []


# ── attachment ──────────────────────────────────────────────────────────────────────────

def test_file_upload_download_replace_delete(app_client):
    h = _org(app_client)["h"]
    cid = _cert(app_client, h)
    assert app_client.get(f"/api/certificates/{cid}/file", headers=h).status_code == 404
    assert app_client.delete(f"/api/certificates/{cid}/file", headers=h).status_code == 404
    r = app_client.post(f"/api/certificates/{cid}/file", headers=h,
                        files={"file": ("licence.pdf", b"%PDF-1.4 licence", "application/pdf")})
    assert r.status_code == 201, r.text
    first = r.json()["file_id"]
    d = app_client.get(f"/api/certificates/{cid}", headers=h).json()
    assert d["file"]["original_name"] == "licence.pdf" and d["file"]["mime_type"] == "application/pdf"
    g = app_client.get(f"/api/certificates/{cid}/file", headers=h)
    assert g.status_code == 200 and g.content == b"%PDF-1.4 licence"
    assert g.headers["content-disposition"].startswith("attachment;")
    assert app_client.get(f"/api/certificates/{cid}/file?disposition=inline",
                          headers=h).headers["content-disposition"].startswith("inline;")

    r = app_client.post(f"/api/certificates/{cid}/file", headers=h,
                        files={"file": ("renewal.pdf", b"%PDF-1.4 v2", "application/pdf")})
    assert r.status_code == 201
    assert app_client.get(f"/api/certificates/{cid}/file", headers=h).content == b"%PDF-1.4 v2"
    assert _q("SELECT count(*) AS n FROM files WHERE id=:i", i=first)[0]["n"] == 0   # replaced, swept

    assert app_client.delete(f"/api/certificates/{cid}/file", headers=h).status_code == 200
    assert app_client.get(f"/api/certificates/{cid}", headers=h).json()["file"] is None
    assert app_client.post(f"/api/certificates/{uuid.uuid4()}/file", headers=h,
                           files={"file": ("x.pdf", b"x", "application/pdf")}).status_code == 404
    acts = _activity(cid)
    assert acts.count("certificate.file_uploaded") == 2 and "certificate.file_deleted" in acts

    # deleting the record removes its file row too (files is RESTRICT-referenced)
    app_client.post(f"/api/certificates/{cid}/file", headers=h,
                    files={"file": ("last.pdf", b"%PDF last", "application/pdf")})
    fid = app_client.get(f"/api/certificates/{cid}", headers=h).json()["file_id"]
    assert app_client.delete(f"/api/certificates/{cid}", headers=h).status_code == 200
    assert _q("SELECT count(*) AS n FROM files WHERE id=:i", i=fid)[0]["n"] == 0


# ── the expiry job ──────────────────────────────────────────────────────────────────────

def _run_job(tid, today):
    from api.core.database import engine, tenant_scope
    from api.jobs.certificate_expiry import check_certificate_expiries
    # as app_rw inside the tenant scope, exactly as run_maintenance calls it
    with tenant_scope(tid), engine.begin() as conn:
        return check_certificate_expiries(conn, tid, today=today)


def _marks(cid):
    return [(r["expiry_date"], r["threshold_days"]) for r in _q(
        "SELECT expiry_date, threshold_days FROM certificate_expiry_marks WHERE certificate_id=:c "
        "ORDER BY expiry_date, threshold_days DESC", c=cid)]


def _notes(cid):
    return _q("SELECT user_id, type, title, body, entity_type, read_at FROM notifications "
              "WHERE entity_id=:c ORDER BY created_at, id", c=cid)


def test_job_fires_each_threshold_once_and_again_for_a_new_expiry(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    ep = app_client.post("/api/webhooks", headers=h, json={
        "url": "https://ex.invalid/h", "description": "certs", "event_types": ["certificate.expiring"]})
    assert ep.status_code == 201, ep.text
    viewer_h, viewer_uid = _member_with_role(app_client, tid, "Viewer")
    owner = _person(app_client, h, "Olive Owner")
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE people SET user_id=:u WHERE id=:p"), {"u": viewer_uid, "p": owner})

    base = dt.date(2027, 1, 1)
    expiry = (base + dt.timedelta(days=100)).isoformat()
    cid = _cert(app_client, h, name="Portal TLS", start_date="2026-01-01", expiry_date=expiry,
                renewal_owner_person_id=owner)
    quiet = _cert(app_client, h, name="Perpetual", kind="SOFTWARE_LICENSE")
    retired = _cert(app_client, h, expiry_date=(base + dt.timedelta(days=5)).isoformat(),
                    lifecycle_status="RETIRED")

    def at(days_left):
        return base + dt.timedelta(days=100 - days_left)

    assert _run_job(tid, at(91)) == 0 and _marks(cid) == []
    assert _run_job(tid, at(90)) == 1
    assert _run_job(tid, at(90)) == 0 and _run_job(tid, at(75)) == 0      # once per threshold
    assert _marks(cid) == [(expiry, 90)]
    assert _run_job(tid, at(60)) == 1 and _run_job(tid, at(31)) == 0
    assert _run_job(tid, at(30)) == 1 and _run_job(tid, at(1)) == 0
    assert _run_job(tid, at(0)) == 1 and _run_job(tid, at(-5)) == 0
    assert _marks(cid) == [(expiry, 90), (expiry, 60), (expiry, 30), (expiry, 0)]
    notes = _notes(cid)
    assert sorted(n["title"] for n in notes) == ["Expires in 30 days: Portal TLS",
                                                 "Expires in 60 days: Portal TLS",
                                                 "Expires in 90 days: Portal TLS",
                                                 "Expires today: Portal TLS"]
    # the renewal owner's own login gets it, not the Super Admin
    assert {(n["user_id"], n["type"], n["entity_type"]) for n in notes} == \
        {(viewer_uid, "certificate_expiring", "certificate")}
    assert _notes(quiet) == [] and _notes(retired) == [] and _marks(retired) == []

    # a new expiry date starts a fresh cycle; reaching several thresholds at once marks them
    # all but raises one notification for the tightest
    new_expiry = (base + dt.timedelta(days=200)).isoformat()
    assert app_client.patch(f"/api/certificates/{cid}", headers=h,
                            json={"expiry_date": new_expiry}).status_code == 200
    late = base + dt.timedelta(days=200 - 45)
    assert _run_job(tid, late) == 1
    assert _marks(cid)[-2:] == [(new_expiry, 90), (new_expiry, 60)]
    assert "Expires in 45 days: Portal TLS" in [n["title"] for n in _notes(cid)]
    assert len(_notes(cid)) == 5
    assert _run_job(tid, late) == 0

    # the webhook fired once per notification, with the expiry facts
    rows = _q("SELECT event_type, payload FROM webhook_deliveries WHERE endpoint_id=:e "
              "ORDER BY created_at", e=ep.json()["id"])
    assert [r["event_type"] for r in rows] == ["certificate.expiring"] * 5
    data = json.loads(rows[-1]["payload"])["data"]
    assert data["certificate_id"] == cid and data["expiry_date"] == new_expiry
    assert (data["days_left"], data["threshold_days"], data["kind"]) == (45, 60, "TLS_CERTIFICATE")

    # SMTP is off: nothing was queued for mail
    assert _q("SELECT count(*) AS n FROM email_deliveries WHERE entity_id=:c", c=cid)[0]["n"] == 0
    # the Alerts sent card reads the marks back
    alerts = app_client.get(f"/api/certificates/{cid}", headers=h).json()["alerts"]
    assert sorted(a["threshold_days"] for a in alerts) == [0, 30, 60, 60, 90, 90]
    # and the owner's bell shows them
    r = app_client.get("/api/notifications?unread=true", headers=viewer_h)
    assert r.headers["x-unread-count"] == "5" and len(r.json()) == 5


def test_job_falls_back_to_the_super_admin(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    no_login = _person(app_client, h, "Pat Nologin")
    a = _cert(app_client, h, name="Owner without login", expiry_date=_day(20),
              renewal_owner_person_id=no_login)
    b = _cert(app_client, h, name="No owner at all", expiry_date=_day(-2))
    assert _run_job(tid, _today()) == 2
    na, nb = _notes(a), _notes(b)
    assert [n["user_id"] for n in na + nb] == [o["uid"], o["uid"]]
    assert nb[0]["title"] == "Expired 2 days ago: No owner at all"
    assert _marks(b) == [(_day(-2), 90), (_day(-2), 60), (_day(-2), 30), (_day(-2), 0)]


def test_job_queues_mail_only_when_smtp_is_on(app_client, monkeypatch):
    from api.core import mailer
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    owner = _person(app_client, h, "Mail Owner")
    email = _q("SELECT email FROM people WHERE id=:p", p=owner)[0]["email"]
    cid = _cert(app_client, h, name="Mailed", expiry_date=_day(25), renewal_owner_person_id=owner)
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    assert not mailer.is_configured()
    _run_job(tid, _today())
    assert _q("SELECT count(*) AS n FROM email_deliveries WHERE entity_id=:c", c=cid)[0]["n"] == 0

    # with mail configured the same alert would be queued once, to the owner's own address
    monkeypatch.setattr("api.core.config.settings.smtp_host", "smtp.invalid")
    app_client.patch(f"/api/certificates/{cid}", headers=h, json={"expiry_date": _day(26)})
    _run_job(tid, _today())
    _run_job(tid, _today())
    rows = _q("SELECT recipient, template, status FROM email_deliveries WHERE entity_id=:c", c=cid)
    assert [(r["recipient"], r["template"], r["status"]) for r in rows] == \
        [(email, "certificate_expiring", "pending")]
    with _owner().begin() as c:     # never let a later dispatch try to send it
        c.execute(sqltext("DELETE FROM email_deliveries WHERE entity_id=:c"), {"c": cid})


def test_run_maintenance_runs_the_job_per_tenant(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    from api.domain.tasks_engine import run_maintenance
    o = _org(app_client)
    cid = _cert(app_client, o["h"], expiry_date=_day(7))
    run_maintenance()
    assert _marks(cid) == [(_day(7), 90), (_day(7), 60), (_day(7), 30)]
    assert [n["user_id"] for n in _notes(cid)] == [o["uid"]]


# ── notifications (the bell) ────────────────────────────────────────────────────────────

def test_notification_endpoints(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    ids = [_cert(app_client, h, name=f"C{i}", expiry_date=_day(10 + i)) for i in range(3)]
    _run_job(tid, _today())
    r = app_client.get("/api/notifications", headers=h)
    assert r.status_code == 200 and r.headers["x-unread-count"] == "3"
    rows = r.json()
    assert isinstance(rows, list) and len(rows) == 3                  # still a bare array
    assert {n["entity_id"] for n in rows} == set(ids)
    assert all(n["entity_type"] == "certificate" and n["read_at"] is None for n in rows)
    assert len(app_client.get("/api/notifications?limit=2", headers=h).json()) == 2

    first = rows[0]["id"]
    assert app_client.post(f"/api/notifications/{first}/read", headers=h).json() == {"ok": True}
    r = app_client.get("/api/notifications?unread=true", headers=h)
    assert r.headers["x-unread-count"] == "2" and first not in {n["id"] for n in r.json()}

    # someone else cannot read or clear these
    other_h, _ = _member_with_role(app_client, tid, "Viewer")
    assert app_client.post(f"/api/notifications/{rows[1]['id']}/read", headers=other_h).status_code == 404
    assert app_client.post("/api/notifications/read-all", headers=other_h).json()["marked"] == 0
    assert app_client.get("/api/notifications", headers=other_h).json() == []

    r = app_client.post("/api/notifications/read-all", headers=h)
    assert r.status_code == 200 and r.json() == {"ok": True, "marked": 2}
    r = app_client.get("/api/notifications?unread=true", headers=h)
    assert r.json() == [] and r.headers["x-unread-count"] == "0"
    assert len(app_client.get("/api/notifications", headers=h).json()) == 3
    assert app_client.post("/api/notifications/read-all", headers=h).json()["marked"] == 0


# ── the expiry report ───────────────────────────────────────────────────────────────────

def _csv_rows(resp):
    return list(csv.DictReader(io.StringIO(resp.content.decode("utf-8-sig"))))


def test_csv_report_columns_and_windows(app_client):
    h = _org(app_client)["h"]
    a = _asset(app_client, h, "web-01")
    owner = _person(app_client, h, "Rita Renewer")
    _cert(app_client, h, name="Soon TLS", expiry_date=_day(12), asset_ids=[a], renewal_owner_person_id=owner,
          issuer_vendor="Sectigo", version="2026", cost_amount="10", cost_currency="EUR")
    _cert(app_client, h, name="Gone sub", kind="SUBSCRIPTION", expiry_date=_day(-4))
    _cert(app_client, h, name="Mid licence", kind="SOFTWARE_LICENSE", expiry_date=_day(55))
    _cert(app_client, h, name="Far licence", kind="SOFTWARE_LICENSE", expiry_date=_day(80))
    _cert(app_client, h, name="=HYPERLINK(1)", kind="OTHER")

    r = app_client.get("/api/certificates/report.csv?window=30", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "certificate-expiry-30d-" in r.headers["content-disposition"]
    rows = _csv_rows(r)
    assert list(rows[0].keys()) == [
        "name", "type", "issuer_vendor", "vendor", "version", "reference", "common_name",
        "start_date", "expiry_date", "days_left", "status", "lifecycle_status", "renewal_owner",
        "linked_assets", "linked_data_items", "auto_renew", "seats", "cost", "currency"]
    assert [x["name"] for x in rows] == ["Gone sub", "Soon TLS"]
    soon = rows[1]
    assert (soon["type"], soon["status"], soon["days_left"], soon["renewal_owner"]) == \
        ("TLS certificate", "Expiring ≤30d", "12", "Rita Renewer")
    assert (soon["linked_assets"], soon["issuer_vendor"], soon["currency"]) == ("web-01", "Sectigo", "EUR")
    assert rows[0]["status"] == "Expired"
    assert [x["name"] for x in _csv_rows(app_client.get(
        "/api/certificates/report.csv?window=60", headers=h))] == ["Gone sub", "Soon TLS", "Mid licence"]
    assert len(_csv_rows(app_client.get("/api/certificates/report.csv?window=90", headers=h))) == 4
    every = _csv_rows(app_client.get("/api/certificates/report.csv?window=all", headers=h))
    assert len(every) == 5 and every[-1]["name"] == "'=HYPERLINK(1)"     # no formula injection
    assert [x["name"] for x in _csv_rows(app_client.get(
        "/api/certificates/report.csv?window=90&kind=SOFTWARE_LICENSE", headers=h))] == \
        ["Mid licence", "Far licence"]
    assert app_client.get("/api/certificates/report.csv?window=45", headers=h).status_code == 400
    assert app_client.get("/api/certificates/report.csv?kind=X", headers=h).status_code == 400


def test_pdf_report_is_a_real_pdf_with_the_names(app_client):
    from pypdf import PdfReader
    h = _org(app_client)["h"]
    _cert(app_client, h, name="Gateway Certificate", expiry_date=_day(9))
    _cert(app_client, h, name="Faraway Licence", kind="SOFTWARE_LICENSE", expiry_date=_day(300))
    r = app_client.get("/api/certificates/report.pdf?window=30", headers=h)
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content[:4] == b"%PDF" and "certificate-expiry-30d-" in r.headers["content-disposition"]
    text = " ".join(" ".join((p.extract_text() or "").split())
                    for p in PdfReader(io.BytesIO(r.content)).pages)
    assert "Gateway Certificate" in text and "Faraway Licence" not in text
    text = " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(
        app_client.get("/api/certificates/report.pdf?window=all", headers=h).content)).pages)
    assert "Faraway Licence" in text
    assert app_client.get("/api/certificates/report.pdf?window=7", headers=h).status_code == 400


# ── RBAC, tokens, tenant isolation ──────────────────────────────────────────────────────

def test_rbac_matrix(app_client):
    o = _org(app_client)
    tid = o["tid"]
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    r = app_client.post("/api/roles", headers=o["h"], json={"name": "Assets only",
                                                            "permissions": ["assets.view"]})
    assert r.status_code == 201, r.text
    nobody, _ = _member_with_role(app_client, tid, "Assets only")
    a = _asset(app_client, o["h"])
    file_ = {"file": ("c.pem", b"pem", "text/plain")}

    def can_do(h):
        cid = _cert(app_client, o["h"])
        return {
            "view": app_client.get("/api/certificates", headers=h).status_code,
            "detail": app_client.get(f"/api/certificates/{cid}", headers=h).status_code,
            "summary": app_client.get("/api/certificates/summary", headers=h).status_code,
            "report": app_client.get("/api/certificates/report.csv", headers=h).status_code,
            "add": app_client.post("/api/certificates", headers=h,
                                   json={"name": "n", "kind": "OTHER"}).status_code,
            "edit": app_client.patch(f"/api/certificates/{cid}", headers=h,
                                     json={"notes": "x"}).status_code,
            "link": app_client.post(f"/api/certificates/{cid}/assets/{a}", headers=h).status_code,
            "file": app_client.post(f"/api/certificates/{cid}/file", headers=h, files=file_).status_code,
            "renew": app_client.post(f"/api/certificates/{cid}/renew", headers=h, json={}).status_code,
            "delete": app_client.delete(f"/api/certificates/{cid}", headers=h).status_code,
        }

    ok_all = {"view": 200, "detail": 200, "summary": 200, "report": 200, "add": 201, "edit": 200,
              "link": 201, "file": 201, "renew": 201}
    assert can_do(o["h"]) == {**ok_all, "delete": 200}         # Super Admin
    assert can_do(admin) == {**ok_all, "delete": 200}
    assert can_do(editor) == {**ok_all, "delete": 403}
    read_only = {"view": 200, "detail": 200, "summary": 200, "report": 200}
    assert can_do(viewer) == {**read_only, **{k: 403 for k in
                                              ("add", "edit", "link", "file", "renew", "delete")}}
    assert set(can_do(nobody).values()) == {403}
    # the role editor offers the module with the standard actions only
    vocab = app_client.get("/api/roles/vocabulary", headers=o["h"]).json()
    assert "certificates" in json.dumps(vocab) and "Certificates & licences" in json.dumps(vocab)


def test_system_roles_hold_the_module():
    from api.core.permissions import MODULE_LABELS, MODULES, SYSTEM_ROLES
    assert MODULES["certificates"] == ("view", "add", "edit", "delete")
    assert MODULE_LABELS["certificates"] == "Certificates & licences"
    perms = {name: {a for m, a in spec["permissions"]() if m == "certificates"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}


def test_api_token_scopes(app_client):
    o = _org(app_client)
    h = o["h"]
    cid = _cert(app_client, h)

    def tok(perms):
        body = {"name": "cmdb", "permissions": perms}
        if any(not p.endswith(".view") for p in perms):
            body["actor_user_id"] = o["uid"]
        r = app_client.post("/api/api-tokens", headers=h, json=body)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = tok(["certificates.view"])
    assert app_client.get("/api/certificates", headers=reader).status_code == 200
    assert app_client.get(f"/api/certificates/{cid}", headers=reader).status_code == 200
    assert app_client.post("/api/certificates", headers=reader,
                           json={"name": "n", "kind": "OTHER"}).status_code == 403
    assert app_client.get("/api/certificates", headers=tok(["assets.view"])).status_code == 403
    writer = tok(["certificates.view", "certificates.add"])
    assert app_client.post("/api/certificates", headers=writer,
                           json={"name": "from cmdb", "kind": "OTHER"}).status_code == 201
    assert app_client.delete(f"/api/certificates/{cid}", headers=writer).status_code == 403


def test_another_organisation_sees_and_touches_nothing(app_client):
    a, b = _org(app_client), _org(app_client)
    ah, bh = a["h"], b["h"]
    asset = _asset(app_client, ah)
    cid = _cert(app_client, ah, name="A's secret cert", expiry_date=_day(5), asset_ids=[asset])
    app_client.post(f"/api/certificates/{cid}/file", headers=ah,
                    files={"file": ("a.pem", b"pem", "text/plain")})
    b_asset = _asset(app_client, bh)

    assert cid not in _ids(app_client, bh)
    assert _ids(app_client, bh, f"?asset_id={asset}") == set()
    assert app_client.get("/api/certificates/summary", headers=bh).json()["total"] == 0
    assert "A's secret cert" not in app_client.get("/api/certificates/report.csv?window=all",
                                                   headers=bh).content.decode("utf-8-sig")
    for method, path, kw in [
        ("get", f"/api/certificates/{cid}", {}),
        ("patch", f"/api/certificates/{cid}", {"json": {"notes": "x"}}),
        ("delete", f"/api/certificates/{cid}", {}),
        ("post", f"/api/certificates/{cid}/renew", {"json": {}}),
        ("post", f"/api/certificates/{cid}/assets/{b_asset}", {}),
        ("delete", f"/api/certificates/{cid}/assets/{asset}", {}),
        ("post", f"/api/certificates/{cid}/data-items/{uuid.uuid4()}", {}),
        ("get", f"/api/certificates/{cid}/file", {}),
        ("delete", f"/api/certificates/{cid}/file", {}),
        ("post", f"/api/certificates/{cid}/file", {"files": {"file": ("x", b"x", "text/plain")}}),
    ]:
        assert getattr(app_client, method)(path, headers=bh, **kw).status_code == 404, (method, path)
    assert app_client.get(f"/api/certificates/{cid}", headers=ah).json()["file"] is not None

    # the job for B never touches A's records
    _run_job(b["tid"], _today())
    assert _marks(cid) == []


def test_rls_hides_other_tenants_rows_from_the_app_role(app_client, monkeypatch):
    monkeypatch.setattr("api.core.config.settings.smtp_host", "")
    from api.core.database import engine, tenant_scope
    a, b = _org(app_client), _org(app_client)
    asset = _asset(app_client, a["h"])
    item = _data_item(app_client, a["h"])
    cid = _cert(app_client, a["h"], expiry_date=_day(3), asset_ids=[asset], data_item_ids=[item])
    _run_job(a["tid"], _today())
    for tid, expected in ((a["tid"], 1), (b["tid"], 0)):
        with tenant_scope(tid), engine.connect() as c:
            for table, col in (("certificates_licenses", "id"), ("certificate_assets", "certificate_id"),
                               ("certificate_data_items", "certificate_id"),
                               ("certificate_expiry_marks", "certificate_id")):
                n = c.execute(sqltext(f"SELECT count(DISTINCT {col}) FROM {table} "
                                      f"WHERE {col} = :c"), {"c": cid}).scalar()
                assert n == expected, (table, tid)
    # a cross-tenant write is refused by the policy, not just by the app
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO certificates_licenses (id, tenant_id, name, kind) "
                                  "VALUES (:i, :t, 'probe', 'OTHER')"),
                          {"i": str(uuid.uuid4()), "t": a["tid"]})
    rls = {r["relname"]: (r["relrowsecurity"], r["relforcerowsecurity"]) for r in _q(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(:t)",
        t=list(TABLES))}
    assert rls == {t_: (True, False) for t_ in TABLES}


def test_child_rows_inherit_the_tenant(app_client):
    o = _org(app_client)
    cid = _cert(app_client, o["h"])
    asset = _asset(app_client, o["h"])
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO certificate_assets (certificate_id, asset_id) VALUES (:c, :a)"),
                  {"c": cid, "a": asset})
    assert _q("SELECT tenant_id FROM certificate_assets WHERE certificate_id=:c", c=cid)[0]["tenant_id"] == o["tid"]


# ── the hand migration and the boot guard ───────────────────────────────────────────────

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def test_migration_creates_everything_on_a_1_3_0_database_twice(app_client):
    """Drop the #68 tables (a 1.3.0 shape), run the file twice, check, then roll back."""
    with _owner().connect() as c:
        tx = c.begin()
        try:
            for tbl in reversed(TABLES):
                c.execute(sqltext(f"DROP TABLE {tbl}"))
            _apply_migration(c)
            _apply_migration(c)
            have = set(c.execute(sqltext(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename = ANY(:t)"),
                {"t": list(TABLES)}).scalars())
            assert have == set(TABLES)
            idx = set(c.execute(sqltext(
                "SELECT indexname FROM pg_indexes WHERE indexname IN ('ix_certs_expiry',"
                "'ix_certs_tenant','ix_cert_assets_asset','ix_cert_data_items_item')")).scalars())
            assert len(idx) == 4
            trg = set(c.execute(sqltext(
                "SELECT tgname FROM pg_trigger WHERE tgname LIKE 'trg_certificate%'")).scalars())
            assert trg == {"trg_certificates_licenses_updated", "trg_certificate_assets_tenant",
                           "trg_certificate_data_items_tenant", "trg_certificate_expiry_marks_tenant"}
            cons = set(c.execute(sqltext(
                "SELECT conname FROM pg_constraint WHERE conrelid = 'certificates_licenses'::regclass"
            )).scalars())
            assert {"certs_renewed_has_successor", "certs_dates_ordered", "certs_vendor_fk",
                    "certs_owner_fk", "certs_renewed_by_fk", "certs_file_fk"} <= cons
            pols = c.execute(sqltext(
                "SELECT count(*) FROM pg_policies WHERE policyname='tenant_isolation' "
                "AND tablename = ANY(:t)"), {"t": list(TABLES)}).scalar()
            assert pols == 4
            rls = c.execute(sqltext(
                "SELECT bool_and(relrowsecurity) AND NOT bool_or(relforcerowsecurity) FROM pg_class "
                "WHERE relname = ANY(:t)"), {"t": list(TABLES)}).scalar()
            assert rls
            for tbl in TABLES:
                assert c.execute(sqltext(f"SELECT has_table_privilege('app_rw','{tbl}','DELETE')")).scalar()
        finally:
            tx.rollback()


def test_migration_matches_schema_sql_columns(app_client):
    """The migrated shape and the fresh-build shape are the same, column for column."""
    def shape(c):
        return sorted(tuple(r) for r in c.execute(sqltext(
            "SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default,'') "
            "FROM information_schema.columns WHERE table_name = ANY(:t)"), {"t": list(TABLES)}))
    with _owner().connect() as c:
        tx = c.begin()
        try:
            fresh = shape(c)
            for tbl in reversed(TABLES):
                c.execute(sqltext(f"DROP TABLE {tbl}"))
            _apply_migration(c)
            assert shape(c) == fresh
        finally:
            tx.rollback()


def test_migration_backfills_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 68')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='certificates' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        return {(r["name"], r["action"]) for r in _q(
            "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
            "WHERE r.tenant_id=:t AND rp.module='certificates'", t=tid)}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"),
                             ("Admin", "delete"), ("Editor", "view"), ("Editor", "add"),
                             ("Editor", "edit"), ("Viewer", "view")}


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_creates_no_view():
    body = MIG.read_text().upper()
    assert "CREATE VIEW" not in body and "CREATE OR REPLACE VIEW" not in body


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in [("certificates_licenses", "renewed_by_id"), ("certificate_assets", "asset_id"),
                ("certificate_data_items", "data_item_id"),
                ("certificate_expiry_marks", "threshold_days")]:
        assert "68-certificates-licenses.sql" in hints[key]
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE certificate_expiry_marks RENAME COLUMN threshold_days TO td_x"))
    try:
        with pytest.raises(RuntimeError, match="68-certificates-licenses.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE certificate_expiry_marks RENAME COLUMN td_x TO threshold_days"))


def test_aggregate_routes_are_not_captured_as_ids(app_client):
    h = _org(app_client)["h"]
    for path in ("/api/certificates/summary", "/api/certificates/report.csv",
                 "/api/certificates/report.pdf"):
        assert app_client.get(path, headers=h).status_code == 200, path
