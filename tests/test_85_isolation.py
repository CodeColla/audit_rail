"""#85 — two organisations: every access-register table is invisible across tenants to the app
role (RLS, FORCEd), a cross-tenant write is refused by the policy, every list / report / view
hides the other org's rows, every by-id route answers 404, a cross-tenant grant -> entry link is
refused by the composite FK, and B cannot point its own records at A's people or applications."""

from __future__ import annotations

import io
import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_85_access_register import (_app, _grant, _ok, _org, _owner, _person,
                                           _register_campaign)

TABLES = ("applications", "application_access_grants", "application_access_events",
          "application_access_review_links")


def _world(client):
    tid, h = _org(client)
    pid = _person(tid, "secret.person@example.com", "Secret Person")
    aid = _app(client, h, "Secret app", business_owner_person_id=pid)
    gid = _grant(client, h, aid, "secret-account", person_id=pid, email="secret.person@example.com")
    cid, _out = _register_campaign(client, h, [aid])
    eid = _ok(client.get(f"/api/access-reviews/{cid}/entries", headers=h))[0]["id"]
    return {"tid": tid, "h": h, "pid": pid, "aid": aid, "gid": gid, "cid": cid, "eid": eid}


def test_rls_hides_every_table_from_the_other_tenant(app_client):
    from api.core.database import engine, tenant_scope
    a = _world(app_client)
    b_tid, _bh = _org(app_client)
    for tid, should_see in ((a["tid"], True), (b_tid, False)):
        with tenant_scope(tid), engine.connect() as c:
            for table in TABLES:
                n = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"),
                              {"t": a["tid"]}).scalar()
                assert (n > 0) is should_see, (table, tid, n)
                others = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id <> :t"),
                                   {"t": tid}).scalar()
                assert others == 0, (table, tid)
    with tenant_scope(b_tid):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO applications (id, tenant_id, name) VALUES (:i, :t, 'probe')"),
                          {"i": str(uuid.uuid4()), "t": a["tid"]})
        with engine.begin() as c:
            for table, col, val in (("applications", "id", a["aid"]),
                                    ("application_access_grants", "id", a["gid"]),
                                    ("application_access_review_links", "entry_id", a["eid"])):
                assert c.execute(sqltext(f"UPDATE {table} SET tenant_id = tenant_id WHERE {col} = :v"),
                                 {"v": val}).rowcount == 0, table
                assert c.execute(sqltext(f"DELETE FROM {table} WHERE {col} = :v"),
                                 {"v": val}).rowcount == 0, table


def test_every_route_is_tenant_scoped(app_client):
    a = _world(app_client)
    b_tid, bh = _org(app_client)
    assert _ok(app_client.get("/api/access-register/applications", headers=bh)) == []
    assert _ok(app_client.get("/api/access-register/leavers", headers=bh)) == []
    assert _ok(app_client.get("/api/access-register/people", headers=bh)) == {"people": [], "unmatched": 0}
    s = _ok(app_client.get("/api/access-register/summary", headers=bh))
    assert s["applications"] == 0 and s["active_grants"] == 0
    body = app_client.get("/api/access-register/report.csv", headers=bh).content.decode("utf-8-sig")
    assert "secret" not in body.lower()
    aid, gid, pid = a["aid"], a["gid"], a["pid"]
    def files():
        return {"file": ("x.csv", io.BytesIO(b"account_name\nprobe\n"), "text/csv")}
    for method, path, kw in [
        ("get", f"/api/access-register/applications/{aid}", {}),
        ("patch", f"/api/access-register/applications/{aid}", {"json": {"description": "x"}}),
        ("delete", f"/api/access-register/applications/{aid}", {}),
        ("get", f"/api/access-register/applications/{aid}/grants", {}),
        ("get", f"/api/access-register/people/{pid}/grants", {}),
        ("get", f"/api/access-register/grants/{gid}", {}),
        ("patch", f"/api/access-register/grants/{gid}", {"json": {"role": "x"}}),
        ("post", f"/api/access-register/grants/{gid}/revoke", {"json": {"reason": "x"}}),
        ("post", "/api/access-register/grants", {"json": {"application_id": aid, "account_name": "x"}}),
        ("post", f"/api/access-register/import/preview?application_id={aid}", {"files": files()}),
        ("post", f"/api/access-register/import?application_id={aid}", {"files": files()}),
        ("get", f"/api/access-register/report.csv?application_id={aid}", {}),
        ("get", f"/api/access-register/report.pdf?person_id={pid}", {}),
        ("post", f"/api/access-reviews/{a['cid']}/sources/from-register", {"json": {"application_ids": "all"}}),
    ]:
        r = getattr(app_client, method)(path, headers=bh, **kw)
        assert r.status_code == 404, (method, path, r.status_code, r.text)
    # A's records are untouched
    g = _ok(app_client.get(f"/api/access-register/grants/{gid}", headers=a["h"]))
    assert g["status"] == "ACTIVE" and g["role"] is None

    # B cannot point its own records at A's people, assets or applications
    b_app = _app(app_client, bh, "B app")
    b_cid = _ok(app_client.post("/api/access-reviews", headers=bh, json={"name": "B review"}), 201)["id"]
    for method, path, body in [
        ("post", "/api/access-register/applications", {"name": "x", "business_owner_person_id": pid}),
        ("patch", f"/api/access-register/applications/{b_app}", {"technical_owner_person_id": pid}),
        ("post", "/api/access-register/grants", {"application_id": b_app, "account_name": "x", "person_id": pid}),
        ("post", f"/api/access-reviews/{b_cid}/sources/from-register", {"application_ids": [aid]}),
    ]:
        r = getattr(app_client, method)(path, headers=bh, json=body)
        assert r.status_code in (400, 404), (method, path, r.status_code, r.text)
    # B's email-matching never reaches A's people
    r = _ok(app_client.post("/api/access-register/grants", headers=bh,
                            json={"application_id": b_app, "email": "secret.person@example.com"}), 201)
    assert r["person_id"] is None


def test_a_cross_tenant_grant_entry_link_is_refused_by_the_composite_fk(app_client):
    a, b = _world(app_client), _world(app_client)
    with _owner().connect() as c:
        tx = c.begin()
        try:
            with pytest.raises(Exception, match="foreign key"):
                with c.begin_nested():
                    # A's entry, B's grant, either tenant id: one side never matches
                    c.execute(sqltext("INSERT INTO application_access_review_links (entry_id, tenant_id, grant_id) "
                                      "VALUES (:e, :t, :g)"),
                              {"e": str(uuid.uuid4()), "t": a["tid"], "g": b["gid"]})
            with pytest.raises(Exception, match="foreign key"):
                with c.begin_nested():
                    c.execute(sqltext("UPDATE application_access_review_links SET grant_id = :g WHERE entry_id = :e"),
                              {"g": b["gid"], "e": a["eid"]})
            with pytest.raises(Exception, match="foreign key"):
                with c.begin_nested():
                    c.execute(sqltext("INSERT INTO application_access_grants (tenant_id, application_id, "
                                      "account_name) VALUES (:t, :a, 'x')"), {"t": b["tid"], "a": a["aid"]})
            with pytest.raises(Exception, match="foreign key"):
                with c.begin_nested():
                    c.execute(sqltext("INSERT INTO application_access_events (tenant_id, grant_id, kind, "
                                      "access_review_entry_id) VALUES (:t, :g, 'STATUS', :e)"),
                              {"t": b["tid"], "g": b["gid"], "e": a["eid"]})
        finally:
            tx.rollback()
