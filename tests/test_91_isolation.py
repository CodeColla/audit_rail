"""1.6.0 #91 — two organisations: calendar_events is invisible across tenants to the app role
(RLS), a cross-tenant write is refused by the policy, the feed and the ICS export carry nothing
of the other org's (from any source), every by-id route answers 404 for the other org's ids,
and an owner from another org is refused."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_91_cyber_calendar import BASE, JUNE, _feed, _ok, _org, _world, frozen  # noqa: F401


def test_rls_hides_calendar_events_from_the_other_tenant(app_client, frozen):  # noqa: F811
    from api.core.database import engine, tenant_scope
    tid_a, ha = _org(app_client)
    a = _world(app_client, ha, tid_a)
    tid_b, _hb = _org(app_client)
    for tid, should_see in ((tid_a, True), (tid_b, False)):
        with tenant_scope(tid), engine.connect() as c:
            n = c.execute(sqltext("SELECT count(*) FROM calendar_events WHERE tenant_id = :t"),
                          {"t": tid_a}).scalar()
            assert (n > 0) is should_see, (tid, n)
            assert c.execute(sqltext("SELECT count(*) FROM calendar_events WHERE tenant_id <> :t"),
                             {"t": tid}).scalar() == 0
    # with no tenant bound at all, the app role sees nothing
    with engine.connect() as c:
        assert c.execute(sqltext("SELECT count(*) FROM calendar_events")).scalar() == 0
    with tenant_scope(tid_b):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO calendar_events (id, tenant_id, title, starts_on, ends_on) "
                                  "VALUES (:i, :t, 'probe', '2031-06-01', '2031-06-01')"),
                          {"i": str(uuid.uuid4()), "t": tid_a})
        with engine.begin() as c:
            assert c.execute(sqltext("UPDATE calendar_events SET title='x' WHERE id=:i"),
                             {"i": a["event"]}).rowcount == 0
            assert c.execute(sqltext("DELETE FROM calendar_events WHERE id=:i"),
                             {"i": a["event"]}).rowcount == 0


def test_every_route_is_tenant_scoped(app_client, frozen):  # noqa: F811
    tid_a, ha = _org(app_client)
    a = _world(app_client, ha, tid_a)
    _tid_b, hb = _org(app_client)
    mine = _feed(app_client, ha)
    assert len(mine["events"]) > 10
    theirs = _feed(app_client, hb)
    assert theirs["events"] == [] and theirs["counts"] == {"tasks": 0, "compliance": 0, "other": 0}
    text = str(theirs) + app_client.get(f"{BASE}/export.ics", headers=hb, params=JUNE).text
    for secret in ("Patch review", "F-091", "DSR-0091", "Change freeze", "edge.example.com",
                   "Quarterly DR drill", a["event"]):
        assert secret not in text, secret
    assert _ok(app_client.get(f"{BASE}/custom-events", headers=hb)) == []

    eid = a["event"]
    for method, kw in (("get", {}), ("patch", {"json": {"title": "taken"}}), ("delete", {})):
        r = getattr(app_client, method)(f"{BASE}/custom-events/{eid}", headers=hb, **kw)
        assert r.status_code == 404, (method, r.text)
    still = _ok(app_client.get(f"{BASE}/custom-events/{eid}", headers=ha))
    assert still["title"] == "Change freeze — quarter close"

    # an owner from the other organisation is refused, on create and on edit
    r = app_client.post(f"{BASE}/custom-events", headers=hb,
                        json={"title": "x", "starts_on": "2031-06-16", "owner_person_id": a["person"]})
    assert r.status_code == 400 and "owner" in r.json()["detail"]
    mine_b = _ok(app_client.post(f"{BASE}/custom-events", headers=hb,
                                 json={"title": "B's own", "starts_on": "2031-06-16"}), 201)
    r = app_client.patch(f"{BASE}/custom-events/{mine_b['id']}", headers=hb,
                         json={"owner_person_id": a["person"]})
    assert r.status_code == 400
    assert [e["title"] for e in _feed(app_client, ha, layers="other")["events"]
            if e["source"] == "custom_event"] == ["Change freeze — quarter close"]


def test_a_composite_fk_refuses_another_tenants_owner(app_client):
    from api.core.database import owner_engine
    tid_a, _ = _org(app_client)
    tid_b, _ = _org(app_client)
    pid = str(uuid.uuid4())
    with owner_engine.begin() as c:
        c.execute(sqltext("INSERT INTO people (id, tenant_id, full_name, email) VALUES (:p, :t, 'A person', 'a-' || :p || '@example.com')"),
                  {"p": pid, "t": tid_a})
    with pytest.raises(Exception, match="ce_owner_fk"):
        with owner_engine.begin() as c:
            c.execute(sqltext("INSERT INTO calendar_events (tenant_id, title, starts_on, ends_on, "
                              "owner_person_id) VALUES (:t, 'x', '2031-06-01', '2031-06-01', :p)"),
                      {"t": tid_b, "p": pid})
