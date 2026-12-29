"""#86 — two organisations: every scope table is invisible across tenants to the app role (RLS), a
cross-tenant write is refused by the policy, every by-id route answers 404 for the other
organisation's ids, lists and summaries hide its rows, and composite FKs refuse cross-tenant links."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_86_migration import TABLES
from tests.test_86_scope import _controls, _framework, _manufacturing, _ok, _org, _propose


def _world(client):
    """One of everything in one organisation, so every #86 table has a row."""
    o = _org(client)
    h = o["h"]
    _manufacturing(client, h)
    rule = _ok(client.post("/api/scope/rules", headers=h, json={
        "target_kind": "CONTROL", "target_ref": "AM 3.a", "condition": {"all": ["uses_cloud"]},
        "na_justification": "Out of scope: secret reason."}), 201)
    preset = _ok(client.post("/api/scope/presets", headers=h, json={"name": "Secret preset"}), 201)
    p, fid = _propose(client, h)
    return {**o, "rule": rule["id"], "preset": preset["id"], "proposal": p["id"], "fid": fid,
            "item": p["items"][0]["id"]}


def test_rls_hides_every_table_from_the_other_tenant(app_client):
    from api.core.database import engine, tenant_scope
    a, b = _world(app_client), _org(app_client)
    for tid, should_see in ((a["tid"], True), (b["tid"], False)):
        with tenant_scope(tid), engine.connect() as c:
            for table in TABLES:
                n = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"),
                              {"t": a["tid"]}).scalar()
                assert (n > 0) is should_see, (table, tid, n)
                others = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id <> :t"),
                                   {"t": tid}).scalar()
                assert others == 0, (table, tid)
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO scope_profiles (id, tenant_id) VALUES (:i, :t)"),
                          {"i": str(uuid.uuid4()), "t": a["tid"]})
        with engine.begin() as c:
            for table in TABLES:
                assert c.execute(sqltext(f"UPDATE {table} SET tenant_id = tenant_id WHERE tenant_id = :t"),
                                 {"t": a["tid"]}).rowcount == 0, table
            assert c.execute(sqltext("DELETE FROM soa_proposals WHERE id = :p"),
                             {"p": a["proposal"]}).rowcount == 0


def test_every_route_is_tenant_scoped(app_client):
    a, b = _world(app_client), _org(app_client)
    bh = b["h"]
    # B's own reads show nothing of A's
    prof = _ok(app_client.get("/api/scope/profile", headers=bh))
    assert prof["status"] == "NOT_STARTED" and prof["premises"] == [] and prof["revision_no"] is None
    assert _ok(app_client.get("/api/scope/profile/revisions", headers=bh)) == []
    assert _ok(app_client.get("/api/scope/proposals", headers=bh)) == []
    assert all(f["open_proposal_id"] is None for f in _ok(app_client.get("/api/scope/frameworks", headers=bh)))
    assert [p["source"] for p in _ok(app_client.get("/api/scope/presets", headers=bh))] == ["BUILTIN"] * 3
    rules = _ok(app_client.get("/api/scope/rules", headers=bh))["rules"]
    assert all(r["source"] == "BUILTIN" for r in rules) and a["rule"] not in {r["id"] for r in rules}
    assert all(c["scope_suggestion"] is None for c in _controls(app_client, bh).values())
    assert app_client.get("/api/scope/profile/revisions/1", headers=bh).status_code == 404

    p, r, pr, fid, item = a["proposal"], a["rule"], a["preset"], a["fid"], a["item"]
    for method, path, kw in [
        ("get", f"/api/scope/proposals/{p}", {}),
        ("post", f"/api/scope/proposals/{p}/decide", {"json": {"decision": "ACCEPTED", "item_ids": [item]}}),
        ("post", f"/api/scope/proposals/{p}/apply", {}),
        ("post", f"/api/scope/proposals/{p}/discard", {}),
        ("patch", f"/api/scope/rules/{r}", {"json": {"enabled": False}}),
        ("delete", f"/api/scope/rules/{r}", {}),
        ("get", f"/api/scope/presets/{pr}", {}),
        ("get", f"/api/scope/presets/{pr}/export.json", {}),
        ("post", f"/api/scope/presets/{pr}/apply", {"json": {}}),
        ("delete", f"/api/scope/presets/{pr}", {}),
        ("get", f"/api/scope/rules/preview?framework_id={fid}", {}),
        ("post", f"/api/scope/proposals?framework_id={fid}", {}),
        ("get", f"/api/frameworks/{fid}/soa", {}),
    ]:
        assert getattr(app_client, method)(path, headers=bh, **kw).status_code == 404, (method, path)
    # B cannot name one of A's items inside its own proposal either
    _manufacturing(app_client, bh)
    bp, _ = _propose(app_client, bh)
    assert app_client.post(f"/api/scope/proposals/{bp['id']}/decide", headers=bh,
                           json={"decision": "ACCEPTED", "item_ids": [item]}).status_code == 404
    # A is untouched
    ap = _ok(app_client.get(f"/api/scope/proposals/{p}", headers=a["h"]))
    assert ap["status"] == "OPEN" and all(i["decision"] == "PENDING" for i in ap["items"])
    assert _ok(app_client.get(f"/api/scope/presets/{pr}", headers=a["h"]))["name"] == "Secret preset"
    assert next(x for x in _ok(app_client.get("/api/scope/rules", headers=a["h"]))["rules"]
                if x["id"] == r)["enabled"] is True


def test_composite_fks_refuse_cross_tenant_links(app_client):
    from api.core.database import owner_engine
    a, b = _world(app_client), _org(app_client)
    _manufacturing(app_client, b["h"])
    bp, _ = _propose(app_client, b["h"])
    with owner_engine.connect() as c:
        a_clause = c.execute(sqltext("SELECT clause_id FROM soa_proposal_items WHERE proposal_id=:p "
                                     "AND clause_id IS NOT NULL LIMIT 1"), {"p": a["proposal"]}).scalar()
        a_profile = c.execute(sqltext("SELECT id FROM scope_profiles WHERE tenant_id=:t"), {"t": a["tid"]}).scalar()
        a_soa = c.execute(sqltext("SELECT soa_id FROM soa_proposals WHERE id=:p"), {"p": a["proposal"]}).scalar()
        b_rev = c.execute(sqltext("SELECT seq FROM scope_profile_revisions WHERE tenant_id=:t LIMIT 1"),
                          {"t": b["tid"]}).scalar()
    for sql, kw in (
        ("INSERT INTO soa_proposal_items (tenant_id, proposal_id, target_kind, clause_id, proposed_applicable, "
         "proposed_justification, current_applicable) VALUES (:t, :p, 'CLAUSE', :c, false, 'x', true)",
         {"t": b["tid"], "p": bp["id"], "c": a_clause}),
        ("INSERT INTO scope_premises (tenant_id, profile_id, name) VALUES (:t, :p, 'x')",
         {"t": b["tid"], "p": a_profile}),
        ("INSERT INTO soa_proposals (tenant_id, soa_id, profile_revision_id, status) "
         "VALUES (:t, :s, :r, 'DISCARDED')",
         {"t": b["tid"], "s": a_soa, "r": b_rev}),
    ):
        with pytest.raises(Exception, match="foreign key"):
            with owner_engine.begin() as c:
                c.execute(sqltext(sql), kw)
