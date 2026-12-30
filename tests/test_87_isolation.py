"""#87 — two organisations: every new diagram table is invisible across tenants to the app role
(RLS) and a cross-tenant write is refused by the policy; every new or changed route answers 404
for the other organisation's ids; and links to another organisation's documents, assets or SoA
clauses are refused."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_34_privacy import _ok, _org
from tests.test_87_diagrams import SVG, _png, _published, _world
from tests.test_87_migration import TABLES


def _linked_world(client):
    """A published, labelled diagram with a snapshot, linked to an asset and an SoA clause, so
    every new table has a row."""
    a = _world(client)
    h = a["h"]
    a["doc"], a["vid"] = _published(client, a)
    a["asset"] = _ok(client.post("/api/assets", headers=h, json={"name": "Secret switch"}), 201)["id"]
    _ok(client.put(f"/api/documents/{a['doc']}/assets/{a['asset']}", headers=h))
    fw = next(f for f in _ok(client.get("/api/frameworks", headers=h)) if f["clause_count"])
    a["fw"] = fw["id"]
    a["clause"] = _ok(client.get(f"/api/frameworks/{fw['id']}/clauses", headers=h))[0]["id"]
    _ok(client.post(f"/api/frameworks/{a['fw']}/soa/clauses/{a['clause']}/documents",
                    headers=h, json={"document_id": a["doc"]}), 201)
    return a


def test_rls_hides_every_table_from_the_other_tenant(app_client):
    from api.core.database import engine, tenant_scope
    a = _linked_world(app_client)
    b = _org(app_client)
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
        # a write naming A's tenant is refused by the policy, not just by the app
        for sql in ("INSERT INTO document_version_labels (document_version_id, tenant_id, label) "
                    "VALUES (:v, :t, 'probe')",
                    "INSERT INTO asset_documents (tenant_id, asset_id, document_id) "
                    "VALUES (:t, :a, :d)"):
            with pytest.raises(Exception):
                with engine.begin() as c:
                    c.execute(sqltext(sql), {"v": str(uuid.uuid4()), "t": a["tid"],
                                             "a": a["asset"], "d": a["doc"]})
        with engine.begin() as c:
            for table, col, val in (("document_version_snapshots", "document_version_id", a["vid"]),
                                    ("document_version_labels", "document_version_id", a["vid"]),
                                    ("asset_documents", "asset_id", a["asset"]),
                                    ("soa_clause_documents", "document_id", a["doc"])):
                assert c.execute(sqltext(f"UPDATE {table} SET created_at = created_at "
                                         f"WHERE {col} = :x" if table != "document_version_labels"
                                         else f"UPDATE {table} SET updated_at = updated_at "
                                              f"WHERE {col} = :x"), {"x": val}).rowcount == 0, table
                assert c.execute(sqltext(f"DELETE FROM {table} WHERE {col} = :x"),
                                 {"x": val}).rowcount == 0, table


def test_every_route_is_tenant_scoped(app_client):
    a = _linked_world(app_client)
    b = _world(app_client)
    bh = b["h"]
    d, v, asset = a["doc"], a["vid"], a["asset"]
    files = lambda: {"files": {"png": ("p.png", _png(), "image/png"),  # noqa: E731
                               "svg": ("s.svg", SVG, "image/svg+xml")}}
    for method, path, kw in [
        ("get", f"/api/documents/{d}/versions/{v}/snapshot.png", {}),
        ("get", f"/api/documents/{d}/versions/{v}/snapshot.svg", {}),
        ("put", f"/api/documents/{d}/versions/{v}/snapshot", files()),
        ("put", f"/api/documents/{d}/versions/{v}/label", {"json": {"label": "x"}}),
        ("get", f"/api/documents/{d}/links", {}),
        ("get", f"/api/documents/{d}/diff?from_version={v}&to_version={v}", {}),
        ("put", f"/api/documents/{d}/assets/{asset}", {}),
        ("delete", f"/api/documents/{d}/assets/{asset}", {}),
        ("post", f"/api/frameworks/{a['fw']}/soa/clauses/{a['clause']}/documents",
         {"json": {"document_id": d}}),
        ("delete", f"/api/frameworks/{a['fw']}/soa/clauses/{a['clause']}/documents/{d}", {}),
    ]:
        r = getattr(app_client, method)(path, headers=bh, **kw)
        assert r.status_code == 404, (method, path, r.status_code, r.text)
    # lists hide A's links
    assert _ok(app_client.get(f"/api/documents?asset_id={asset}", headers=bh)) == []

    # B cannot point its own records at A's document, asset or clause
    b_doc, b_vid = _published(app_client, b)
    b_asset = _ok(app_client.post("/api/assets", headers=bh, json={"name": "Mine"}), 201)["id"]
    b_fw = next(f for f in _ok(app_client.get("/api/frameworks", headers=bh)) if f["clause_count"])
    b_clause = _ok(app_client.get(f"/api/frameworks/{b_fw['id']}/clauses", headers=bh))[0]["id"]
    for method, path, kw in [
        ("put", f"/api/documents/{b_doc}/assets/{asset}", {}),
        ("put", f"/api/documents/{d}/assets/{b_asset}", {}),
        ("post", f"/api/frameworks/{b_fw['id']}/soa/clauses/{b_clause}/documents",
         {"json": {"document_id": d}}),
        ("post", f"/api/frameworks/{b_fw['id']}/soa/clauses/{a['clause']}/documents",
         {"json": {"document_id": b_doc}}),
        ("get", f"/api/documents/{b_doc}/diff?from_version={b_vid}&to_version={v}", {}),
    ]:
        r = getattr(app_client, method)(path, headers=bh, **kw)
        assert r.status_code == 404, (method, path, r.status_code, r.text)
    # and a composite FK refuses a cross-tenant link even when written directly as the owner
    from api.core.database import owner_engine
    with pytest.raises(Exception):
        with owner_engine.begin() as c:
            c.execute(sqltext("INSERT INTO asset_documents (tenant_id, asset_id, document_id) "
                              "VALUES (:t, :a, :d)"), {"t": b["tid"], "a": b_asset, "d": d})
    # A's records are untouched
    links = _ok(app_client.get(f"/api/documents/{d}/links", headers=a["h"]))
    assert [x["id"] for x in links["assets"]] == [asset] and len(links["soa_clauses"]) == 1
    assert _ok(app_client.get(f"/api/documents/{d}", headers=a["h"]))["versions"][0]["label"] \
        == "Production LAN 2026"
