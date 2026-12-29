"""#97 — Servers & Control tests polish.

Covers: the 15-minute bundled Fleet sync and its migration (only bundled rows still on 1440
change; a second run is a no-op), the staleness floor of control-test sources, the HEAD-only
device ping on both transports, Control tests "Run all" (enabled tests only, one at a time per
organisation through an advisory lock, RBAC, one activity entry), "Create & link asset" (both
permissions, duplicate hostname → candidate, already linked, cross-tenant 404), Server vs
Workstation (detection, an override that survives a sync, the effective-kind filter, summary
and exports), migration 97 (twice, matches schema.sql, refused as app_rw, boot sentinel) and
two-tenant isolation for the new routes.

The Fleet side is test_56's stateful fake (httpx.MockTransport): no network, no Docker.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests.test_56_fleet_agent import (  # noqa: F401 — fixtures are used by name
    _gateway_decision, _host, _org, _sync, bundled, stack)
from tests.test_rbac import _member_with_role

REPO = Path(__file__).resolve().parent.parent
MIG = REPO / "db" / "migrations" / "97-servers-polish.sql"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **p):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), p).mappings().all()


def _scalar(sql, **p):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), p).scalar()


def _exec(sql, **p):
    with _owner().begin() as c:
        c.execute(sqltext(sql), p)


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _hosts(client, o, **params):
    r = client.get("/api/servers", headers=o["h"], params=params)
    assert r.status_code == 200, r.text
    return {h["hostname"]: h for h in r.json()}


@pytest.fixture
def fleet_hosts(bundled, app_client):
    """The bundled org after one sync of a Linux server, a Windows server, a Windows desktop and
    a Mac."""
    st = bundled["stack"]
    st.hosts = [_host(1, "web-01", ip="10.0.0.10"),
                _host(2, "win-srv", platform="windows", os_version="Microsoft Windows Server 2022",
                      ip="10.0.0.12"),
                _host(3, "win-desk", platform="windows", os_version="Microsoft Windows 11 Pro",
                      ip="10.0.0.13"),
                _host(4, "mac-01", platform="darwin", os_version="macOS 14.6", ip="10.0.0.14")]
    assert _sync(app_client, bundled)["status"] in ("SUCCEEDED", "PARTIAL")
    bundled["ids"] = {h["hostname"]: h["id"] for h in _hosts(app_client, bundled).values()}
    return bundled


# ── 1. the 15-minute bundled sync ──────────────────────────────────────────────────────

def test_bundled_fleet_syncs_every_15_minutes_external_keeps_its_default(bundled):
    from api.integrations import registry
    assert _scalar("SELECT sync_interval_minutes FROM connectors WHERE id=:c", c=bundled["cid"]) == 15
    fleet = registry.get_type("fleet")
    assert fleet.min_interval_minutes == 15 and fleet.default_interval_minutes == 1440
    from api.routers.connectors import _interval
    assert _interval(fleet, None) == 1440 and _interval(fleet, 15) == 15
    with pytest.raises(Exception):
        _interval(fleet, 14)


def test_interval_migration_moves_only_bundled_rows_still_on_1440(app_client):
    o = _org(app_client)
    rows = {"bundled_default": ("fleet", "BUNDLED", 1440), "bundled_custom": ("fleet", "BUNDLED", 120),
            "external_fleet": ("fleet", "EXTERNAL", 1440), "github": ("github", "EXTERNAL", 1440)}
    with _owner().connect() as c:
        tx = c.begin()
        try:
            ids = {}
            for name, (ctype, mode, minutes) in rows.items():
                ids[name] = str(uuid.uuid4())
                c.execute(sqltext("INSERT INTO connectors (id, tenant_id, connector_type, name, mode, "
                                  "sync_interval_minutes) VALUES (:i, :t, :ct, :n, :m, :iv)"),
                          {"i": ids[name], "t": o["tid"], "ct": ctype, "n": name, "m": mode, "iv": minutes})
            read = lambda: {n: c.execute(sqltext(  # noqa: E731
                "SELECT sync_interval_minutes FROM connectors WHERE id=:i"), {"i": i}).scalar()
                for n, i in ids.items()}
            _apply(c)
            first = read()
            assert first == {"bundled_default": 15, "bundled_custom": 120, "external_fleet": 1440,
                             "github": 1440}
            stamp = c.execute(sqltext("SELECT updated_at FROM connectors WHERE id=:i"),
                              {"i": ids["bundled_default"]}).scalar()
            _apply(c)
            assert read() == first, "a second run changed an interval"
            assert c.execute(sqltext("SELECT updated_at FROM connectors WHERE id=:i"),
                             {"i": ids["bundled_default"]}).scalar() == stamp, "a second run touched the row"
        finally:
            tx.rollback()


# ── staleness floor ────────────────────────────────────────────────────────────────────

def test_staleness_is_twice_the_interval_but_never_under_an_hour(app_client):
    from api.control_tests import sources
    assert sources.stale_after(15) == 60 and sources.stale_after(30) == 60
    assert sources.stale_after(60) == 120 and sources.stale_after(1440) == 2880
    o = _org(app_client)
    cid = str(uuid.uuid4())
    _exec("INSERT INTO connectors (id, tenant_id, connector_type, name, status, mode, "
          "sync_interval_minutes, last_success_at) VALUES (:i, :t, 'fleet', 'Fleet', 'ACTIVE', "
          "'BUNDLED', 15, '2026-12-01T10:00:00Z')", i=cid, t=o["tid"])
    with _owner().connect() as c:
        # 45 minutes after a 15-minute sync: late by two polls, still fine
        assert sources.resolve(c, o["tid"], "fleet", "2026-12-01T10:45:00Z").status == "OK"
        assert sources.resolve(c, o["tid"], "fleet", "2026-12-01T11:00:00Z").status == "OK"
        late = sources.resolve(c, o["tid"], "fleet", "2026-12-01T11:01:00Z")
    assert late.status == "ERROR" and "out of date" in late.message


# ── 2. the device ping, on both transports ─────────────────────────────────────────────

PING = [("HEAD", "/api/latest/fleet/device/0f8c7e2a-1b3d-4c5e-9f00-aabbccddeeff/ping", True),
        ("HEAD", "/api/latest/fleet/device/" + "a" * 64 + "/ping", True),
        ("GET", "/api/latest/fleet/device/abc-123/ping", False),
        ("POST", "/api/latest/fleet/device/abc-123/ping", False),
        ("HEAD", "/api/latest/fleet/device/" + "a" * 65 + "/ping", False),
        ("HEAD", "/api/latest/fleet/device/a_b/ping", False),
        ("HEAD", "/api/latest/fleet/device/abc/desktop", False),
        ("HEAD", "/api/latest/fleet/device/abc", False),
        ("HEAD", "/api/v1/fleet/device/abc/ping", False),
        ("HEAD", "/api/latest/fleet/device/abc/ping/../../config", False)]


@pytest.mark.parametrize("method,path,allowed", PING)
def test_device_ping_is_head_only_on_the_gateway_and_the_relay(method, path, allowed):
    from api.domain import agent_paths
    assert _gateway_decision(path, method) == ("proxy" if allowed else "403")
    assert agent_paths.decide(method, path) == ("proxy" if allowed else "refuse")


def test_there_is_exactly_one_ping_rule_on_each_transport():
    gateway = (REPO / "_docker" / "agent" / "gateway.nginx.conf").read_text()
    assert gateway.count("/ping$") == 1 and gateway.count("location ~") == 1
    relay = (REPO / "api" / "routers" / "agent_relay.py").read_text()
    assert relay.count("/latest/fleet/device/{token}/ping") == 1


# ── 3. Control tests "Run all" ─────────────────────────────────────────────────────────

def _tests(client, h):
    r = client.get("/api/control-tests", headers=h)
    assert r.status_code == 200, r.text
    return r.json()


def _manual_runs(tid):
    return {r["test_id"]: r["n"] for r in _q(
        "SELECT test_id, count(*) AS n FROM control_test_runs WHERE tenant_id=:t "
        "AND triggered_by='MANUAL' GROUP BY test_id", t=tid)}


def test_run_all_runs_every_enabled_test_once_and_logs_one_entry(app_client):
    o = _org(app_client)
    tests = _tests(app_client, o["h"])
    off = tests[0]
    assert app_client.patch(f"/api/control-tests/{off['id']}", headers=o["h"],
                            json={"enabled": False}).status_code == 200
    enabled = {t["id"] for t in tests if t["id"] != off["id"] and t["enabled"]}
    r = app_client.post("/api/control-tests/run-all", headers=o["h"])
    assert r.status_code == 202, r.text
    assert r.json() == {"queued": len(enabled)}
    runs = _manual_runs(o["tid"])
    assert set(runs) == enabled and set(runs.values()) == {1}
    assert off["id"] not in runs
    logs = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND action='control_test.run_all'",
              t=o["tid"])
    assert len(logs) == 1
    detail = json.loads(logs[0]["detail"])
    assert detail["queued"] == detail["ran"] == len(enabled)
    assert sum(detail[k] for k in ("pass", "fail", "error", "skip")) == len(enabled)
    # the lock was released: a second Run all is accepted
    assert app_client.post("/api/control-tests/run-all", headers=o["h"]).status_code == 202


def test_run_all_is_one_at_a_time_per_organisation(app_client):
    o, other = _org(app_client), _org(app_client)
    _tests(app_client, o["h"])
    with _owner().connect() as held:
        assert held.execute(sqltext("SELECT pg_try_advisory_lock(hashtext(:k))"),
                            {"k": f"ct-run-all:{o['tid']}"}).scalar()
        try:
            busy = app_client.post("/api/control-tests/run-all", headers=o["h"])
            assert busy.status_code == 409 and "already in progress" in busy.json()["detail"]
            assert _manual_runs(o["tid"]) == {}
            # another organisation is not blocked by it
            assert app_client.post("/api/control-tests/run-all", headers=other["h"]).status_code == 202
        finally:
            held.execute(sqltext("SELECT pg_advisory_unlock(hashtext(:k))"), {"k": f"ct-run-all:{o['tid']}"})
            held.commit()
    assert app_client.post("/api/control-tests/run-all", headers=o["h"]).status_code == 202


def test_run_all_with_nothing_enabled_queues_nothing_and_releases_the_lock(app_client):
    o = _org(app_client)
    for t in _tests(app_client, o["h"]):
        _exec("UPDATE control_tests SET enabled=false WHERE id=:i", i=t["id"])
    for _ in range(2):
        r = app_client.post("/api/control-tests/run-all", headers=o["h"])
        assert r.status_code == 202 and r.json() == {"queued": 0}


def test_run_all_needs_control_tests_edit(app_client):
    o = _org(app_client)
    _tests(app_client, o["h"])
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    viewer, _ = _member_with_role(app_client, o["tid"], "Viewer")
    assert app_client.post("/api/control-tests/run-all", headers=viewer).status_code == 403
    assert app_client.post("/api/control-tests/run-all", headers=editor).status_code == 202
    assert app_client.post("/api/control-tests/run-all").status_code == 401


def test_run_all_never_touches_another_organisation(app_client):
    a, b = _org(app_client), _org(app_client)
    _tests(app_client, a["h"])
    queued = app_client.post("/api/control-tests/run-all", headers=b["h"]).json()["queued"]
    assert queued == len([t for t in _tests(app_client, b["h"]) if t["enabled"]])
    assert _manual_runs(a["tid"]) == {}


def test_a_failing_test_does_not_stop_the_others(app_client, monkeypatch):
    from api.control_tests import engine as ct
    o = _org(app_client)
    ids = [t["id"] for t in _tests(app_client, o["h"]) if t["enabled"]]
    real = ct.run_test_in

    def flaky(conn, tenant_id, row, **kw):
        if row["id"] == ids[0]:
            raise RuntimeError("boom")
        return real(conn, tenant_id, row, **kw)

    monkeypatch.setattr(ct, "run_test_in", flaky)
    assert app_client.post("/api/control-tests/run-all", headers=o["h"]).status_code == 202
    runs = _manual_runs(o["tid"])
    assert ids[0] not in runs and set(runs) == set(ids[1:])
    detail = json.loads(_q("SELECT detail FROM activity_log WHERE tenant_id=:t AND "
                           "action='control_test.run_all'", t=o["tid"])[0]["detail"])
    assert detail["queued"] == len(ids) and detail["ran"] == len(ids) - 1


# ── 4. Create & link asset ─────────────────────────────────────────────────────────────

def _token(client, o, perms):
    r = client.post("/api/api-tokens", headers=o["h"],
                    json={"name": "t", "permissions": perms, "actor_user_id": o["uid"]})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_create_and_link_asset_from_a_server(fleet_hosts, app_client):
    o = fleet_hosts
    hid = o["ids"]["web-01"]
    r = app_client.post(f"/api/servers/{hid}/asset", headers=o["h"])
    assert r.status_code == 201, r.text
    aid = r.json()["asset_id"]
    asset = _q("SELECT * FROM assets WHERE id=:a", a=aid)[0]
    assert asset["tenant_id"] == o["tid"] and asset["name"] == "web-01"
    assert asset["asset_type"] == "VIRTUAL" and asset["subtype"] == "Server"
    assert asset["hostname"] == "web-01" and asset["ip_address"] == "10.0.0.10"
    assert asset["serial_number"] is None
    assert "Ubuntu 22.04.4 LTS" in asset["description"] and "SN1" in asset["description"]
    assert "Created from Servers" in asset["description"]
    assert _scalar("SELECT asset_id FROM integration_hosts WHERE id=:h", h=hid) == aid
    assert _hosts(app_client, o)["web-01"]["asset_name"] == "web-01"
    acts = {(r["action"], r["entity_id"]) for r in _q(
        "SELECT action, entity_id FROM activity_log WHERE tenant_id=:t", t=o["tid"])}
    assert ("asset.created", aid) in acts and ("server.updated", hid) in acts
    # the effective kind decides the subtype: a desktop becomes a Workstation asset
    mac = app_client.post(f"/api/servers/{o['ids']['mac-01']}/asset", headers=o["h"]).json()
    assert _scalar("SELECT subtype FROM assets WHERE id=:a", a=mac["asset_id"]) == "Workstation"


def test_already_linked_is_409(fleet_hosts, app_client):
    o = fleet_hosts
    hid = o["ids"]["web-01"]
    assert app_client.post(f"/api/servers/{hid}/asset", headers=o["h"]).status_code == 201
    again = app_client.post(f"/api/servers/{hid}/asset", headers=o["h"])
    assert again.status_code == 409 and "already linked" in again.json()["detail"]
    assert _scalar("SELECT count(*) FROM assets WHERE tenant_id=:t AND hostname='web-01'", t=o["tid"]) == 1


def test_same_hostname_offers_the_existing_asset(fleet_hosts, app_client):
    o = fleet_hosts
    made = app_client.post("/api/assets", headers=o["h"],
                           json={"name": "Web server", "asset_type": "VIRTUAL", "hostname": "WEB-01"})
    assert made.status_code == 201, made.text
    r = app_client.post(f"/api/servers/{o['ids']['web-01']}/asset", headers=o["h"])
    assert r.status_code == 409
    d = r.json()["detail"]
    assert d["candidate_asset_id"] == made.json()["id"] and d["candidate_asset_name"] == "Web server"
    assert _scalar("SELECT asset_id FROM integration_hosts WHERE id=:h", h=o["ids"]["web-01"]) is None
    assert _scalar("SELECT count(*) FROM assets WHERE tenant_id=:t", t=o["tid"]) == 1
    # "Link existing" is the ordinary link
    assert app_client.patch(f"/api/servers/{o['ids']['web-01']}", headers=o["h"],
                            json={"asset_id": d["candidate_asset_id"]}).status_code == 200
    # an asset NAMED after the host counts too
    app_client.post("/api/assets", headers=o["h"], json={"name": "win-srv", "asset_type": "VIRTUAL"})
    assert app_client.post(f"/api/servers/{o['ids']['win-srv']}/asset", headers=o["h"]).status_code == 409


def test_create_and_link_needs_servers_edit_and_assets_add(fleet_hosts, app_client):
    o = fleet_hosts
    hid = o["ids"]["web-01"]
    servers_only = _token(app_client, o, ["servers.view", "servers.edit"])
    assets_only = _token(app_client, o, ["assets.view", "assets.add", "servers.view"])
    assert app_client.post(f"/api/servers/{hid}/asset", headers=servers_only).status_code == 403
    assert app_client.post(f"/api/servers/{hid}/asset", headers=assets_only).status_code == 403
    viewer, _ = _member_with_role(app_client, o["tid"], "Viewer")
    assert app_client.post(f"/api/servers/{hid}/asset", headers=viewer).status_code == 403
    assert _scalar("SELECT count(*) FROM assets WHERE tenant_id=:t", t=o["tid"]) == 0
    both = _token(app_client, o, ["servers.view", "servers.edit", "assets.add"])
    assert app_client.post(f"/api/servers/{hid}/asset", headers=both).status_code == 201


def test_ipv4_choice_skips_loopback_and_ipv6():
    from api.routers.servers import _first_ipv4
    assert _first_ipv4(["127.0.0.1", "fe80::1", "192.168.1.5"]) == "192.168.1.5"
    assert _first_ipv4(["::1", "not-an-ip"]) is None and _first_ipv4(None) is None


# ── 5. Server vs Workstation ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("platform,os_version,chassis,kind", [
    ("darwin", "macOS 14.6", None, "WORKSTATION"),
    ("windows", "Microsoft Windows Server 2022 Datacenter", None, "SERVER"),
    ("windows", "Microsoft Windows 11 Pro", None, "WORKSTATION"),
    ("ubuntu", "Ubuntu 22.04.4 LTS", None, "SERVER"),
    ("rhel", "Red Hat Enterprise Linux 9.3", "Rack Mount Chassis", "SERVER"),
    ("ubuntu", "Ubuntu 24.04 LTS", "Notebook", "WORKSTATION"),
    ("debian", "Debian GNU/Linux 12", "Desktop", "WORKSTATION"),
    (None, None, None, "SERVER"),
])
def test_detection(platform, os_version, chassis, kind):
    from api.domain import host_kinds
    assert host_kinds.detect(platform, os_version, chassis) == kind


def test_sync_detects_kinds(fleet_hosts, app_client):
    kinds = {n: h["host_kind"] for n, h in _hosts(app_client, fleet_hosts).items()}
    assert kinds == {"web-01": "SERVER", "win-srv": "SERVER", "win-desk": "WORKSTATION",
                     "mac-01": "WORKSTATION"}


def test_an_override_survives_every_sync(fleet_hosts, app_client):
    o = fleet_hosts
    hid = o["ids"]["web-01"]
    r = app_client.patch(f"/api/servers/{hid}", headers=o["h"], json={"host_kind_override": "WORKSTATION"})
    assert r.status_code == 200 and r.json()["effective_kind"] == "WORKSTATION"
    assert _sync(app_client, o)["status"] in ("SUCCEEDED", "PARTIAL")
    _sync(app_client, o)
    row = _q("SELECT host_kind, host_kind_override FROM integration_hosts WHERE id=:h", h=hid)[0]
    assert dict(row) == {"host_kind": "SERVER", "host_kind_override": "WORKSTATION"}
    detail = app_client.get(f"/api/servers/{hid}", headers=o["h"]).json()
    assert detail["effective_kind"] == "WORKSTATION" and detail["host_kind"] == "SERVER"
    # null clears it; the detected kind is back
    r = app_client.patch(f"/api/servers/{hid}", headers=o["h"], json={"host_kind_override": None})
    assert r.json()["effective_kind"] == "SERVER" and r.json()["host_kind_override"] is None
    assert app_client.patch(f"/api/servers/{hid}", headers=o["h"],
                            json={"host_kind_override": "LAPTOP"}).status_code == 422
    viewer, _ = _member_with_role(app_client, o["tid"], "Viewer")
    assert app_client.patch(f"/api/servers/{hid}", headers=viewer,
                            json={"host_kind_override": "SERVER"}).status_code == 403


def test_filter_summary_and_exports_use_the_effective_kind(fleet_hosts, app_client):
    o = fleet_hosts
    app_client.patch(f"/api/servers/{o['ids']['web-01']}", headers=o["h"],
                     json={"host_kind_override": "WORKSTATION"})
    assert set(_hosts(app_client, o, host_kind="WORKSTATION")) == {"web-01", "win-desk", "mac-01"}
    assert set(_hosts(app_client, o, host_kind="server")) == {"win-srv"}
    s = app_client.get("/api/servers/summary", headers=o["h"]).json()
    assert s["by_kind"] == {"SERVER": 1, "WORKSTATION": 3, "NETWORK_DEVICE": 0, "CONTAINER_HOST": 0,
                            "OTHER": 0}
    inv = app_client.get("/api/servers/inventory.csv", headers=o["h"])
    rows = {r["hostname"]: r["host_kind"] for r in csv.DictReader(io.StringIO(inv.content.decode("utf-8-sig")))}
    assert rows["web-01"] == "WORKSTATION" and rows["win-srv"] == "SERVER"
    # the created asset follows the override too
    aid = app_client.post(f"/api/servers/{o['ids']['web-01']}/asset", headers=o["h"]).json()["asset_id"]
    assert _scalar("SELECT subtype FROM assets WHERE id=:a", a=aid) == "Workstation"


def test_coverage_inventory_follows_the_effective_kind(fleet_hosts, app_client):
    """The Wazuh / Zabbix coverage tests count servers through data.server_inventory: a host
    tagged SERVER by hand must be in the denominator, and one tagged WORKSTATION must not."""
    from api.control_tests import data
    o = fleet_hosts

    def inventory():
        with _owner().connect() as c:
            return {g["label"] for g in data.server_inventory(c, o["tid"])}

    assert inventory() == {"web-01", "win-srv"}
    app_client.patch(f"/api/servers/{o['ids']['win-desk']}", headers=o["h"],
                     json={"host_kind_override": "SERVER"})
    app_client.patch(f"/api/servers/{o['ids']['web-01']}", headers=o["h"],
                     json={"host_kind_override": "WORKSTATION"})
    assert inventory() == {"win-desk", "win-srv"}
    with _owner().connect() as c:
        covered, uncovered = data.coverage(c, o["tid"], [o["cid"]])
    assert {g["label"] for g in covered + uncovered} == {"win-desk", "win-srv"}
    # the connector's own host list shows the same, keeping the detected kind beside it
    hosts = {h["hostname"]: h for h in app_client.get(
        f"/api/connectors/{o['cid']}/hosts", headers=o["h"]).json()}
    assert (hosts["web-01"]["host_kind"], hosts["web-01"]["effective_kind"]) == ("SERVER", "WORKSTATION")
    assert (hosts["win-desk"]["host_kind"], hosts["win-desk"]["effective_kind"]) == ("WORKSTATION", "SERVER")
    assert hosts["mac-01"]["host_kind_override"] is None and hosts["mac-01"]["effective_kind"] == "WORKSTATION"


# ── two organisations ──────────────────────────────────────────────────────────────────

def test_new_routes_are_per_organisation(fleet_hosts, app_client):
    from api.core.database import engine, tenant_scope
    a, b = fleet_hosts, _org(app_client)
    hid = a["ids"]["web-01"]
    assert app_client.post(f"/api/servers/{hid}/asset", headers=b["h"]).status_code == 404
    assert app_client.patch(f"/api/servers/{hid}", headers=b["h"],
                            json={"host_kind_override": "WORKSTATION"}).status_code == 404
    assert app_client.get("/api/servers", headers=b["h"], params={"host_kind": "SERVER"}).json() == []
    assert app_client.get("/api/servers/summary", headers=b["h"]).json()["by_kind"]["SERVER"] == 0
    assert _scalar("SELECT host_kind_override FROM integration_hosts WHERE id=:h", h=hid) is None
    assert _scalar("SELECT count(*) FROM assets WHERE tenant_id=:t", t=b["tid"]) == 0
    # and under RLS, as app_rw, B's scope cannot see or tag A's host
    with tenant_scope(b["tid"]), engine.begin() as c:
        assert c.execute(sqltext("SELECT count(*) FROM integration_hosts WHERE id=:h"), {"h": hid}).scalar() == 0
        assert c.execute(sqltext("UPDATE integration_hosts SET host_kind_override='OTHER' WHERE id=:h"),
                         {"h": hid}).rowcount == 0
    with tenant_scope(a["tid"]), engine.begin() as c:
        assert c.execute(sqltext("SELECT count(*) FROM integration_hosts WHERE id=:h"), {"h": hid}).scalar() == 1


# ── migration 97 ───────────────────────────────────────────────────────────────────────

def _shape(c) -> dict:
    return {
        "cols": c.execute(sqltext(
            "SELECT column_name, data_type, is_nullable, column_default FROM information_schema.columns "
            "WHERE table_schema='public' AND table_name='integration_hosts' ORDER BY 1")).all(),
        "cons": c.execute(sqltext(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid='public.integration_hosts'::regclass ORDER BY 1")).all(),
        "rls": c.execute(sqltext(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname='integration_hosts'")).all(),
        "pol": c.execute(sqltext(
            "SELECT policyname, qual, with_check FROM pg_policies WHERE tablename='integration_hosts'")).all(),
    }


def test_migration_runs_twice_and_matches_schema_sql(app_client):
    with _owner().connect() as c:
        expected = _shape(c)
    assert expected["rls"] == [(True, True)]
    assert ("host_kind_override", "text", "YES", None) in [tuple(r) for r in expected["cols"]]
    check = dict(expected["cons"])["integration_hosts_host_kind_override_check"]
    assert all(k in check for k in ("SERVER", "WORKSTATION", "NETWORK_DEVICE", "CONTAINER_HOST", "OTHER"))
    assert "IS NULL" in check
    with _owner().connect() as c:
        tx = c.begin()
        try:
            c.execute(sqltext("ALTER TABLE integration_hosts DROP COLUMN host_kind_override"))
            _apply(c)
            first = _shape(c)
            _apply(c)
            assert _shape(c) == first, "a second run changed something"
            assert first == expected, "the migration and db/schema.sql disagree"
        finally:
            tx.rollback()


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    assert "schema owner" in guard
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_header_and_schema_section():
    sql = MIG.read_text()
    assert "Run on a 1.5.0 database, as the schema owner, in the 1.6.0 order (96, 91, 86, 85, 87, 93, 97,\n-- 95, 92)" in sql
    assert "CREATE TABLE" not in sql and "CREATE VIEW" not in sql
    schema = (REPO / "db" / "schema.sql").read_text()
    section = schema[schema.index("-- ══ 1.6.0 #97 ══"):schema.index("-- ══ 1.6.0 #95 ══")]
    assert "97-servers-polish.sql" in section and "(reserved)" not in section
    table = schema[schema.index("CREATE TABLE integration_hosts ("):]
    table = table[:table.index(");")]
    assert "-- [1.6.0 #97]" in table and "host_kind_override text" in table
    # the interval is data: the column default stays 1440 for every other connector
    assert "sync_interval_minutes  integer NOT NULL DEFAULT 1440" in schema


def test_boot_sentinel_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tbl, col): h for tbl, col, h in _REQUIRED_COLUMNS}
    assert "97-servers-polish.sql" in hints[("integration_hosts", "host_kind_override")]
    _exec("ALTER TABLE integration_hosts RENAME COLUMN host_kind_override TO host_kind_override_x")
    try:
        with pytest.raises(RuntimeError, match="97-servers-polish.sql"):
            _check_schema_drift()
    finally:
        _exec("ALTER TABLE integration_hosts RENAME COLUMN host_kind_override_x TO host_kind_override")
    _check_schema_drift()
