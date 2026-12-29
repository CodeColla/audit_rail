"""#56 — the bundled Fleet, the auditrail-agent packages and Security → Servers.

A stateful fake Fleet and package builder on httpx.MockTransport (no network, no Docker).
Their request and response shapes are the ones the real Fleet v4.75 and
_docker/agent/builder_server.py were observed to use. Covers: pairing exactly once (and
resuming), host sync idempotency, policy results → host_check_results, CVEs → #69's guarded
ingest with dedupe, BUILDING → READY / FAILED, the public token routes (valid, expired,
revoked, used up, wrong tenant, wrong purpose), the install scripts, the gateway allow-list,
servers.* RBAC, RLS isolation, the single-tenant binding, the reports and the migration.
"""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import io
import json
import re
import sys
import types
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

REPO = Path(__file__).resolve().parent.parent
FLEET = "http://fleet.test:8080"
BUILDER = "http://builder.test:8090"
PUBLIC = "https://ar.test"
SPKI_PIN = "q7Xb0c5f1w2Yy3Zz4Aa5Bb6Cc7Dd8Ee9Ff0Gg1Hh2I="
CERT_PIN = "ab" * 32
PACKAGE = b"\x7fELF fake auditrail-agent package " + b"x" * 512
CA_PEM = "-----BEGIN CERTIFICATE-----\nMIIBfakeCA\n-----END CERTIFICATE-----\n"
NOT_FOUND = {"detail": "Not found."}


# ── fakes ──────────────────────────────────────────────────────────────────────────────

class FakeStack:
    """Fleet (REST API) and the package builder, keyed by host."""

    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.calls: dict[str, int] = {}
        self.paired = False
        self.setup_done = False
        self.enroll_secrets: list[str] = []
        self.policies: dict[int, dict] = {}
        self.queries: dict[int, dict] = {}
        self.next_id = 100
        self.hosts: list[dict] = []
        self.host_policies: dict[int, list[dict]] = {}
        self.host_software: dict[int, list[dict]] = {}
        self.reports: dict[str, list[dict]] = {}        # evidence key → rows
        self.deleted_hosts: list[str] = []
        self.fail: dict[tuple[str, str], httpx.Response] = {}
        self.fail_once: dict[tuple[str, str], httpx.Response] = {}
        self.builder_fail = False
        self.last_user_body: dict | None = None

    def _count(self, key):
        self.calls[key] = self.calls.get(key, 0) + 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = (request.method, request.url.path)
        if key in self.fail_once:
            return self.fail_once.pop(key)
        if key in self.fail:
            return self.fail[key]
        if request.url.host == "builder.test":
            return self._builder(request)
        return self._fleet(request)

    # the builder ---------------------------------------------------------------------
    def _builder(self, r):
        path = r.url.path
        if (r.method, path) == ("POST", "/v1/pair"):
            self._count("pair")
            if self.paired:
                return httpx.Response(409, json={"error": "already paired"})
            self.paired = True
            return httpx.Response(200, json={"token": "builder-token-0123456789abcdef"})
        if r.headers.get("authorization") != "Bearer builder-token-0123456789abcdef":
            return httpx.Response(401, json={"error": "unauthorised"})
        if path == "/v1/ca.pem":
            return httpx.Response(200, text=CA_PEM)
        if path == "/v1/server-cert":
            self._count("server_cert")
            body = json.loads(r.content)
            return httpx.Response(200, json={**body, "not_after": "2029-03-29T05:33:23Z"})
        if (r.method, path) == ("POST", "/v1/packages"):
            self._count("build")
            if self.builder_fail:
                return httpx.Response(500, json={"error": "fleetctl package failed: wix"})
            body = json.loads(r.content)
            assert body["type"] in ("deb", "rpm", "msi", "pkg")
            assert body["fleet_url"].startswith("https://")
            return httpx.Response(200, json={
                "id": "f" * 32, "type": body["type"], "sha256": hashlib.sha256(PACKAGE).hexdigest(),
                "orbit_version": "1.65.0", "osquery_version": "5.24.1"})
        if path == f"/v1/packages/{'f' * 32}":
            return httpx.Response(200, content=PACKAGE)
        return httpx.Response(404, json={"error": "not found"})

    # Fleet ---------------------------------------------------------------------------
    def _fleet(self, r):
        path, method = r.url.path, r.method
        if (method, path) == ("POST", "/api/v1/setup"):
            self._count("setup")
            if self.setup_done:
                return httpx.Response(422, json={"message": "setup already done"})
            self.setup_done = True
            return httpx.Response(200, json={"token": "admin-session-token"})
        if (method, path) == ("POST", "/api/v1/fleet/login"):
            return httpx.Response(200, json={"token": "admin-session-token"})
        auth = r.headers.get("authorization")
        if auth not in ("Bearer admin-session-token", "Bearer fleet-api-token-xyz"):
            return httpx.Response(401, json={"message": "Authentication required"})
        body = json.loads(r.content) if r.content else {}
        if path == "/api/v1/fleet/config" and method == "PATCH":
            assert body["server_settings"]["enable_analytics"] is False
            return httpx.Response(200, json={})
        if (method, path) == ("POST", "/api/v1/fleet/users/admin"):
            self._count("users_admin")
            self.last_user_body = body
            return httpx.Response(200, json={"user": {"id": 2, "email": body["email"]},
                                             "token": "fleet-api-token-xyz"})
        if (method, path) == ("POST", "/api/v1/fleet/spec/enroll_secret"):
            self.enroll_secrets.append(body["spec"]["secrets"][0]["secret"])
            return httpx.Response(200, json={})
        if path == "/api/v1/fleet/version":
            return httpx.Response(200, json={"version": "4.75.0"})
        if path == "/api/v1/fleet/me":
            return httpx.Response(200, json={"user": {"email": "api@x", "global_role": "admin"}})
        if path == "/api/v1/fleet/global/policies":
            if method == "GET":
                return httpx.Response(200, json={"policies": list(self.policies.values())})
            self._count("policy_create")
            assert "critical" not in body, "critical is a Fleet Premium option"
            if any(p["name"] == body["name"] for p in self.policies.values()):
                return httpx.Response(409, json={"message": "already exists"})
            pid = self._id()
            self.policies[pid] = {**body, "id": pid}
            return httpx.Response(200, json={"policy": self.policies[pid]})
        if path == "/api/v1/fleet/global/policies/delete":
            for i in body["ids"]:
                self.policies.pop(i, None)
            return httpx.Response(200, json={"deleted": len(body["ids"])})
        if m := re.fullmatch(r"/api/v1/fleet/global/policies/(\d+)", path):
            self._count("policy_update")
            self.policies[int(m[1])].update(body)
            return httpx.Response(200, json={"policy": self.policies[int(m[1])]})
        if path == "/api/v1/fleet/queries":
            if method == "GET":
                return httpx.Response(200, json={"queries": list(self.queries.values())})
            self._count("query_create")
            qid = self._id()
            self.queries[qid] = {**body, "id": qid}
            return httpx.Response(200, json={"query": self.queries[qid]})
        if path == "/api/v1/fleet/queries/delete":
            for i in body["ids"]:
                self.queries.pop(i, None)
            return httpx.Response(200, json={"deleted": len(body["ids"])})
        if m := re.fullmatch(r"/api/v1/fleet/queries/(\d+)/report", path):
            from api.domain import fleet_packs as fp
            q = self.queries.get(int(m[1]))
            pack = fp.QUERY_BY_NAME.get((q or {}).get("name"))
            rows = self.reports.get(pack.evidence_key, []) if pack else []
            return httpx.Response(200, json={"results": rows, "report_clipped": False})
        if m := re.fullmatch(r"/api/v1/fleet/queries/(\d+)", path):
            self._count("query_update")
            self.queries[int(m[1])].update(body)
            return httpx.Response(200, json={"query": self.queries[int(m[1])]})
        if path == "/api/v1/fleet/hosts":
            page, per = int(r.url.params.get("page", 0)), int(r.url.params.get("per_page", 100))
            return httpx.Response(200, json={"hosts": self.hosts[page * per:(page + 1) * per]})
        if m := re.fullmatch(r"/api/v1/fleet/hosts/(\d+)", path):
            hid = int(m[1])
            if method == "DELETE":
                self.deleted_hosts.append(m[1])
                return httpx.Response(200, json={})
            host = next((h for h in self.hosts if h["id"] == hid), None)
            if host is None:
                return httpx.Response(404, json={"message": "not found"})
            return httpx.Response(200, json={"host": {
                **host, "policies": self.host_policies.get(hid, []),
                "software": self.host_software.get(hid, [])}})
        return httpx.Response(404, json={"message": "Not Found"})

    def _id(self):
        self.next_id += 1
        return self.next_id

    def policy_id(self, key):
        from api.domain import fleet_packs as fp
        name = next(p.fleet_name for p in fp.POLICIES if p.key == key)
        return next(pid for pid, p in self.policies.items() if p["name"] == name)


def _host(hid, name, *, platform="ubuntu", os_version="Ubuntu 22.04.4 LTS", status="online",
          ip="10.0.0.10"):
    return {"id": hid, "hostname": name, "display_name": name, "platform": platform,
            "os_version": os_version, "status": status, "primary_ip": ip,
            "osquery_version": "5.24.1", "orbit_version": "1.65.0",
            "seen_time": "2026-12-24T10:11:12.123456Z", "hardware_serial": f"SN{hid}"}


# ── fixtures ───────────────────────────────────────────────────────────────────────────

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


def _org(client):
    org, _ = _signup(client)
    h = {"Authorization": f"Bearer {org['access_token']}"}
    me = client.get("/api/auth/me", headers=h).json()
    return {"tid": org["tenant_id"], "h": h, "uid": me["user_id"]}


@pytest.fixture
def stack(monkeypatch):
    from api.core.config import settings
    from api.domain import servers as srv
    from api.integrations import engine
    fake = FakeStack()
    monkeypatch.setattr(engine, "TRANSPORT", httpx.MockTransport(fake))
    monkeypatch.setattr(settings, "fleet_internal_url", FLEET)
    monkeypatch.setattr(settings, "agent_builder_url", BUILDER)
    monkeypatch.setattr(settings, "agent_public_url", PUBLIC)
    monkeypatch.setattr(settings, "agent_port", 8443)
    monkeypatch.setattr(srv, "tls_pins", lambda url, timeout=5.0: (SPKI_PIN, CERT_PIN))
    return fake


def _bind(monkeypatch, tid):
    from api.core.config import settings
    monkeypatch.setattr(settings, "agent_bound_tenant_id", tid)


@pytest.fixture
def bundled(app_client, stack, monkeypatch):
    """An organisation that owns the bundled Fleet, paired."""
    o = _org(app_client)
    _bind(monkeypatch, o["tid"])
    r = app_client.post("/api/servers/bundled/enable", headers=o["h"],
                        json={"lan_host": "auditrail.corp.lan, 10.0.0.5"})
    assert r.status_code == 200, r.text
    o["cid"] = r.json()["connector_id"]
    o["stack"] = stack
    return o


def _enroll(client, o, os_="DEB", label="web servers"):
    r = client.post("/api/servers/enrollments", headers=o["h"], json={"os": os_, "label": label})
    assert r.status_code == 201, r.text
    return r.json()


def _sync(client, o):
    s = client.post(f"/api/connectors/{o['cid']}/sync", headers=o["h"])
    assert s.status_code == 202, s.text
    return client.get(f"/api/connectors/{o['cid']}/syncs/{s.json()['sync_id']}", headers=o["h"]).json()


def _seed_hosts(stack):
    from api.domain import fleet_packs as fp
    stack.hosts = [_host(1, "web-01"), _host(2, "db-01", ip="10.0.0.11"),
                   _host(3, "win-01", platform="windows", os_version="Microsoft Windows Server 2022",
                         status="offline", ip="10.0.0.12")]
    stack.host_policies = {
        1: [{"id": stack.policy_id("cis.linux.ssh_root_login"), "name": fp.NAME_PREFIX + "SSH root login disabled",
             "response": "pass"},
            {"id": stack.policy_id("cis.linux.firewall"), "name": fp.NAME_PREFIX + "Host firewall has rules loaded",
             "response": "fail"},
            {"id": 9001, "name": "Customer's own policy", "response": "fail", "resolution": "fix it"}],
        2: [{"id": stack.policy_id("cis.linux.ssh_root_login"), "name": fp.NAME_PREFIX + "SSH root login disabled",
             "response": ""}],
    }
    stack.host_software = {
        1: [{"name": "openssl", "version": "3.0.2", "vulnerabilities": [
                {"cve": "CVE-2024-0001", "cvss_score": 9.8, "cve_published": "2024-02-01T00:00:00Z"},
                {"cve": "cve-2024-0002", "cvss_score": None, "cve_published": "2024-03-05T00:00:00Z"}]},
            {"name": "libssl3", "version": "3.0.2", "vulnerabilities": [
                {"cve": "CVE-2024-0001", "cvss_score": 9.8}]},
            {"name": "bash", "version": "5.1", "vulnerabilities": []}],
    }
    stack.reports = {
        "fleet.listening_ports": [{"host_id": 1, "columns": {"port": "22", "protocol": "6",
                                                              "process": "sshd"}},
                                  {"host_id": 99, "columns": {"port": "1"}}],   # unknown host
        "fleet.users_sudoers": [{"host_id": 2, "columns": {"username": "root", "uid": "0"}}],
    }


# ── pairing ────────────────────────────────────────────────────────────────────────────

def test_pairing_happens_exactly_once(bundled, app_client):
    s, o = bundled["stack"], bundled
    assert s.calls["pair"] == 1 and s.calls["setup"] == 1 and s.calls["users_admin"] == 1
    assert len(s.enroll_secrets) == 1
    from api.domain import fleet_packs as fp
    assert s.calls["policy_create"] == len(fp.POLICIES) and s.calls["query_create"] == len(fp.QUERIES)
    # Fleet would otherwise refuse every call from the new user until a password reset.
    assert s.last_user_body["api_only"] is True
    assert s.last_user_body["admin_forced_password_reset"] is False
    row = _q("SELECT * FROM connectors WHERE id=:i", i=o["cid"])[0]
    assert (row["mode"], row["status"], row["connector_type"]) == ("BUNDLED", "ACTIVE", "fleet")
    assert row["base_url"] == FLEET and row["config"]["server_url"] == "https://auditrail.corp.lan:8443"
    assert row["config"]["agent_ca_pem"] == CA_PEM
    assert "fleet-api-token-xyz" not in str(row["credentials_ciphertext"])
    # a second enable touches nothing
    r = app_client.post("/api/servers/bundled/enable", headers=o["h"], json={"lan_host": "other.lan"})
    assert r.status_code == 200 and r.json()["already_enabled"] is True
    assert (s.calls["pair"], s.calls["setup"], s.calls["users_admin"]) == (1, 1, 1)
    assert _scalar("SELECT count(*) FROM connectors WHERE tenant_id=:t AND connector_type='fleet'",
                   t=o["tid"]) == 1
    assert _scalar("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND "
                   "action='connector.bundled_enabled'", t=o["tid"]) == 1
    state = app_client.get("/api/servers/bundled", headers=o["h"]).json()
    assert state["enabled"] is True and state["available"] is True


def test_pairing_resumes_where_it_stopped(app_client, stack, monkeypatch):
    o = _org(app_client)
    _bind(monkeypatch, o["tid"])
    stack.fail_once[("POST", "/api/v1/fleet/users/admin")] = httpx.Response(500, json={})
    r = app_client.post("/api/servers/bundled/enable", headers=o["h"], json={"lan_host": "ar.lan"})
    assert r.status_code == 502 and "resumes" in r.json()["detail"]
    r = app_client.post("/api/servers/bundled/enable", headers=o["h"], json={"lan_host": "ar.lan"})
    assert r.status_code == 200 and r.json()["already_enabled"] is False, r.text
    # the builder was paired and Fleet set up once; only the failed step ran again
    assert (stack.calls["pair"], stack.calls["setup"]) == (1, 1)
    assert sum(r.url.path == "/api/v1/fleet/users/admin" for r in stack.requests) == 2


def test_builder_already_paired_elsewhere_is_explained(app_client, stack, monkeypatch):
    o = _org(app_client)
    _bind(monkeypatch, o["tid"])
    stack.paired = True
    r = app_client.post("/api/servers/bundled/enable", headers=o["h"], json={"lan_host": "ar.lan"})
    assert r.status_code == 409 and "already paired" in r.json()["detail"]
    assert "setup" not in stack.calls


def test_generic_connect_form_refuses_bundled_mode(bundled, app_client):
    r = app_client.post("/api/connectors", headers=bundled["h"], json={
        "connector_type": "fleet", "name": "x", "mode": "BUNDLED", "base_url": FLEET,
        "credentials": {"api_token": "t"}})
    assert r.status_code == 400 and "pairing" in r.json()["detail"]


def test_types_list_offers_bundled_only_to_the_bound_tenant(bundled, app_client):
    types_ = app_client.get("/api/connectors/types?include_unavailable=true", headers=bundled["h"]).json()
    fleet = next(x for x in types_ if x["key"] == "fleet")
    assert fleet["modes"] == ["BUNDLED", "EXTERNAL"] and fleet["category"] == "BUNDLED_TOOL"
    assert fleet["bundled_available"] is True
    assert fleet["bundled_setup_path"] == "/api/servers/bundled/enable"
    assert {e["key"] for e in fleet["evidence_keys"]} == {
        "fleet.host_inventory", "fleet.cis_posture", "fleet.os_patch_state", "fleet.users_sudoers",
        "fleet.failed_logins", "fleet.fim_hashes", "fleet.listening_ports", "fleet.av_status"}
    other = _org(app_client)
    fleet_b = next(x for x in app_client.get("/api/connectors/types?include_unavailable=true",
                                             headers=other["h"]).json() if x["key"] == "fleet")
    assert fleet_b["bundled_available"] is False


# ── sync ───────────────────────────────────────────────────────────────────────────────

def test_host_sync_is_idempotent(bundled, app_client):
    _seed_hosts(bundled["stack"])
    first = _sync(app_client, bundled)
    assert first["status"] == "SUCCEEDED", first
    assert first["evidence_created"] == 8
    hosts = _q("SELECT external_id, hostname, status, os_version, agent_name, agent_version, "
               "ip_addresses, source_type FROM integration_hosts WHERE connector_id=:c ORDER BY 1",
               c=bundled["cid"])
    assert [(h["external_id"], h["hostname"], h["status"]) for h in hosts] == [
        ("1", "web-01", "ONLINE"), ("2", "db-01", "ONLINE"), ("3", "win-01", "OFFLINE")]
    assert hosts[0]["agent_name"] == "orbit" and hosts[0]["agent_version"] == "1.65.0"
    assert hosts[0]["ip_addresses"] == ["10.0.0.10"]
    second = _sync(app_client, bundled)
    assert second["status"] == "SUCCEEDED" and second["evidence_created"] == 0
    assert _scalar("SELECT count(*) FROM integration_hosts WHERE connector_id=:c", c=bundled["cid"]) == 3
    assert _scalar("SELECT count(*) FROM connector_evidence_snapshots WHERE connector_id=:c",
                   c=bundled["cid"]) == 8
    # packs are re-applied on every sync but nothing is created or rewritten twice
    from api.domain import fleet_packs as fp
    assert bundled["stack"].calls["policy_create"] == len(fp.POLICIES)
    assert "policy_update" not in bundled["stack"].calls
    # one activity entry per sync, never one per host
    assert _scalar("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND entity_id=:c AND "
                   "action LIKE 'connector.sync%%'", t=bundled["tid"], c=bundled["cid"]) <= 2


def test_policy_results_become_host_check_results(bundled, app_client):
    _seed_hosts(bundled["stack"])
    _sync(app_client, bundled)
    rows = {(r["hostname"], r["check_key"]): r for r in _q(
        "SELECT h.hostname, c.check_key, c.check_name, c.category, c.result, c.first_failed_at "
        "FROM host_check_results c JOIN integration_hosts h ON h.id = c.host_id "
        "WHERE h.connector_id=:c", c=bundled["cid"])}
    assert rows[("web-01", "cis.linux.ssh_root_login")]["result"] == "PASS"
    fw = rows[("web-01", "cis.linux.firewall")]
    assert (fw["result"], fw["category"]) == ("FAIL", "CIS") and fw["first_failed_at"]
    own = rows[("web-01", "fleet.policy.9001")]
    assert (own["check_name"], own["category"], own["result"]) == ("Customer's own policy", "OTHER", "FAIL")
    assert rows[("db-01", "cis.linux.ssh_root_login")]["result"] == "UNKNOWN"   # not run yet
    # the Servers list and summary read the same rows
    servers = {s["hostname"]: s for s in app_client.get("/api/servers", headers=bundled["h"]).json()}
    assert servers["web-01"]["failing_checks"] == 2 and servers["db-01"]["failing_checks"] == 0
    failing = app_client.get("/api/servers?failing_check=cis.linux.firewall", headers=bundled["h"]).json()
    assert [s["hostname"] for s in failing] == ["web-01"]
    summary = app_client.get("/api/servers/summary", headers=bundled["h"]).json()
    assert summary["enrolled"] == 3 and summary["failing_hosts"] == 1
    assert summary["cve_data_as_of"] == "2024-03-05"
    # evidence: CIS posture counts the failing host
    ev = {e["evidence_key"]: e for e in app_client.get(
        f"/api/connectors/{bundled['cid']}/evidence", headers=bundled["h"]).json()}
    assert ev["fleet.cis_posture"]["status"] == "valid"
    detail = app_client.get(f"/api/servers/{servers['web-01']['id']}", headers=bundled["h"]).json()
    assert detail["check_counts"]["FAIL"] == 2
    # the drawer describes a server with the same joined fields as its list row
    assert detail["connector_mode"] == "BUNDLED" and detail["failing_checks"] == 2
    assert {g["category"] for g in detail["checks"]} == {"CIS", "OTHER"}
    assert detail["reports"]["fleet.listening_ports"]["rows"] == [
        {"port": "22", "process": "sshd", "protocol": "6"}]
    assert detail["vulnerabilities"]["source"] in ("agent", "register")


def test_cves_go_to_the_register_through_the_guarded_ingest(bundled, app_client, monkeypatch):
    """#56 ↔ #69: once Vulnerability Management is installed, a Fleet sync files host CVEs in
    #69's real register (this test used to stand a fake module in through sys.modules, which
    stopped working once #69's router imported the real module onto the api.domain package)."""
    from api.domain import vulnerabilities as vm

    _seed_hosts(bundled["stack"])
    sync = _sync(app_client, bundled)
    assert sync["status"] == "SUCCEEDED", sync
    scans = _q("SELECT id, source, status, scope_key, connector_id FROM vuln_scans WHERE tenant_id=:t",
               t=bundled["tid"])
    assert len(scans) == 1                                                   # one ingest per sync
    assert (scans[0]["source"], scans[0]["status"], scans[0]["scope_key"], scans[0]["connector_id"]) == \
        ("FLEET", "COMPLETED", "FLEET", bundled["cid"])
    rows = _q("SELECT rule_id, title, severity, rule_source, host, integration_host_id, status "
              "FROM vulnerabilities WHERE tenant_id=:t ORDER BY rule_id", t=bundled["tid"])
    # CVE-2024-0001 is on two packages of one host: ONE item; the lower-case id is normalised
    assert [r["rule_id"] for r in rows] == ["CVE-2024-0001", "CVE-2024-0002"]
    crit, unscored = rows
    assert crit["severity"] == "CRITICAL" and crit["title"] == "CVE-2024-0001 in libssl3 3.0.2, openssl 3.0.2"
    assert unscored["severity"] == "MEDIUM"
    host_id = _scalar("SELECT id FROM integration_hosts WHERE connector_id=:c AND external_id='1'",
                      c=bundled["cid"])
    assert {r["integration_host_id"] for r in rows} == {host_id} and crit["host"] == "web-01"
    assert all(r["rule_source"] == "fleet" and r["status"] == "OPEN" for r in rows)

    # a second sync of the same hosts dedupes instead of duplicating
    sync = _sync(app_client, bundled)
    assert sync["status"] == "SUCCEEDED", sync
    assert _scalar("SELECT count(*) FROM vulnerabilities WHERE tenant_id=:t", t=bundled["tid"]) == 2

    def broken(conn, **kw):
        raise RuntimeError("register is down")
    monkeypatch.setattr(vm, "ingest", broken)
    sync = _sync(app_client, bundled)
    assert sync["status"] == "PARTIAL" and any(e["kind"] == "INTERNAL" for e in sync["errors"])
    assert "register is down" not in json.dumps(sync)


def test_without_the_register_cves_stay_on_the_host(bundled, app_client, monkeypatch):
    monkeypatch.setitem(sys.modules, "api.domain.vulnerabilities", None)   # ImportError
    _seed_hosts(bundled["stack"])
    sync = _sync(app_client, bundled)
    assert sync["status"] == "SUCCEEDED" and sync["errors"] == []
    hid = next(s["id"] for s in app_client.get("/api/servers", headers=bundled["h"]).json()
               if s["hostname"] == "web-01")
    v = app_client.get(f"/api/servers/{hid}", headers=bundled["h"]).json()["vulnerabilities"]
    if v["source"] == "agent":
        assert [c["cve"] for c in v["cves"]] == ["CVE-2024-0001", "CVE-2024-0002"]
        assert v["counts"]["CRITICAL"] == 1 and v["counts"]["MEDIUM"] == 1


def test_packs_retire_renamed_items_and_leave_others_alone(bundled, app_client):
    from api.domain import fleet_packs as fp
    s = bundled["stack"]
    s.policies[1] = {"id": 1, "name": fp.NAME_PREFIX + "An old check", "query": "SELECT 1;"}
    s.policies[2] = {"id": 2, "name": "Customer's own policy", "query": "SELECT 1;"}
    s.queries[3] = {"id": 3, "name": fp.NAME_PREFIX + "An old query", "query": "SELECT 1;"}
    first = next(iter(p for p in s.policies.values() if p["name"] in fp.POLICY_BY_NAME))
    first["query"] = "SELECT 'drifted';"
    _sync(app_client, bundled)
    assert 1 not in s.policies and 3 not in s.queries and 2 in s.policies
    assert first["query"] == fp.POLICY_BY_NAME[first["name"]].query
    assert s.calls["policy_update"] == 1


def test_pack_names_are_unique_and_evidence_controls_exist():
    from api.domain import fleet_packs as fp
    from api.domain.control_library import F
    from api.integrations.connectors.fleet import TYPE
    assert len({p.fleet_name for p in fp.POLICIES}) == len(fp.POLICIES)   # Fleet requires it
    assert len({q.fleet_name for q in fp.QUERIES}) == len(fp.QUERIES)
    assert len({p.key for p in fp.POLICIES}) == len(fp.POLICIES)
    assert all(fp.policy_payload(p).keys() >= {"name", "query", "platform"} for p in fp.POLICIES)
    assert {q.evidence_key for q in fp.QUERIES} <= {e.key for e in TYPE.evidence_keys}
    codes = {row[0] for rows in F.values() for row in rows}
    for e in TYPE.evidence_keys:
        assert e.suggested_control_codes and set(e.suggested_control_codes) <= codes, e.key


# ── enrolment packages ─────────────────────────────────────────────────────────────────

def test_enrollment_goes_building_to_ready(bundled, app_client):
    created = _enroll(app_client, bundled)
    assert created["status"] == "BUILDING" and created["one_liner_template"] is None
    link = created["link"]
    assert link["ref"] == f"{bundled['tid']}.{link['token']}"
    assert link["install_sh"] == f"{PUBLIC}/api/agent/i/{link['ref']}/install.sh"
    e = app_client.get(f"/api/servers/enrollments/{created['id']}", headers=bundled["h"]).json()
    assert e["status"] == "READY", e
    assert e["package_sha256"] == hashlib.sha256(PACKAGE).hexdigest()
    assert (e["orbit_version"], e["osquery_version"]) == ("1.65.0", "5.24.1")
    assert e["package_filename"] == "auditrail-agent-deb-1.65.0.deb"
    assert e["downloads_left"] == 10 and "token" not in e and "link" not in e
    tpl = e["one_liner_template"]
    assert f"--pinnedpubkey 'sha256//{SPKI_PIN}'" in tpl and "{ref}" in tpl and "| sudo bash" in tpl
    row = _q("SELECT * FROM agent_enrollments WHERE id=:i", i=created["id"])[0]
    assert row["download_token_hash"] == hashlib.sha256(link["token"].encode()).hexdigest()
    assert link["token"] not in json.dumps(dict(row), default=str)
    assert _q("SELECT purpose FROM files WHERE id=:i", i=row["package_file_id"])[0]["purpose"] == "AGENT_PACKAGE"
    # the build call baked in the site's own URL (1.6.0 #96: through the main site by default,
    # trusting the agent's bundled CA store) and the enrol secret
    build = next(r for r in bundled["stack"].requests if r.url.path == "/v1/packages")
    body = json.loads(build.content)
    assert (body["fleet_url"], body["ca_mode"]) == (PUBLIC, "SYSTEM")
    assert body["enroll_secret"] == bundled["stack"].enroll_secrets[-1] and body["type"] == "deb"
    # the authenticated download, for SCP / USB
    d = app_client.get(f"/api/servers/enrollments/{created['id']}/package", headers=bundled["h"])
    assert d.status_code == 200 and d.content == PACKAGE
    assert d.headers["x-content-sha256"] == e["package_sha256"]
    listed = app_client.get("/api/servers/enrollments", headers=bundled["h"]).json()
    assert [x["id"] for x in listed] == [created["id"]] and listed[0]["created_by"]


def test_msi_gets_a_powershell_one_liner(bundled, app_client):
    created = _enroll(app_client, bundled, "MSI", "windows")
    e = app_client.get(f"/api/servers/enrollments/{created['id']}", headers=bundled["h"]).json()
    tpl = e["one_liner_template"]
    assert "ServerCertificateValidationCallback" in tpl and CERT_PIN in tpl
    assert "install.ps1" in tpl and "{ref}" in tpl


def test_enrollment_build_failure_is_recorded(bundled, app_client):
    bundled["stack"].builder_fail = True
    created = _enroll(app_client, bundled)
    e = app_client.get(f"/api/servers/enrollments/{created['id']}", headers=bundled["h"]).json()
    assert e["status"] == "FAILED" and e["build_error"] and e["one_liner_template"] is None
    assert _scalar("SELECT package_file_id FROM agent_enrollments WHERE id=:i", i=created["id"]) is None
    d = app_client.get(f"/api/servers/enrollments/{created['id']}/package", headers=bundled["h"])
    assert d.status_code == 409
    assert _scalar("SELECT count(*) FROM activity_log WHERE entity_id=:i AND "
                   "action='server.enrollment_failed'", i=created["id"]) == 1


def test_stale_building_row_reads_as_failed():
    from api.domain import servers as srv
    row = {"status": "BUILDING", "created_at": "2026-01-01T00:00:00Z",
           "download_expires_at": "2099-01-01T00:00:00Z"}
    assert srv.effective_status(row) == "FAILED"
    assert srv.effective_status({"status": "READY", "download_expires_at": "2000-01-01T00:00:00Z"}) == "EXPIRED"


def test_enrollment_needs_the_bundled_fleet(app_client, stack, monkeypatch):
    o = _org(app_client)
    _bind(monkeypatch, o["tid"])
    r = app_client.post("/api/servers/enrollments", headers=o["h"], json={"os": "DEB", "label": "x"})
    assert r.status_code == 409 and "Enable the bundled Fleet" in r.json()["detail"]
    r = app_client.post("/api/servers/enrollments", headers=o["h"], json={"os": "EXE", "label": "x"})
    assert r.status_code == 422


def test_new_link_replaces_the_old_one(bundled, app_client):
    created = _enroll(app_client, bundled)
    old = created["link"]
    r = app_client.post(f"/api/servers/enrollments/{created['id']}/link", headers=bundled["h"])
    assert r.status_code == 200
    new = r.json()["link"]
    assert app_client.get(f"/api/agent/i/{old['ref']}/install.sh").status_code == 404
    assert app_client.get(f"/api/agent/i/{new['ref']}/install.sh").status_code == 200


def test_revoke_can_rotate_the_enrol_secret(bundled, app_client):
    created = _enroll(app_client, bundled)
    before = list(bundled["stack"].enroll_secrets)
    r = app_client.delete(f"/api/servers/enrollments/{created['id']}?rotate_enroll_secret=true",
                          headers=bundled["h"])
    assert r.status_code == 200 and r.json() == {"ok": True, "enroll_secret_rotated": True}
    assert len(bundled["stack"].enroll_secrets) == len(before) + 1
    e = app_client.get(f"/api/servers/enrollments/{created['id']}", headers=bundled["h"]).json()
    assert e["status"] == "REVOKED" and e["revoked_at"]
    # the next build uses the new secret
    _enroll(app_client, bundled)
    build = [r for r in bundled["stack"].requests if r.url.path == "/v1/packages"][-1]
    assert json.loads(build.content)["enroll_secret"] == bundled["stack"].enroll_secrets[-1]


# ── the public installer routes ────────────────────────────────────────────────────────

def _public(client, ref, what):
    return client.get(f"/api/agent/i/{ref}/{what}")


def test_public_routes_serve_a_valid_link(bundled, app_client):
    created = _enroll(app_client, bundled)
    ref = created["link"]["ref"]
    sh = _public(app_client, ref, "install.sh")
    assert sh.status_code == 200 and sh.headers["cache-control"] == "no-store"
    pkg = app_client.get(f"/api/agent/i/{ref}/package", headers={"X-Forwarded-For": "10.0.0.77"})
    assert pkg.status_code == 200 and pkg.content == PACKAGE
    assert "auditrail-agent-deb-1.65.0.deb" in pkg.headers["content-disposition"]
    ca = _public(app_client, ref, "ca.pem")
    assert ca.status_code == 200 and ca.text == CA_PEM
    row = _q("SELECT download_count, last_downloaded_at FROM agent_enrollments WHERE id=:i",
             i=created["id"])[0]
    assert row["download_count"] == 1 and row["last_downloaded_at"]    # install.sh is not counted
    log = _q("SELECT actor_kind, actor_user_id, actor_label FROM activity_log WHERE entity_id=:i "
             "AND action='server.package_downloaded'", i=created["id"])
    assert len(log) == 1 and log[0]["actor_kind"] == "external" and log[0]["actor_user_id"] is None
    e = app_client.get(f"/api/servers/enrollments/{created['id']}", headers=bundled["h"]).json()
    assert e["downloads_left"] == 9


def test_public_routes_answer_one_identical_404(bundled, app_client):
    created = _enroll(app_client, bundled)
    ref, token = created["link"]["ref"], created["link"]["token"]
    other = _org(app_client)
    bad_refs = [
        f"{other['tid']}.{token}",                       # right token, wrong tenant prefix
        f"{uuid.uuid4()}.{token}",                       # unknown tenant
        f"{bundled['tid']}.{'A' * 43}",                  # unknown token
        f"{bundled['tid']}{token}",                      # no separator
        f"{bundled['tid']}.short",
    ]
    for bad in bad_refs:
        for what in ("install.sh", "install.ps1", "package", "ca.pem"):
            r = _public(app_client, bad, what)
            assert (r.status_code, r.json()) == (404, NOT_FOUND), (bad, what)
    # the wrong script for the OS is the same 404
    assert (_public(app_client, ref, "install.ps1").status_code,
            _public(app_client, ref, "install.ps1").json()) == (404, NOT_FOUND)


def test_expired_revoked_and_used_up_links_are_404(bundled, app_client):
    a, b, c = (_enroll(app_client, bundled, label=n) for n in ("a", "b", "c"))
    _exec("UPDATE agent_enrollments SET download_expires_at='2020-01-01T00:00:00Z' WHERE id=:i", i=a["id"])
    app_client.delete(f"/api/servers/enrollments/{b['id']}", headers=bundled["h"])
    _exec("UPDATE agent_enrollments SET max_downloads=2 WHERE id=:i", i=c["id"])
    for e in (a, b):
        for what in ("install.sh", "package", "ca.pem"):
            assert _public(app_client, e["link"]["ref"], what).json() == NOT_FOUND
    assert app_client.get(f"/api/servers/enrollments/{a['id']}", headers=bundled["h"]).json()["status"] == "EXPIRED"
    ref = c["link"]["ref"]
    assert _public(app_client, ref, "package").status_code == 200
    assert _public(app_client, ref, "package").status_code == 200
    third = _public(app_client, ref, "package")
    assert (third.status_code, third.json()) == (404, NOT_FOUND)
    assert _public(app_client, ref, "install.sh").status_code == 404        # used up for good
    assert _scalar("SELECT download_count FROM agent_enrollments WHERE id=:i", i=c["id"]) == 2


def test_package_route_serves_only_agent_package_files(bundled, app_client):
    created = _enroll(app_client, bundled)
    fid = _scalar("SELECT package_file_id FROM agent_enrollments WHERE id=:i", i=created["id"])
    _exec("UPDATE files SET purpose='GENERIC' WHERE id=:i", i=fid)
    r = _public(app_client, created["link"]["ref"], "package")
    assert (r.status_code, r.json()) == (404, NOT_FOUND)
    assert _scalar("SELECT download_count FROM agent_enrollments WHERE id=:i", i=created["id"]) == 0


def test_install_sh_is_pinned_checked_and_offline(bundled, app_client):
    for os_, installer in (("DEB", "dpkg -i"), ("RPM", "rpm -Uvh"), ("PKG", "installer -pkg")):
        created = _enroll(app_client, bundled, os_, f"label {os_}; rm -rf /\n$(whoami)")
        body = _public(app_client, created["link"]["ref"], "install.sh").text
        assert body.startswith("#!/usr/bin/env bash") and "set -euo pipefail" in body
        assert f"AR_PIN='sha256//{SPKI_PIN}'" in body and '--pinnedpubkey "$AR_PIN"' in body
        assert f"AR_SHA256='{hashlib.sha256(PACKAGE).hexdigest()}'" in body
        assert ("shasum -a 256 -c" if os_ == "PKG" else "sha256sum -c") in body
        assert installer in body and "--disable-updates" in body
        assert "ORBIT_DISABLE_UPDATES" in body
        urls = re.findall(r"https?://[^\s'\"]+", body)
        assert urls and all(u.startswith(f"{PUBLIC}/api/agent/i/") for u in urls), urls
        assert "fleetdm.com" not in body and "github" not in body.lower()
        # the label is a comment only: no newline or command substitution escapes it
        assert "\n$(whoami)" not in body
    msi = _enroll(app_client, bundled, "MSI", "windows")
    ps1 = _public(app_client, msi["link"]["ref"], "install.ps1").text
    assert f"$ArThumbprint = '{CERT_PIN}'" in ps1 and "ServerCertificateValidationCallback" in ps1
    assert "Get-FileHash -Algorithm SHA256" in ps1 and "'/qn'" in ps1 and "msiexec.exe" in ps1
    assert "--disable-updates" in ps1
    urls = re.findall(r"https?://[^\s'\"]+", ps1)
    assert urls and all(u.startswith(f"{PUBLIC}/api/agent/i/") for u in urls), urls
    assert _public(app_client, msi["link"]["ref"], "install.sh").status_code == 404


def test_no_one_liner_without_an_https_pin(bundled, app_client, monkeypatch):
    from api.domain import servers as srv
    monkeypatch.setattr(srv, "tls_pins", lambda url, timeout=5.0: None)
    created = _enroll(app_client, bundled)
    e = app_client.get(f"/api/servers/enrollments/{created['id']}", headers=bundled["h"]).json()
    assert e["status"] == "READY" and e["one_liner_template"] is None
    assert "HTTPS" in e["one_liner_unavailable"]
    assert _public(app_client, created["link"]["ref"], "install.sh").status_code == 404
    assert _public(app_client, created["link"]["ref"], "package").status_code == 200


# ── the gateway and the compose profile ────────────────────────────────────────────────

GATEWAY = REPO / "_docker" / "agent" / "gateway.nginx.conf"
AGENT_COMPOSE = REPO / "_docker" / "compose" / "audit-rail-agent.compose.yml"


def _gateway_locations():
    """[(modifier, path or regex, body)] for every location. A body may hold one nested
    `if (...) { ... }`, so braces are matched by depth rather than by `[^}]*`."""
    text = re.sub(r"#[^\n]*", "", GATEWAY.read_text())
    locs = []
    for m in re.finditer(r'location\s+(\^~|~\*?|=)?\s*("[^"]+"|\S+)\s*\{', text):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        locs.append((m[1] or "", m[2].strip('"'), text[m.end():i - 1]))
    return text, locs


def _gateway_body_decision(body: str, method: str) -> str:
    gate = re.search(r"if\s*\(\$request_method\s*!=\s*(\w+)\)\s*\{\s*return 403;\s*\}", body)
    if gate and method.upper() != gate[1]:
        return "403"
    return "proxy" if "proxy_pass" in body else ("403" if "return 403" in body else "?")


def _gateway_decision(path: str, method: str = "GET") -> str:
    """nginx's rules as this config uses them: the traversal guard on the raw request URI
    first; then the longest `^~` prefix; else the regex locations in order (on the decoded
    path, as nginx matches them); else `location /`."""
    from urllib.parse import unquote
    text, locs = _gateway_locations()
    guard = re.search(r'if \(\$request_uri ~\* "([^"]+)"\)\s*\{\s*return 403;', text)
    if re.search(guard[1].replace("\\\\", "\\"), path, re.I):
        return "403"
    uri = unquote(path.split("?", 1)[0])
    prefixes = sorted((p for m, p, _ in locs if m == "^~" and uri.startswith(p)), key=len, reverse=True)
    if prefixes:
        return _gateway_body_decision(next(b for m, p, b in locs if p == prefixes[0]), method)
    for m, p, b in locs:
        if m.startswith("~") and re.search(p, uri, re.I if m == "~*" else 0):
            return _gateway_body_decision(b, method)
    return _gateway_body_decision(next(b for m, p, b in locs if p == "/" and not m), method)


def test_gateway_allow_lists_only_the_agent_paths():
    text, locs = _gateway_locations()
    assert {p for m, p, _ in locs if m == "^~"} == {"/api/osquery/", "/api/v1/osquery/", "/api/fleet/orbit/"}
    # [1.6.0 #97 device ping] the one regex location, HEAD only (#96 Decision 2: both transports)
    assert [p for m, p, _ in locs if m.startswith("~")] == [
        r"^/api/latest/fleet/device/[A-Za-z0-9-]{1,64}/ping$"]
    assert [b.strip() for m, p, b in locs if p == "/"] == ["return 403;"]
    assert all("proxy_pass" in b for m, p, b in locs if m)
    assert "listen 8443 ssl" in text and "/pki/gateway.crt" in text
    for path in ("/api/osquery/distributed/read", "/api/v1/osquery/enroll", "/api/v1/osquery/log",
                 "/api/fleet/orbit/enroll", "/api/fleet/orbit/config", "/api/fleet/orbit/ping"):
        assert _gateway_decision(path) == "proxy", path
    assert _gateway_decision("/api/latest/fleet/device/abc-123/ping", "HEAD") == "proxy"
    for method in ("GET", "POST", "PUT", "DELETE"):
        assert _gateway_decision("/api/latest/fleet/device/abc-123/ping", method) == "403", method
    for path in ("/api/latest/fleet/device/abc/desktop", "/api/latest/fleet/device/abc",
                 "/api/latest/fleet/device/a_b/ping", "/api/latest/fleet/device/abc/ping/x",
                 "/api/latest/fleet/device/" + "a" * 65 + "/ping", "/api/v1/fleet/device/abc/ping",
                 "/api/latest/fleet/config", "/api/latest/fleet/hosts"):
        for method in ("HEAD", "GET"):
            assert _gateway_decision(path, method) == "403", (method, path)
    for path in ("/", "/login", "/api/v1/fleet/me", "/api/v1/fleet/hosts", "/api/latest/fleet/config",
                 "/api/v1/setup", "/assets/app.js", "/device/abc", "/desktop",
                 "/api/latest/fleet/device/abc/ping", "/api/fleet/device/abc/desktop",
                 "/api/osquery/../v1/fleet/me", "/api/osquery/%2e%2e/v1/fleet/me",
                 "/api/fleet/orbit/..%2F..%2Fapi/v1/fleet/me", "//api/v1/fleet/me",
                 "/api/osquery\\..\\v1/fleet/me", "/api/v1/osquery", "/healthz", "/version", "/metrics"):
        assert _gateway_decision(path) == "403", path


def test_agent_profile_publishes_only_the_gateway():
    yaml = pytest.importorskip("yaml")
    doc = yaml.safe_load(AGENT_COMPOSE.read_text())
    services = doc["services"]
    assert all(s.get("profiles") == ["agent"] for s in services.values())
    published = {name for name, s in services.items() if s.get("ports")}
    assert published == {"audit-rail-agent-gateway"}
    assert services["audit-rail-agent-gateway"]["ports"] == ["${AGENT_PORT:-8443}:8443"]
    assert doc["networks"]["agent-internal"]["internal"] is True
    for name in ("audit-rail-fleet-mysql", "audit-rail-fleet-redis"):
        assert services[name]["networks"] == ["agent-internal"]
    env = services["audit-rail-fleet"]["environment"]
    assert env["FLEET_VULNERABILITIES_DISABLE_DATA_SYNC"] == "true" and env["FLEET_SERVER_TLS"] == "false"
    # the gateway never sees the CA key: it mounts only its own certificate volume
    assert "agent_gateway_tls:/pki:ro" in services["audit-rail-agent-gateway"]["volumes"]
    assert not any(v.startswith("agent_pki") for v in services["audit-rail-agent-gateway"]["volumes"])
    onprem = yaml.safe_load((REPO / "_docker" / "compose" / "audit-rail-onprem.compose.yml").read_text())
    assert {i["path"] for i in onprem["include"]} == {
        "./audit-rail-api.compose.yml", "./audit-rail-ui.compose.yml", "./audit-rail-agent.compose.yml"}


def _load(name):
    spec = importlib.util.spec_from_file_location(name, REPO / "_docker" / "agent" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_local_update_repository_signs_and_verifies(tmp_path):
    pytest.importorskip("cryptography")
    tuf = _load("tuf_mirror")
    targets = tmp_path / "targets"
    (targets / "orbit/linux/stable").mkdir(parents=True)
    blob = b"orbit binary"
    (targets / "orbit/linux/stable/orbit").write_bytes(blob)
    (targets / "manifest.json").write_text(json.dumps({"fetched_at": "2026-12-25T00:00:00Z", "targets": [
        {"path": "orbit/linux/stable/orbit", "name": "orbit", "platform": "linux", "version": "1.65.0",
         "length": len(blob), "hashes": {"sha512": hashlib.sha512(blob).hexdigest()}}]}))
    repo = tuf.Repo(targets, tmp_path / "state")
    repo.ensure()
    root = json.loads(repo.roots())
    keys, roles = root["signed"]["keys"], root["signed"]["roles"]
    for role in ("root", "targets", "snapshot", "timestamp"):
        doc = json.loads((repo.repo / f"{role}.json").read_text())
        tuf._verify(doc, keys, roles[role], role)                         # raises on a bad signature
        assert doc["signed"]["expires"] > "2035"
    ts = json.loads((repo.repo / "timestamp.json").read_text())
    tuf._meta_ok((repo.repo / "snapshot.json").read_bytes(), ts["signed"]["meta"]["snapshot.json"], "s")
    assert (repo.repo / "targets/orbit/linux/stable/orbit").read_bytes() == blob
    version = ts["signed"]["version"]
    repo.ensure()                                                          # fresh: untouched
    assert json.loads((repo.repo / "timestamp.json").read_text())["signed"]["version"] == version
    assert repo.versions() == {"orbit": {"linux": "1.65.0"}}
    tampered = json.loads((repo.repo / "targets.json").read_text())
    tampered["signed"]["targets"]["orbit/linux/stable/orbit"]["length"] = 1
    with pytest.raises(SystemExit):
        tuf._verify(tampered, keys, roles["targets"], "targets")


def test_builder_validates_its_inputs(tmp_path, monkeypatch):
    builder = _load("builder_server")
    monkeypatch.setattr(builder, "PKI", tmp_path)
    with pytest.raises(builder.Fail) as e:
        builder.build({"type": "exe", "fleet_url": "https://a:8443", "enroll_secret": "x" * 20})
    assert e.value.status == 400
    for url in ("http://a:8443", "https://a:8443/path", "https://a b", "https://a;rm -rf /"):
        with pytest.raises(builder.Fail):
            builder.build({"type": "deb", "fleet_url": url, "enroll_secret": "x" * 20})
    with pytest.raises(builder.Fail):
        builder.build({"type": "deb", "fleet_url": "https://a:8443", "enroll_secret": "--evil value"})
    assert builder._split_sans({"hostnames": ["AuditRail.Corp.LAN."], "ips": ["10.0.0.5"]}) == (
        ["auditrail.corp.lan"], ["10.0.0.5"])
    for bad in ({"hostnames": ["bad host"]}, {"hostnames": ["-x.lan"]}, {"ips": ["999.1.1.1"]}):
        with pytest.raises(builder.Fail):
            builder._split_sans(bad)
    assert builder.pair() and not builder.authorised("Bearer wrong")
    with pytest.raises(builder.Fail) as e:
        builder.pair()
    assert e.value.status == 409
    with pytest.raises(builder.Fail):
        builder.package_path("../../pki/ca.key")


# ── permissions, isolation, binding ────────────────────────────────────────────────────

def test_servers_rbac(bundled, app_client):
    tid = bundled["tid"]
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    created = _enroll(app_client, bundled)

    def status(h, method, path, **kw):
        return app_client.request(method, f"/api/servers{path}", headers=h, **kw).status_code

    body = {"json": {"os": "DEB", "label": "x"}}
    for h in (admin, editor, viewer):
        assert status(h, "GET", "") == 200 and status(h, "GET", "/summary") == 200
        assert status(h, "GET", "/enrollments") == 200 and status(h, "GET", "/inventory.csv") == 200
    assert status(admin, "POST", "/enrollments", **body) == 201
    assert status(editor, "POST", "/enrollments", **body) == 201
    assert status(viewer, "POST", "/enrollments", **body) == 403
    assert status(viewer, "GET", f"/enrollments/{created['id']}/package") == 403
    assert status(editor, "GET", f"/enrollments/{created['id']}/package") == 200
    assert status(editor, "DELETE", f"/enrollments/{created['id']}") == 403
    assert status(viewer, "DELETE", f"/enrollments/{created['id']}") == 403
    assert status(admin, "DELETE", f"/enrollments/{created['id']}") == 200
    # pairing stores credentials, so it is a connectors.* act, which Editors do not hold
    assert status(editor, "POST", "/bundled/enable", json={"lan_host": "x.lan"}) == 403
    assert status(admin, "POST", "/bundled/enable", json={"lan_host": "x.lan"}) == 200
    assert app_client.get("/api/servers").status_code == 401
    assert app_client.post("/api/servers/enrollments", json={"os": "DEB", "label": "x"}).status_code == 401

    def token(perms):
        b = {"name": "cmdb", "permissions": perms}
        if any(not p.endswith(".view") for p in perms):
            b["actor_user_id"] = bundled["uid"]
        r = app_client.post("/api/api-tokens", headers=bundled["h"], json=b)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = token(["servers.view"])
    assert status(reader, "GET", "") == 200 and status(reader, "GET", "/posture.csv") == 200
    assert status(reader, "POST", "/enrollments", **body) == 403
    writer = token(["servers.view", "servers.add"])
    assert status(writer, "POST", "/enrollments", **body) == 201
    assert status(token(["certificates.view"]), "GET", "") == 403


def test_permission_module_and_roles():
    from api.core.permissions import MODULE_LABELS, MODULES, SYSTEM_ROLES
    assert MODULES["servers"] == ("view", "add", "edit", "delete")
    assert MODULE_LABELS["servers"] == "Server inventory & agents"
    perms = {name: {a for m, a in spec["permissions"]() if m == "servers"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete"},
                     "Editor": {"view", "add", "edit"}, "Viewer": {"view"}}


def test_rls_keeps_enrolments_and_hosts_per_tenant(bundled, app_client):
    from api.core.database import engine, tenant_scope
    _seed_hosts(bundled["stack"])
    _sync(app_client, bundled)
    created = _enroll(app_client, bundled)
    other = _org(app_client)

    def count(tid, table):
        with tenant_scope(tid), engine.connect() as c:          # app_rw, under RLS
            return c.execute(sqltext(f"SELECT count(*) FROM {table}")).scalar()

    assert count(bundled["tid"], "agent_enrollments") == 1 and count(other["tid"], "agent_enrollments") == 0
    assert count(bundled["tid"], "integration_hosts") == 3 and count(other["tid"], "integration_hosts") == 0
    with engine.connect() as c:                                 # no tenant bound at all
        assert c.execute(sqltext("SELECT count(*) FROM agent_enrollments")).scalar() == 0
    host_id = app_client.get("/api/servers", headers=bundled["h"]).json()[0]["id"]
    for path in (f"/api/servers/enrollments/{created['id']}", f"/api/servers/{host_id}",
                 f"/api/servers/enrollments/{created['id']}/package"):
        assert app_client.get(path, headers=other["h"]).status_code == 404, path
    assert app_client.delete(f"/api/servers/{host_id}", headers=other["h"]).status_code == 404
    assert app_client.get("/api/servers", headers=other["h"]).json() == []
    with tenant_scope(other["tid"]), engine.begin() as c, pytest.raises(Exception):
        c.execute(sqltext(
            "INSERT INTO agent_enrollments (id, tenant_id, connector_id, label, package_os) "
            "VALUES (:i, :t, :c, 'x', 'DEB')"), {"i": str(uuid.uuid4()), "t": bundled["tid"],
                                                 "c": bundled["cid"]})


def test_bundled_fleet_is_bound_to_one_tenant(app_client, stack, monkeypatch):
    from api.domain import servers as srv
    a, b = _org(app_client), _org(app_client)
    _bind(monkeypatch, a["tid"])
    state = app_client.get("/api/servers/bundled", headers=b["h"]).json()
    assert state["available"] is False and "another organisation" in state["reason"]
    r = app_client.post("/api/servers/bundled/enable", headers=b["h"], json={"lan_host": "x.lan"})
    assert r.status_code == 403 and not stack.calls
    assert app_client.get("/api/servers/summary", headers=b["h"]).json()["bundled"]["available"] is False
    # by slug, too
    slug = _scalar("SELECT slug FROM tenants WHERE id=:t", t=a["tid"])
    _bind(monkeypatch, slug)
    assert srv.bound_tenant_id() == a["tid"] and srv.bundled_available(a["tid"])
    # unset: several organisations and none paired → nobody
    _bind(monkeypatch, "")
    assert srv.bound_tenant_id() is None
    assert "AGENT_BOUND_TENANT_ID" in srv.bundled_reason(a["tid"])
    # unset with exactly one organisation → that one
    monkeypatch.setattr(srv, "_tenant_ids", lambda: [a["tid"]])
    assert srv.bound_tenant_id() == a["tid"]
    # not configured at all
    from api.core.config import settings
    monkeypatch.setattr(settings, "fleet_internal_url", "")
    assert not srv.bundled_available(a["tid"]) and "profile" in srv.bundled_reason(a["tid"])


# ── servers: detail, link, remove, reports ─────────────────────────────────────────────

def test_link_asset_and_remove_server(bundled, app_client):
    _seed_hosts(bundled["stack"])
    _sync(app_client, bundled)
    h = bundled["h"]
    web = next(s for s in app_client.get("/api/servers", headers=h).json() if s["hostname"] == "web-01")
    asset = _scalar("SELECT id FROM assets WHERE tenant_id=:t LIMIT 1", t=bundled["tid"])
    if asset is None:
        asset = str(uuid.uuid4())
        _exec("INSERT INTO assets (id, tenant_id, name) VALUES (:i, :t, 'web-01 VM')",
              i=asset, t=bundled["tid"])
    r = app_client.patch(f"/api/servers/{web['id']}", headers=h, json={"asset_id": asset})
    assert r.status_code == 200 and r.json()["asset_id"] == asset
    foreign = str(uuid.uuid4())
    other = _org(app_client)
    _exec("INSERT INTO assets (id, tenant_id, name) VALUES (:i, :t, 'not yours')", i=foreign, t=other["tid"])
    assert app_client.patch(f"/api/servers/{web['id']}", headers=h,
                            json={"asset_id": foreign}).status_code == 400
    assert app_client.patch(f"/api/servers/{web['id']}", headers=h, json={"label": "x"}).status_code == 422
    r = app_client.delete(f"/api/servers/{web['id']}", headers=h)
    assert r.status_code == 200 and r.json()["fleet_deleted"] is True
    assert bundled["stack"].deleted_hosts == ["1"]
    assert web["id"] not in {s["id"] for s in app_client.get("/api/servers", headers=h).json()}
    assert _scalar("SELECT status FROM integration_hosts WHERE id=:i", i=web["id"]) == "REMOVED"
    assert app_client.get("/api/servers?status=REMOVED", headers=h).json()[0]["id"] == web["id"]


def test_reports(bundled, app_client):
    s = bundled["stack"]
    _seed_hosts(s)
    s.hosts[0]["display_name"] = "=HYPERLINK(\"http://evil\")"
    _sync(app_client, bundled)
    h = bundled["h"]
    inv = app_client.get("/api/servers/inventory.csv", headers=h)
    assert inv.status_code == 200 and "attachment" in inv.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(inv.content.decode("utf-8-sig"))))
    assert rows[0][:3] == ["hostname", "ip_addresses", "os_name"] and len(rows) == 4
    assert any(r[0].startswith("'=HYPERLINK") for r in rows[1:])         # CSV injection defused
    posture = list(csv.reader(io.StringIO(
        app_client.get("/api/servers/posture.csv", headers=h).content.decode("utf-8-sig"))))
    assert posture[0][:4] == ["hostname", "source", "category", "check_key"]
    assert {r[3] for r in posture[1:]} >= {"cis.linux.firewall", "cis.linux.ssh_root_login"}
    pdf = app_client.get("/api/servers/report.pdf", headers=h)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    assert _scalar("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND "
                   "action='server.report_exported'", t=bundled["tid"]) == 3


# ── migration ──────────────────────────────────────────────────────────────────────────

MIG = REPO / "db" / "migrations" / "56-fleet-agent.sql"
MIG_35 = REPO / "db" / "migrations" / "35-vendor-assessments.sql"
# [1.6.0 #96] adds agent_enrollments columns, so db/schema.sql has them too.
MIG_96 = REPO / "db" / "migrations" / "96-agent-relay-transport.sql"


def _apply(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _shape(c) -> dict:
    t = ["agent_enrollments"]
    return {
        "cols": c.execute(sqltext(
            "SELECT column_name, data_type, udt_name, is_nullable, column_default FROM "
            "information_schema.columns WHERE table_schema='public' AND table_name = ANY(:t) "
            "ORDER BY 1"), {"t": t}).all(),
        "cons": c.execute(sqltext(
            "SELECT conname, pg_get_constraintdef(oid) FROM pg_constraint WHERE "
            "conrelid::regclass::text = ANY(:t) ORDER BY 1"), {"t": t}).all(),
        "idx": c.execute(sqltext(
            "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = ANY(:t) ORDER BY 1"),
            {"t": t}).all(),
        "trg": c.execute(sqltext(
            "SELECT tgname, pg_get_triggerdef(oid) FROM pg_trigger WHERE NOT tgisinternal AND "
            "tgrelid::regclass::text = ANY(:t) ORDER BY 1"), {"t": t}).all(),
        "rls": c.execute(sqltext(
            "SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(:t)"),
            {"t": t}).all(),
        "pol": c.execute(sqltext(
            "SELECT policyname, qual, with_check FROM pg_policies WHERE tablename = ANY(:t)"),
            {"t": t}).all(),
        "files_check": c.execute(sqltext(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='files_purpose_check'")).scalar(),
    }


def test_migration_runs_twice_and_matches_schema_sql(app_client):
    org, _ = _signup(app_client)
    with _owner().connect() as c:
        expected = _shape(c)
    assert "AGENT_PACKAGE" in expected["files_check"]
    assert expected["rls"] == [(True, True)]
    assert [p[0] for p in expected["pol"]] == ["tenant_isolation"]
    with _owner().connect() as c:
        tx = c.begin()
        try:
            # a 1.4.0-before-#56 database: no table, the old purpose check, no servers grants
            c.execute(sqltext("DROP TABLE agent_enrollments"))
            # #35 (1.5.0) comes after #56: a pre-#56 database holds no VENDOR_UPLOAD files.
            c.execute(sqltext("DELETE FROM vendor_questionnaire_files"))
            c.execute(sqltext("DELETE FROM files WHERE purpose = 'VENDOR_UPLOAD'"))
            c.execute(sqltext("ALTER TABLE files DROP CONSTRAINT files_purpose_check"))
            # NOT VALID: other tests already stored AGENT_PACKAGE rows
            c.execute(sqltext("ALTER TABLE files ADD CONSTRAINT files_purpose_check "
                              "CHECK (purpose IN ('GENERIC','DOC_IMAGE')) NOT VALID"))
            c.execute(sqltext("DELETE FROM role_permissions WHERE module='servers'"))
            _apply(c)
            first = _shape(c)
            _apply(c)
            assert _shape(c) == first, "a second run changed something"
            assert "AGENT_PACKAGE" in first["files_check"]
            # #35 widens files.purpose again; replay it so the end state is the 1.5.0 upgrade path.
            from _db import split_sql
            for stmt in split_sql(MIG_35.read_text()):
                c.execute(sqltext(stmt))
            # 1.6.0 alters agent_enrollments again (#96), in the 1.6.0 order.
            for stmt in split_sql(MIG_96.read_text()):
                c.execute(sqltext(stmt))
            assert _shape(c) == expected, "the migrations and db/schema.sql disagree"
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                assert c.execute(sqltext("SELECT has_table_privilege('app_rw', 'agent_enrollments', :p)"),
                                 {"p": priv}).scalar()
            granted = {(r[0], r[1]) for r in c.execute(sqltext(
                "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
                "WHERE r.tenant_id=:t AND rp.module='servers'"), {"t": org["tenant_id"]})}
            assert granted == {("Admin", "view"), ("Admin", "add"), ("Admin", "edit"),
                               ("Admin", "delete"), ("Editor", "view"), ("Editor", "add"),
                               ("Editor", "edit"), ("Viewer", "view")}
        finally:
            tx.rollback()


def test_migration_refuses_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_enrolment_constraints(bundled, app_client):
    created = _enroll(app_client, bundled)
    for sql in ("UPDATE agent_enrollments SET status='READY', package_file_id=NULL WHERE id=:i",
                "UPDATE agent_enrollments SET status='REVOKED', revoked_at=NULL WHERE id=:i",
                "UPDATE agent_enrollments SET download_count=-1 WHERE id=:i",
                "UPDATE agent_enrollments SET max_downloads=0 WHERE id=:i",
                "UPDATE agent_enrollments SET package_os='EXE' WHERE id=:i",
                "UPDATE agent_enrollments SET label='  ' WHERE id=:i"):
        with pytest.raises(Exception):
            _exec(sql, i=created["id"])
    fid = _scalar("SELECT package_file_id FROM agent_enrollments WHERE id=:i", i=created["id"])
    with pytest.raises(Exception):                                   # RESTRICT: still referenced
        _exec("DELETE FROM files WHERE id=:i", i=fid)


def test_boot_sentinel_names_the_migration():
    import api.main as main
    assert ("agent_enrollments", "download_token_hash",
            "-- create the table by hand: psql -f db/migrations/56-fleet-agent.sql") in main._REQUIRED_COLUMNS
