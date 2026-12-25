"""#70 — BYO connectors: Wazuh, Zabbix, Nessus, OpenVAS (GVM).

Recorded-shape fixtures live in tests/fixtures_70_byo.py: Wazuh 4.x manager + indexer JSON,
Zabbix 6.0 / 7.0 JSON-RPC, Nessus REST + a .nessus export, and a real TLS socket server
replaying GMP XML for OpenVAS. HTTP upstreams are served through `httpx.MockTransport`
(injected via `engine.TRANSPORT` for the API-level tests); GMP goes over a real socket.

Covers: each connector's test/sync, version adaptation (Zabbix), JWT expiry re-auth (Wazuh),
paging, export polling (Nessus), TLS verify / custom CA / opt-out and auth failure (GMP),
hardened XML (XXE, entity expansion, size cap), dedupe within and across syncs, SSRF on every
endpoint (incl. Wazuh's indexer and the GMP host), failed syncs deleting nothing, secrets never
leaving the server, tenant isolation, RBAC, and the #69 bridge.
"""

from __future__ import annotations

import dataclasses
import json
import sys
import types
from pathlib import Path

import httpx
import pytest
from loguru import logger
from sqlalchemy import text as sqltext

from api.integrations import gmp, vuln_bridge
from api.integrations.base import ConnectorError, SyncContext
from api.integrations.connectors import nessus, openvas, wazuh, zabbix
from api.integrations.http import IntegrationHttp
from tests.fixtures_70_byo import (
    BILLION_LAUGHS, GVM_CREDS, GVM_REPORT, GVM_XXE_REPORT, NESSUS_CREDS, NESSUS_URL, NESSUS_XML,
    WAZUH_CREDS, WAZUH_INDEXER, WAZUH_MANAGER, XXE_XML, ZABBIX_TOKEN, ZABBIX_URL, FakeGvmd,
    FakeNessus, FakeWazuh, FakeZabbix, make_tls_material,
)
from tests.test_rbac import _member_with_role, _signup

ALL_SECRETS = [WAZUH_CREDS["manager_password"], WAZUH_CREDS["indexer_password"], ZABBIX_TOKEN,
               NESSUS_CREDS["access_key"], NESSUS_CREDS["secret_key"], GVM_CREDS["password"]]


# ── helpers ─────────────────────────────────────────────────────────────────────────────

def _ctx(handler, *, key, base, config=None, credentials=None, mode="EXTERNAL"):
    http = IntegrationHttp(base, mode=mode, transport=httpx.MockTransport(handler) if handler else None,
                           sleep=lambda s: None)
    return SyncContext(connector={"id": "c-70", "tenant_id": "t-70", "connector_type": key,
                                  "name": key, "mode": mode, "base_url": base,
                                  "config": dict(config or {})},
                       credentials=dict(credentials or {}), http=http, log=logger)


def _ev(ctx) -> dict:
    return {e.key: e for e in ctx.evidence}


def _objects(ctx, object_type=None) -> list:
    return [o for o in ctx.objects if object_type is None or o[0] == object_type]


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).mappings().all()


def _scalar(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).scalar()


def org(client):
    body, _email = _signup(client)
    return body["tenant_id"], {"Authorization": f"Bearer {body['access_token']}"}


@pytest.fixture
def no_sleep(monkeypatch):
    monkeypatch.setattr(nessus, "SLEEP", lambda s: None)


@pytest.fixture
def transport(monkeypatch):
    """Route every HTTP connector call through a fake, chosen per test."""
    from api.integrations import engine
    holder = {}

    def use(handler):
        holder["h"] = handler
        monkeypatch.setattr(engine, "TRANSPORT", httpx.MockTransport(handler))
        return handler
    yield use


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory):
    return make_tls_material(Path(tmp_path_factory.mktemp("gvm-tls")))


@pytest.fixture
def gvmd(tls_material):
    with FakeGvmd(tls_material) as server:
        yield server


def _no_private(monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "integrations_allow_private_targets", False)


def _create(client, h, payload, expect=201):
    r = client.post("/api/connectors", headers=h, json=payload)
    assert r.status_code == expect, r.text
    return r.json()


def _sync(client, h, cid):
    r = client.post(f"/api/connectors/{cid}/sync", headers=h)
    assert r.status_code == 202, r.text
    s = client.get(f"/api/connectors/{cid}/syncs/{r.json()['sync_id']}", headers=h)
    assert s.status_code == 200
    return s.json()


def wazuh_payload(name="Wazuh SOC", **config):
    return {"connector_type": "wazuh", "name": name, "base_url": WAZUH_MANAGER,
            "config": {"indexer_url": WAZUH_INDEXER, **config}, "credentials": dict(WAZUH_CREDS)}


def zabbix_payload(name="Zabbix", base=ZABBIX_URL):
    return {"connector_type": "zabbix", "name": name, "base_url": base,
            "credentials": {"api_token": ZABBIX_TOKEN}}


def nessus_payload(name="Nessus Manager"):
    return {"connector_type": "nessus", "name": name, "base_url": NESSUS_URL,
            "credentials": dict(NESSUS_CREDS)}


def openvas_payload(server, *, name="GVM", ca_pem=None, verify_tls=True, host="localhost"):
    p = {"connector_type": "openvas", "name": name,
         "config": {"gmp_host": host, "gmp_port": server.port if server else 9390},
         "credentials": dict(GVM_CREDS), "verify_tls": verify_tls}
    if ca_pem:
        p["ca_pem"] = ca_pem
    return p


def _counts(cid) -> dict:
    return {tbl: _scalar(f"SELECT count(*) FROM {tbl} WHERE connector_id=:c", c=cid)
            for tbl in ("evidence_sources", "connector_evidence_snapshots", "connector_objects",
                        "integration_hosts")} | {
        "gone": _scalar("SELECT count(*) FROM connector_objects WHERE connector_id=:c AND "
                        "gone_at IS NOT NULL", c=cid),
        "checks": _scalar("SELECT count(*) FROM host_check_results hc JOIN integration_hosts ih "
                          "ON ih.id = hc.host_id WHERE ih.connector_id=:c", c=cid)}


# ═══ registry ═══════════════════════════════════════════════════════════════════════════

def test_all_four_types_are_byo_external_with_secrets_declared(app_client):
    from api.integrations import registry
    registry.load()
    expect = {
        "wazuh": ({"manager_password", "indexer_password"}, True, True),
        "zabbix": ({"api_token"}, True, True),
        "nessus": ({"access_key", "secret_key"}, True, False),
        "openvas": ({"password"}, False, False),
    }
    for key, (secrets, needs_url, hosts) in expect.items():
        t = registry.get_type(key)
        assert t is not None, key
        assert t.category == "BYO_TOOL" and t.modes == ("EXTERNAL",)
        assert set(t.secret_field_names) == secrets
        assert all(f.type == "password" for f in t.credential_fields if f.secret)
        assert not any(f.secret for f in t.config_fields), "secrets must never be config"
        assert t.base_url_required is needs_url and t.emits_hosts is hosts
        assert t.docs_path and Path(t.docs_path).exists()
    codes = {k.key: k.suggested_control_codes for k in registry.get_type("wazuh").evidence_keys}
    assert set(codes) == {f"wazuh.{k}" for k in ("agent_inventory", "agent_coverage",
                                                  "alert_summary", "fim_summary", "auth_summary",
                                                  "malware_summary", "ids_summary", "sca_summary")}
    assert {c for cs in codes.values() for c in cs} == {"LM 1.a", "LM 3.a", "LM 4.a", "NI 3.a", "NI 5.a"}
    z = {c for k in registry.get_type("zabbix").evidence_keys for c in k.suggested_control_codes}
    assert z == {"NI 5.a", "LM 3.a", "NI 1.a"}
    for key in ("nessus", "openvas"):
        ks = registry.get_type(key).evidence_keys
        assert {k.key for k in ks} == {f"{key}.scan_summary", f"{key}.vulnerability_summary",
                                       f"{key}.scan_report"}
        assert all(k.suggested_control_codes == ("VP 1.a", "VP 2.a") for k in ks)
    h = org(app_client)[1]
    listed = {t["key"]: t for t in app_client.get("/api/connectors/types", headers=h).json()}
    assert {"wazuh", "zabbix", "nessus", "openvas"} <= set(listed)
    wz = {f["name"]: f for f in listed["wazuh"]["config_fields"]}
    assert wz["indexer_url"]["type"] == "url" and wz["indexer_url"]["required"]
    assert wz["alert_index_pattern"]["default"] == "wazuh-alerts-*"
    assert wz["max_agents"]["default"] == 1000
    ov = {f["name"]: f for f in listed["openvas"]["config_fields"]}
    assert ov["gmp_port"]["default"] == 9390 and ov["gmp_host"]["required"]


# ═══ vuln_bridge: parsers, fingerprint, dedupe ═════════════════════════════════════════

def test_fingerprint_matches_the_frozen_69_formula():
    import hashlib
    fp = vuln_bridge.compute_fingerprint("Web-01.Corp.Example", "10.0.0.1", 443, "TCP", "nessus",
                                         "51192", ["CVE-2"], "https://x.example/a/b?q=1")
    raw = "web-01.corp.example|443|tcp|nessus|51192|/a/b"
    assert fp == hashlib.sha256(raw.encode()).hexdigest()
    # no rule id: sorted CVEs stand in; no host: the IP
    a = vuln_bridge.compute_fingerprint(None, "10.0.0.9", None, None, "openvas", None,
                                        ["CVE-2021-2", "cve-2021-1"], None)
    b = vuln_bridge.compute_fingerprint(None, "10.0.0.9", None, None, "openvas", "",
                                        ["CVE-2021-1", "CVE-2021-2"], None)
    assert a == b == hashlib.sha256(b"10.0.0.9|||openvas|CVE-2021-1,CVE-2021-2|").hexdigest()


def test_parse_nessus_maps_severity_cvss_cves_and_hosts():
    items = vuln_bridge.parse_nessus_xml(NESSUS_XML)
    assert len(items) == 6                      # raw, before dedupe
    by: dict = {}
    for v in items:
        by.setdefault((v.rule_id, v.ip_address), v)        # the first of the duplicate pair
    log4j = by[("156032", "10.20.0.11")]
    assert log4j.severity == "CRITICAL" and log4j.cvss_score == 10.0
    assert log4j.cvss_vector.startswith("CVSS:3.0/") and log4j.port == 8080 and log4j.protocol == "tcp"
    assert log4j.host == "web-01.corp.example" and log4j.rule_source == "nessus"
    assert log4j.cve_ids == ["CVE-2021-44228", "CVE-2021-45046"]
    assert "2.17.1" in log4j.remediation and "<html>" in log4j.raw_excerpt
    assert by[("19506", "10.20.0.11")].severity == "INFO" and by[("19506", "10.20.0.11")].port is None
    assert by[("51192", "10.20.0.11")].severity == "MEDIUM"
    sweet = by[("42873", "10.20.0.12")]
    assert sweet.severity == "HIGH" and sweet.host is None and sweet.cve_ids == ["CVE-2016-2183"]
    cbc = by[("70658", "10.20.0.12")]
    assert cbc.severity == "LOW" and cbc.cvss_score == 2.6       # risk_factor fallback, CVSSv2
    deduped = vuln_bridge.dedupe(items)
    assert len(deduped) == 5
    merged = next(v for v in deduped if v.rule_id == "156032")
    assert merged.cve_ids == ["CVE-2021-44228", "CVE-2021-45046"] and merged.description
    assert [v.severity for v in deduped] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert vuln_bridge.severity_counts(deduped) == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1,
                                                     "LOW": 1, "INFO": 1}


def test_parse_openvas_maps_threat_and_cvss_bands():
    items = vuln_bridge.parse_openvas_xml(GVM_REPORT)
    titles: dict = {}
    for v in items:
        titles.setdefault(v.title, v)                       # the first of the duplicate pair
    assert "Overridden noise" not in titles                     # False Positive skipped
    ssrf = titles["Apache HTTP Server mod_proxy SSRF (CVE-2021-40438)"]
    assert ssrf.severity == "CRITICAL" and ssrf.cvss_score == 9.0       # threat High, CVSS 9.0
    assert ssrf.rule_id == "1.3.6.1.4.1.25623.1.0.117708" and ssrf.cve_ids == ["CVE-2021-40438"]
    assert ssrf.host == "www.dmz.example" and ssrf.ip_address == "203.0.113.11"
    assert ssrf.port == 443 and ssrf.protocol == "tcp" and ssrf.rule_source == "openvas"
    assert "2.4.49" in ssrf.remediation and ssrf.cvss_vector.startswith("CVSS:3.1/")
    terrapin = next(v for v in items if "Terrapin" in v.title)
    assert terrapin.severity == "MEDIUM" and terrapin.cve_ids == ["CVE-2023-48795"]
    assert terrapin.description.startswith("The remote SSH server")
    ts = titles["TCP timestamps"]
    assert ts.severity == "LOW" and ts.port is None and ts.protocol == "tcp"
    assert titles["OS Detection Consolidation and Reporting"].severity == "INFO"
    deduped = vuln_bridge.dedupe(items)
    assert len(items) == 5 and len(deduped) == 4
    meta = vuln_bridge.openvas_report_meta(vuln_bridge.parse_xml(GVM_REPORT))
    assert meta["report_id"].startswith("5c1a9e3b") and meta["hosts"] == 2
    assert meta["task_name"] == "DMZ weekly" and meta["scan_end"] == "2026-12-23T02:41:37Z"


@pytest.mark.parametrize("payload", [XXE_XML, BILLION_LAUGHS, GVM_XXE_REPORT.encode()])
def test_xxe_and_entity_expansion_are_rejected(payload):
    for parse in (vuln_bridge.parse_nessus_xml, vuln_bridge.parse_openvas_xml):
        with pytest.raises(ConnectorError) as e:
            parse(payload)
        assert e.value.kind == "PARSE" and "passwd" not in e.value.message
        assert "root:" not in e.value.message


def test_xml_size_cap_and_malformed_input():
    with pytest.raises(ConnectorError) as e:
        vuln_bridge.parse_nessus_xml(NESSUS_XML, max_bytes=100)
    assert e.value.kind == "PARSE" and "larger" in e.value.message
    for bad in (b"", b"<NessusClientData_v2><Report>", b"not xml at all", b"<other/>"):
        with pytest.raises(ConnectorError) as e:
            vuln_bridge.parse_nessus_xml(bad)
        assert e.value.kind == "PARSE"
    with pytest.raises(ConnectorError):
        vuln_bridge.parse_openvas_xml(b"<get_tasks_response status='200'/>")


def test_parsers_use_lxml_hardened_not_stdlib():
    src = Path(vuln_bridge.__file__).read_text() + Path(gmp.__file__).read_text()
    assert "import xml.etree" not in src and "from xml.etree" not in src and "import gvm" not in src and "from gvm" not in src
    assert "resolve_entities=False" in src and "no_network=True" in src and "load_dtd=False" in src


# ═══ vuln_bridge → #69 ═════════════════════════════════════════════════════════════════

def test_try_ingest_is_a_quiet_no_op_without_69(monkeypatch):
    monkeypatch.setitem(sys.modules, "api.domain.vulnerabilities", None)
    assert vuln_bridge.vm_module() is None
    out = vuln_bridge.try_ingest_to_vm(object(), tenant_id="t", connector_id="c",
                                       source="NESSUS_API", external_scan_id="x",
                                       scan_name="s", scan_date="2026-12-24",
                                       items=vuln_bridge.parse_nessus_xml(NESSUS_XML))
    assert out["status"] == "skipped"
    ctx = _ctx(None, key="nessus", base=NESSUS_URL)
    assert vuln_bridge.ingest_from_connector(ctx, source="NESSUS_API", external_scan_id="x",
                                             scan_name="s", scan_date="2026-12-24",
                                             items=[])["status"] == "skipped"
    assert ctx.errors == []


def _fake_vm_module(*, one_call: bool):
    mod = types.ModuleType("api.domain.vulnerabilities")

    @dataclasses.dataclass
    class VulnItem:  # the frozen #69 contract, field for field
        title: str
        severity: str
        rule_source: str
        rule_id: str | None
        cve_ids: list
        cvss_score: float | None
        cvss_vector: str | None
        host: str | None
        ip_address: str | None
        port: int | None
        protocol: str | None
        url: str | None
        description: str | None
        remediation: str | None
        raw_excerpt: str | None
        integration_host_id: str | None = None

    @dataclasses.dataclass
    class IngestResult:
        created: int
        updated: int

    calls = []

    def ingest(conn, *, tenant_id, scan_id, items):
        calls.append({"conn": conn, "tenant_id": tenant_id, "scan_id": scan_id, "items": items})
        return IngestResult(created=len(items), updated=0)

    mod.VulnItem, mod.IngestResult, mod.ingest, mod.calls = VulnItem, IngestResult, ingest, calls
    if one_call:
        def ingest_external_scan(conn, **kw):
            calls.append({"external": True, **kw})
            r = IngestResult(created=len(kw["items"]), updated=0)
            r.scan_id = "scan-from-69"
            return r
        mod.ingest_external_scan = ingest_external_scan
    return mod


def test_try_ingest_calls_69s_frozen_ingest_contract(monkeypatch):
    mod = _fake_vm_module(one_call=False)
    monkeypatch.setitem(sys.modules, "api.domain.vulnerabilities", mod)
    seen = {}

    def fake_scan_row(conn, **kw):
        seen.update(kw)
        return "vs-1"
    monkeypatch.setattr(vuln_bridge, "_scan_row", fake_scan_row)
    items = vuln_bridge.dedupe(vuln_bridge.parse_nessus_xml(NESSUS_XML))
    conn = object()
    out = vuln_bridge.try_ingest_to_vm(conn, tenant_id="t1", connector_id="c1",
                                       source="NESSUS_API", external_scan_id="hist-12",
                                       scan_name="Weekly", scan_date="2026-12-24T03:10:00Z",
                                       items=items)
    assert out == {"status": "ingested", "scan_id": "vs-1", "result": {"created": 5, "updated": 0}}
    assert seen["source"] == "NESSUS_API" and seen["external_scan_id"] == "hist-12"
    call = mod.calls[0]
    assert call["conn"] is conn and call["tenant_id"] == "t1" and call["scan_id"] == "vs-1"
    assert all(isinstance(i, mod.VulnItem) for i in call["items"])
    assert {i.rule_id for i in call["items"]} == {"19506", "156032", "51192", "42873", "70658"}
    # the fingerprint #69 would compute from a converted item equals ours
    first = call["items"][0]
    assert vuln_bridge.compute_fingerprint(first.host, first.ip_address, first.port, first.protocol,
                                           first.rule_source, first.rule_id, first.cve_ids,
                                           first.url) == items[0].fingerprint

    mod2 = _fake_vm_module(one_call=True)
    monkeypatch.setitem(sys.modules, "api.domain.vulnerabilities", mod2)
    out = vuln_bridge.try_ingest_to_vm(conn, tenant_id="t1", connector_id="c1",
                                       source="OPENVAS_API", external_scan_id="rep-1",
                                       scan_name="DMZ", scan_date="2026-12-23", items=items[:2])
    assert out["status"] == "ingested" and out["scan_id"] == "scan-from-69"
    assert mod2.calls[0]["external"] and mod2.calls[0]["source"] == "OPENVAS_API"


def test_nessus_sync_hands_each_scan_to_69_when_installed(app_client, transport, no_sleep, monkeypatch):
    mod = _fake_vm_module(one_call=True)
    monkeypatch.setitem(sys.modules, "api.domain.vulnerabilities", mod)
    transport(FakeNessus())
    _tid, h = org(app_client)
    c = _create(app_client, h, nessus_payload())
    s = _sync(app_client, h, c["id"])
    assert s["status"] == "SUCCEEDED", s
    assert len(mod.calls) == 1
    call = mod.calls[0]
    assert call["source"] == "NESSUS_API" and call["external_scan_id"] == "hist-12-latest"
    assert call["connector_id"] == c["id"] and call["scan_date"] == "2026-12-24T03:10:00Z"
    assert len(call["items"]) == 5


# ═══ Wazuh ══════════════════════════════════════════════════════════════════════════════

def _wazuh_ctx(fake, monkeypatch, **config):
    from api.integrations import engine
    monkeypatch.setattr(engine, "TRANSPORT", httpx.MockTransport(fake))
    return _ctx(fake, key="wazuh", base=WAZUH_MANAGER,
                config={"indexer_url": WAZUH_INDEXER, **config}, credentials=WAZUH_CREDS)


def test_wazuh_test_checks_manager_and_indexer(monkeypatch):
    fake = FakeWazuh()
    r = wazuh.Connector().test(_wazuh_ctx(fake, monkeypatch))
    assert r.ok and "Wazuh 4.7.3" in r.message and "2 of 4 agents active" in r.message
    assert r.details == {"manager_version": "4.7.3", "agents_total": 4, "agents_active": 2,
                         "indexer_pattern": "wazuh-alerts-*", "alerts_24h": 412}
    assert {q.url.host for q in fake.requests} == {"wazuh.example.com", "wazuh-indexer.example.com"}


def test_wazuh_sync_collects_agents_sca_fim_and_alert_summaries(monkeypatch):
    fake = FakeWazuh(page_limit=2)              # four agents in two pages
    ctx = _wazuh_ctx(fake, monkeypatch)
    wazuh.Connector().sync(ctx)
    assert ctx.errors == []
    agent_pages = [q for q in fake.requests if q.url.path == "/agents"]
    assert len(agent_pages) == 2
    assert "lastKeepAlive" in dict(agent_pages[0].url.params)["select"]
    ev = _ev(ctx)
    assert set(ev) == {f"wazuh.{k}" for k in ("agent_inventory", "agent_coverage",
                                               "alert_summary", "fim_summary", "auth_summary",
                                               "malware_summary", "ids_summary", "sca_summary")}
    assert ev["wazuh.agent_inventory"].payload["count"] == 4
    assert [a["id"] for a in ev["wazuh.agent_inventory"].payload["agents"]] == ["000", "001", "002", "003"]
    cov = ev["wazuh.agent_coverage"].payload
    assert (cov["total"], cov["active"], cov["disconnected"], cov["never_connected"]) == (4, 2, 1, 1)
    assert cov["coverage_pct"] == 50.0
    assert {a["name"] for a in cov["not_reporting"]} == {"db-01", "build-03"}
    alerts = ev["wazuh.alert_summary"].payload
    assert alerts["24h"]["by_severity"] == {"critical": 4, "high": 27, "medium": 101, "low": 280}
    assert alerts["7d"]["total"] == 412 * 7 and alerts["24h"]["top_agents"][0] == {"name": "web-01", "count": 260}
    assert ev["wazuh.auth_summary"].summary == {"failed_24h": 57, "failed_7d": 399,
                                                "success_24h": 140, "success_7d": 980}
    assert ev["wazuh.malware_summary"].summary == {"alerts_24h": 2, "alerts_7d": 14}
    assert ev["wazuh.ids_summary"].payload["24h"]["top_rules"][0]["name"].startswith("Suricata")
    fim = ev["wazuh.fim_summary"]
    assert fim.payload["monitored_files"] == 5412 + 3120 + 2875 and fim.summary["alerts_24h"] == 38
    sca = ev["wazuh.sca_summary"].payload
    assert sca["average_score"] == round((82 + 64 + 62) / 3, 1) and sca["passing"] == 1
    assert sca["failing"] == 2 and sca["pass_score"] == 80
    # the indexer saw aggregations only, over 24h and 7d, bucketed by level and group
    aggs = [s for s in fake.searches if "aggs" in s]
    assert len(aggs) == 2 and all(s["size"] == 0 for s in aggs)
    ranges = aggs[0]["aggs"]["severity"]["range"]["ranges"]
    assert ranges == [{"key": "critical", "from": 12}, {"key": "high", "from": 8, "to": 12},
                      {"key": "medium", "from": 4, "to": 8}, {"key": "low", "to": 4}]
    groups = aggs[0]["aggs"]["categories"]["filters"]["filters"]
    assert groups["fim"] == {"terms": {"rule.groups": ["syscheck"]}}
    assert "suricata" in groups["ids"]["terms"]["rule.groups"]
    assert "authentication_failed" in groups["auth_failed"]["terms"]["rule.groups"]
    assert "rootcheck" in groups["malware"]["terms"]["rule.groups"]
    # hosts: status mapping, last seen, no pseudo-IP "any"
    hosts = {h.external_id: h.values for h in ctx.hosts}
    assert {k: v["status"] for k, v in hosts.items()} == {
        "000": "ONLINE", "001": "ONLINE", "002": "OFFLINE", "003": "NEVER_SEEN"}
    assert all(v["host_kind"] == "SERVER" for v in hosts.values())
    assert hosts["001"]["last_seen_at"] == "2026-12-24T10:15:02Z" and hosts["000"]["last_seen_at"] is None
    assert hosts["003"]["ip_addresses"] == [] and hosts["001"]["ip_addresses"] == ["10.20.0.11"]
    # SCA → CIS checks; FIM checks; nothing asked of a never-connected agent
    cis = {(c.host_external_id, c.result) for c in ctx.checks if c.category == "CIS"}
    assert cis == {("000", "PASS"), ("001", "FAIL"), ("002", "FAIL")}
    assert {c.host_external_id for c in ctx.checks if c.category == "FIM"} == {"000", "001", "002"}
    assert not any(q.url.path.endswith("/003") for q in fake.requests)
    types_ = {o[0] for o in ctx.objects}
    assert types_ == {"wazuh.agent", "wazuh.sca_policy", "wazuh.alert_summary"}
    assert {o[1] for o in _objects(ctx, "wazuh.alert_summary")} == {
        "alerts", "fim", "auth_failed", "auth_success", "malware", "ids"}
    blob = json.dumps([e.payload for e in ctx.evidence] + [o[3] for o in ctx.objects])
    assert not any(s in blob for s in ALL_SECRETS) and "lastKeepAlive" not in blob


def test_wazuh_reauthenticates_once_when_the_token_expires(monkeypatch):
    fake = FakeWazuh()
    fake.expire_after = 3
    ctx = _wazuh_ctx(fake, monkeypatch)
    wazuh.Connector().sync(ctx)
    assert fake.logins == 2 and ctx.errors == []
    assert _ev(ctx)["wazuh.agent_inventory"].payload["count"] == 4


def test_wazuh_refreshes_the_token_before_its_900s_lifetime(monkeypatch):
    fake = FakeWazuh()
    clock = iter(range(0, 100_000, 500))      # each call is "500 s" after the last
    monkeypatch.setattr(wazuh, "CLOCK", lambda: next(clock))
    ctx = _wazuh_ctx(fake, monkeypatch)
    wazuh.Connector().sync(ctx)
    assert fake.logins > 2 and ctx.errors == []


def test_wazuh_bad_manager_password_is_auth_and_does_not_echo_it(monkeypatch):
    fake = FakeWazuh()
    fake.manager_password = "something-else"
    with pytest.raises(ConnectorError) as e:
        wazuh.Connector().test(_wazuh_ctx(fake, monkeypatch))
    assert e.value.kind == "AUTH" and e.value.http_status == 401
    assert WAZUH_CREDS["manager_password"] not in e.value.message


def test_wazuh_indexer_failure_is_auth_on_test_and_partial_on_sync(monkeypatch):
    fake = FakeWazuh()
    fake.indexer_password = "rotated"
    with pytest.raises(ConnectorError) as e:
        wazuh.Connector().test(_wazuh_ctx(fake, monkeypatch))
    assert e.value.kind == "AUTH" and "indexer" in e.value.message
    ctx = _wazuh_ctx(FakeWazuh(indexer_down=True), monkeypatch)
    wazuh.Connector().sync(ctx)
    assert [x.kind for x in ctx.errors] == ["NETWORK"] and "indexer" in ctx.errors[0].message
    keys = set(_ev(ctx))
    assert "wazuh.agent_inventory" in keys and "wazuh.sca_summary" in keys
    assert "wazuh.alert_summary" not in keys and "wazuh.auth_summary" not in keys


def test_wazuh_max_agents_is_partial_with_a_clear_message(monkeypatch):
    ctx = _wazuh_ctx(FakeWazuh(), monkeypatch, max_agents=2)
    wazuh.Connector().sync(ctx)
    assert _ev(ctx)["wazuh.agent_inventory"].payload["count"] == 2
    assert ctx.errors and "Maximum agents" in ctx.errors[0].message


def test_wazuh_end_to_end_through_the_api_and_resync_dedupes(app_client, transport):
    fake = transport(FakeWazuh())
    _tid, h = org(app_client)
    c = _create(app_client, h, wazuh_payload())
    t = app_client.post(f"/api/connectors/{c['id']}/test", headers=h).json()
    assert t["ok"] is True and t["details"]["agents_total"] == 4, t
    s1 = _sync(app_client, h, c["id"])
    assert s1["status"] == "SUCCEEDED", s1
    assert s1["evidence_created"] == 8 and s1["hosts_upserted"] == 4
    first = _counts(c["id"])
    assert first["evidence_sources"] == 8 and first["integration_hosts"] == 4 and first["checks"] == 6
    hosts = app_client.get(f"/api/connectors/{c['id']}/hosts", headers=h).json()
    assert {x["hostname"]: x["status"] for x in hosts}["db-01"] == "OFFLINE"
    assert {x["hostname"]: x["checks"] for x in hosts}["web-01"] == {"PASS": 1, "FAIL": 1}
    evid = {e["evidence_key"]: e for e in app_client.get(f"/api/connectors/{c['id']}/evidence",
                                                         headers=h).json()}
    assert evid["wazuh.agent_coverage"]["summary"]["active"] == 2
    assert {s["code"] for s in evid["wazuh.ids_summary"]["suggested_controls"]} == {"NI 3.a", "NI 5.a"}
    s2 = _sync(app_client, h, c["id"])
    assert s2["status"] == "SUCCEEDED" and s2["evidence_created"] == 0 and s2["evidence_updated"] == 0
    assert s2["objects_changed"] == 0
    assert _counts(c["id"]) == first
    assert fake.logins >= 3


# ═══ Zabbix ═════════════════════════════════════════════════════════════════════════════

def _zbx_ctx(fake, base=ZABBIX_URL, **config):
    return _ctx(fake, key="zabbix", base=base, config=config, credentials={"api_token": ZABBIX_TOKEN})


def test_zabbix_6_0_uses_the_auth_field_and_select_groups():
    fake = FakeZabbix("6.0.25")
    ctx = _zbx_ctx(fake)
    r = zabbix.Connector().test(ctx)
    assert r.ok and r.details == {"version": "6.0.25", "hosts": 6, "auth": "auth field"}
    zabbix.Connector().sync(_zbx_ctx(fake))
    for method, body, headers in fake.calls:
        assert "authorization" not in headers, method
        assert ("auth" in body) is (method != "apiinfo.version"), method
    host_get = next(b for m, b, _ in fake.calls if m == "host.get" and "countOutput" not in b["params"])
    assert "selectGroups" in host_get["params"] and "selectHostGroups" not in host_get["params"]


@pytest.mark.parametrize("version", ["7.0.6", "6.4.12"])
def test_zabbix_6_4_and_7_0_use_bearer(version):
    fake = FakeZabbix(version)
    ctx = _zbx_ctx(fake)
    zabbix.Connector().sync(ctx)
    for method, body, headers in fake.calls:
        assert "auth" not in body, method
        if method != "apiinfo.version":
            assert headers["authorization"] == f"Bearer {ZABBIX_TOKEN}"
    host_get = next(b for m, b, _ in fake.calls if m == "host.get")["params"]
    if version.startswith("7"):
        assert "selectHostGroups" in host_get and "selectGroups" not in host_get
    else:
        assert "selectGroups" in host_get
    assert _ev(ctx)["zabbix.host_inventory"].payload["count"] == 6


@pytest.mark.parametrize("version", ["5.4.12", "5.0.40", "4.0.1"])
def test_zabbix_older_than_6_0_is_refused(version):
    with pytest.raises(ConnectorError) as e:
        zabbix.Connector().test(_zbx_ctx(FakeZabbix(version)))
    assert e.value.kind == "CONFIG" and "6.0 LTS" in e.value.message


def test_zabbix_accepts_a_base_url_or_the_full_endpoint():
    assert zabbix.api_url("https://z.example/zabbix/") == "https://z.example/zabbix/api_jsonrpc.php"
    assert zabbix.api_url("https://z.example/api_jsonrpc.php") == "https://z.example/api_jsonrpc.php"
    fake = FakeZabbix("7.0.6")
    zabbix.Connector().test(_zbx_ctx(fake, base="https://zabbix.example.com/api_jsonrpc.php"))
    assert fake.calls


def test_zabbix_classifies_snmp_network_devices_availability_and_problems():
    for version in ("6.0.25", "7.0.6"):
        ctx = _zbx_ctx(FakeZabbix(version))
        zabbix.Connector().sync(ctx)
        hosts = {h.external_id: h.values for h in ctx.hosts}
        kinds = {k: (v["host_kind"], v["platform"], v["status"]) for k, v in hosts.items()}
        assert kinds["10084"] == ("SERVER", "Linux", "ONLINE")
        assert kinds["10101"] == ("NETWORK_DEVICE", "router", "ONLINE")     # SNMP + inventory
        assert kinds["10102"] == ("NETWORK_DEVICE", "firewall", "OFFLINE")  # SNMP + group name
        assert kinds["10103"][0] == "SERVER" and kinds["10103"][2] == "NEVER_SEEN"
        assert kinds["10104"] == ("NETWORK_DEVICE", "switch", "ONLINE")     # group keyword
        assert kinds["10105"][0] == "SERVER"
        ev = _ev(ctx)
        cov = ev["zabbix.monitoring_coverage"].payload
        assert cov["servers"]["total"] == 3 and cov["network_devices"]["total"] == 3
        assert cov["network_device_types"] == {"firewall": 1, "router": 1, "switch": 1}
        assert cov["availability_pct"] == 60.0              # 3 of 5 monitored hosts online
        assert {u["name"] for u in cov["unavailable"]} == {"edge-fw-01", "db-02.corp.example"}
        probs = ev["zabbix.active_problems_summary"].payload
        assert probs["active"] == 3 and probs["by_severity"]["high"] == 1
        assert probs["by_severity"]["warning"] == 1 and probs["by_severity"]["average"] == 1
        assert probs["triggers_monitored"] == 148 and probs["triggers_in_problem"] == 3
        assert probs["problems"][0]["hosts"] == ["edge-fw-01"]
        checks = {(c.host_external_id, c.check_key): c.result for c in ctx.checks}
        assert all(c.category == "MONITORING" for c in ctx.checks)
        assert checks[("10102", "zabbix.availability")] == "FAIL"
        assert checks[("10102", "zabbix.problems")] == "FAIL"
        assert checks[("10084", "zabbix.problems")] == "PASS"
        assert checks[("10105", "zabbix.availability")] == "NOT_APPLICABLE"
        devices = {o[1] for o in _objects(ctx, "zabbix.network_device")}
        assert devices == {"10101", "10102", "10104"}
        assert {o[1] for o in _objects(ctx, "zabbix.host")} == {"10084", "10103", "10105"}
        assert _objects(ctx, "zabbix.problems_summary")[0][3]["active"] == 3
        assert {e.key for e in ctx.evidence} == {"zabbix.host_inventory", "zabbix.monitoring_coverage",
                                                 "zabbix.active_problems_summary"}


def test_zabbix_custom_group_keywords():
    ctx = _zbx_ctx(FakeZabbix("7.0.6"), network_device_groups="perimeter")
    zabbix.Connector().sync(ctx)
    kinds = {h.external_id: h.values["host_kind"] for h in ctx.hosts}
    assert kinds["10104"] == "SERVER"           # SNMP + agent interfaces, no keyword match now
    assert kinds["10102"] == "NETWORK_DEVICE"   # SNMP-only, and "Perimeter" matches
    assert kinds["10101"] == "NETWORK_DEVICE"   # SNMP-only is enough on its own


def test_zabbix_bad_token_is_auth():
    fake = FakeZabbix("7.0.6", token="another-token")
    with pytest.raises(ConnectorError) as e:
        zabbix.Connector().test(_zbx_ctx(fake))
    assert e.value.kind == "AUTH" and ZABBIX_TOKEN not in e.value.message


def test_zabbix_end_to_end_through_the_api(app_client, transport):
    transport(FakeZabbix("6.0.25"))
    _tid, h = org(app_client)
    c = _create(app_client, h, zabbix_payload())
    assert app_client.post(f"/api/connectors/{c['id']}/test", headers=h).json()["ok"] is True
    s = _sync(app_client, h, c["id"])
    assert s["status"] == "SUCCEEDED" and s["hosts_upserted"] == 6 and s["evidence_created"] == 3
    hosts = app_client.get(f"/api/connectors/{c['id']}/hosts", headers=h).json()
    assert sorted(x["host_kind"] for x in hosts).count("NETWORK_DEVICE") == 3
    objs = app_client.get(f"/api/connectors/{c['id']}/objects", headers=h).json()
    assert objs["counts"] == {"zabbix.host": 3, "zabbix.network_device": 3,
                              "zabbix.problems_summary": 1}
    before = _counts(c["id"])
    assert _sync(app_client, h, c["id"])["evidence_updated"] == 0
    assert _counts(c["id"]) == before


# ═══ Nessus ═════════════════════════════════════════════════════════════════════════════

def _nessus_ctx(fake, **config):
    return _ctx(fake, key="nessus", base=NESSUS_URL, config=config, credentials=NESSUS_CREDS)


def test_nessus_test_uses_server_properties_and_flags_professional():
    fake = FakeNessus()
    r = nessus.Connector().test(_nessus_ctx(fake))
    assert r.ok and r.details == {"nessus_type": "Nessus Manager", "server_version": "10.7.1"}
    assert fake.requests[0].headers["x-apikeys"] == \
        f"accessKey={NESSUS_CREDS['access_key']}; secretKey={NESSUS_CREDS['secret_key']}"
    pro = nessus.Connector().test(_nessus_ctx(FakeNessus(nessus_type="Nessus Professional")))
    assert pro.ok and "not officially supported" in pro.message


def _seed_ctx_connector(key: str) -> None:
    """#70 ↔ #69: the direct-sync tests use the fixed context ids t-70 / c-70. Once #69 is
    installed, the sync files its findings in the register, whose vuln_scans row references
    the tenant and the connector, so both must exist (a real sync always has them)."""
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO tenants (id,name,slug,status,created_at) "
                          "VALUES ('t-70','BYO direct','byo-direct-70','active',now_iso()) "
                          "ON CONFLICT (id) DO NOTHING"))
        c.execute(sqltext("INSERT INTO connectors (id,tenant_id,connector_type,name,mode,status) "
                          "VALUES ('c-70','t-70',:k,:n,'EXTERNAL','ACTIVE') "
                          "ON CONFLICT (id) DO NOTHING"), {"k": key, "n": f"{key} direct"})


def test_nessus_sync_exports_polls_downloads_and_dedupes(no_sleep):
    fake = FakeNessus()
    _seed_ctx_connector("nessus")
    ctx = _nessus_ctx(fake)
    nessus.Connector().sync(ctx)
    assert ctx.errors == []
    paths = [q.url.path for q in fake.requests]
    assert "/scans/6" not in paths and "/scans/7" not in paths      # running / trashed skipped
    assert fake.exports == [{"params": {"history_id": "12"}, "body": {"format": "nessus"}}]
    assert fake.polls == 2 and paths[-1] == "/scans/5/export/4242/download"
    scans = _objects(ctx, "nessus.vuln_scan")
    assert [s[1] for s in scans] == ["hist-12-latest"]
    assert scans[0][3]["by_severity"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 1, "LOW": 1, "INFO": 1}
    assert scans[0][3]["scan_date"] == "2026-12-24T03:10:00Z" and scans[0][3]["hosts"] == 2
    vulns = _objects(ctx, "nessus.vulnerability")
    assert len(vulns) == 5 and len({v[1] for v in vulns}) == 5
    assert all(len(v[1]) == 64 and v[3]["fingerprint"] == v[1] for v in vulns)
    assert all("raw_excerpt" not in v[3] for v in vulns)
    ev = _ev(ctx)
    assert ev["nessus.vulnerability_summary"].summary["by_severity"]["CRITICAL"] == 1
    top = ev["nessus.vulnerability_summary"].payload["top_findings"]
    assert top[0]["rule_id"] == "156032" and top[0]["cve_ids"] == ["CVE-2021-44228", "CVE-2021-45046"]
    assert ev["nessus.scan_summary"].payload["scans"][0]["name"] == "Weekly internal"
    report = ev["nessus.scan_report"].payload
    assert len(report["findings"]) == 5 and report["scan"]["policy"] == "Advanced Network Scan"
    blob = json.dumps([e.payload for e in ctx.evidence] + [o[3] for o in ctx.objects])
    assert NESSUS_CREDS["access_key"] not in blob and NESSUS_CREDS["secret_key"] not in blob


def test_nessus_export_timeout_and_bad_keys(monkeypatch):
    class Slow(FakeNessus):
        def __call__(self, req):
            if req.url.path.endswith("/status"):
                self.requests.append(req)
                return httpx.Response(200, json={"status": "loading"})
            return super().__call__(req)

    ticks = iter(range(0, 10_000, 30))
    monkeypatch.setattr(nessus, "CLOCK", lambda: next(ticks))
    monkeypatch.setattr(nessus, "SLEEP", lambda s: None)
    ctx = _nessus_ctx(Slow(), export_poll_timeout_seconds=60)
    with pytest.raises(ConnectorError) as e:
        nessus.Connector().sync(ctx)
    assert [x.kind for x in ctx.errors] == ["TIMEOUT"]
    assert e.value.kind == "HTTP" and "none of the completed scans" in e.value.message
    bad = FakeNessus()
    bad.keys["secret_key"] = "rotated"
    with pytest.raises(ConnectorError) as e:
        nessus.Connector().test(_nessus_ctx(bad))
    assert e.value.kind == "AUTH" and NESSUS_CREDS["secret_key"] not in e.value.message


def test_nessus_xxe_export_is_rejected_and_never_parsed(no_sleep):
    ctx = _nessus_ctx(FakeNessus(export_xml=XXE_XML))
    with pytest.raises(ConnectorError):
        nessus.Connector().sync(ctx)
    assert [x.kind for x in ctx.errors] == ["PARSE"]
    assert "DTD" in ctx.errors[0].message
    assert not _objects(ctx, "nessus.vulnerability") and not ctx.evidence


def test_nessus_end_to_end_resync_does_not_duplicate(app_client, transport, no_sleep):
    fake = FakeNessus()
    transport(fake)
    _tid, h = org(app_client)
    c = _create(app_client, h, nessus_payload())
    t = app_client.post(f"/api/connectors/{c['id']}/test", headers=h).json()
    assert t["ok"] and t["details"]["nessus_type"] == "Nessus Manager"
    s1 = _sync(app_client, h, c["id"])
    assert s1["status"] == "SUCCEEDED" and s1["evidence_created"] == 3 and s1["objects_seen"] == 6
    first = _counts(c["id"])
    assert first["connector_objects"] == 6 and first["integration_hosts"] == 0
    fake.polls = 0
    s2 = _sync(app_client, h, c["id"])
    assert s2["status"] == "SUCCEEDED" and s2["objects_changed"] == 0 and s2["evidence_updated"] == 0
    assert _counts(c["id"]) == first
    objs = app_client.get(f"/api/connectors/{c['id']}/objects?type=nessus.vulnerability",
                          headers=h).json()
    assert len(objs["objects"]) == 5
    assert app_client.get(f"/api/connectors/{c['id']}", headers=h).json()["type_category"] == "BYO_TOOL"


# ═══ OpenVAS / GMP over a real TLS socket ═══════════════════════════════════════════════

def _gmp_ctx(server, *, verify_tls=True, ca_pem=None, password=None, host="localhost"):
    cfg = {"gmp_host": host, "gmp_port": server.port, "verify_tls": verify_tls}
    if ca_pem:
        cfg["ca_pem"] = ca_pem
    creds = dict(GVM_CREDS)
    if password is not None:
        creds["password"] = password
    return _ctx(None, key="openvas", base=None, config=cfg, credentials=creds)


def test_gmp_self_signed_without_ca_is_tls(gvmd):
    with pytest.raises(ConnectorError) as e:
        openvas.Connector().test(_gmp_ctx(gvmd))
    assert e.value.kind == "TLS" and "localhost" in e.value.message
    assert gvmd.commands == []                  # no credentials were sent


def test_gmp_custom_ca_verifies_and_authenticates(gvmd, tls_material):
    r = openvas.Connector().test(_gmp_ctx(gvmd, ca_pem=tls_material["ca_pem"]))
    assert r.ok and r.details == {"gmp_version": "22.5", "role": "Observer", "tasks": 2}
    assert gvmd.commands == ["get_version", "authenticate", "get_tasks"]


def test_gmp_ca_pem_also_verifies_the_ip_literal(gvmd, tls_material):
    r = openvas.Connector().test(_gmp_ctx(gvmd, ca_pem=tls_material["ca_pem"], host="127.0.0.1"))
    assert r.ok


def test_gmp_verification_can_be_turned_off(gvmd):
    r = openvas.Connector().test(_gmp_ctx(gvmd, verify_tls=False))
    assert r.ok and r.details["gmp_version"] == "22.5"


def test_gmp_bad_password_is_auth_and_not_echoed(gvmd, tls_material):
    with pytest.raises(ConnectorError) as e:
        openvas.Connector().test(_gmp_ctx(gvmd, ca_pem=tls_material["ca_pem"], password="nope-nope"))
    assert e.value.kind == "AUTH" and "nope-nope" not in e.value.message
    assert "get_tasks" not in gvmd.commands


def test_gmp_wrong_ca_is_tls(gvmd, tmp_path):
    other = make_tls_material(tmp_path)
    with pytest.raises(ConnectorError) as e:
        openvas.Connector().test(_gmp_ctx(gvmd, ca_pem=other["ca_pem"]))
    assert e.value.kind == "TLS"


def test_gmp_closed_port_is_network_and_bad_pem_is_tls():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(ConnectorError) as e:
        gmp.GmpClient("127.0.0.1", port, timeout=2).get_version()
    assert e.value.kind == "NETWORK"
    with pytest.raises(ConnectorError) as e:
        gmp.GmpClient("127.0.0.1", port, ca_pem="-----BEGIN CERTIFICATE-----\nnope\n")
    assert e.value.kind == "TLS"
    with pytest.raises(ConnectorError) as e:
        gmp.GmpClient("https://gvm.example.com", 9390)
    assert e.value.kind == "CONFIG"


def test_gmp_response_size_cap(gvmd, tls_material):
    c = gmp.GmpClient("localhost", gvmd.port, ca_pem=tls_material["ca_pem"], max_bytes=500)
    with c:
        c.get_version()
        c.authenticate(GVM_CREDS["username"], GVM_CREDS["password"])
        with pytest.raises(ConnectorError) as e:
            c.get_reports(report_id="5c1a9e3b-rep1-4d55-9f3e-0c1d2e3f4a5b")
    assert e.value.kind == "PARSE" and "larger" in e.value.message


def test_gmp_escapes_credentials_in_the_command(gvmd, tls_material):
    c = gmp.GmpClient("localhost", gvmd.port, ca_pem=tls_material["ca_pem"])
    with c, pytest.raises(ConnectorError) as e:
        c.authenticate("x</username><username>auditrail", "<&>")
    assert e.value.kind == "AUTH"


def test_openvas_sync_parses_and_dedupes(gvmd, tls_material):
    ctx = _gmp_ctx(gvmd, ca_pem=tls_material["ca_pem"])
    _seed_ctx_connector("openvas")
    openvas.Connector().sync(ctx)
    assert ctx.errors == []
    scans = _objects(ctx, "openvas.vuln_scan")
    assert [s[1] for s in scans] == ["5c1a9e3b-rep1-4d55-9f3e-0c1d2e3f4a5b"]
    rec = scans[0][3]
    assert rec["name"] == "DMZ weekly" and rec["target"] == "DMZ hosts"
    assert rec["scan_date"] == "2026-12-23T02:41:37Z" and rec["hosts"] == 2
    assert rec["by_severity"] == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 1, "LOW": 1, "INFO": 1}
    vulns = _objects(ctx, "openvas.vulnerability")
    assert len(vulns) == 4
    ev = _ev(ctx)
    assert ev["openvas.vulnerability_summary"].payload["top_findings"][0]["severity"] == "CRITICAL"
    assert ev["openvas.scan_summary"].payload["gmp_version"] == "22.5"
    assert len(ev["openvas.scan_report"].payload["findings"]) == 4
    assert gvmd.commands == ["get_version", "authenticate", "get_tasks", "get_reports"]


def test_openvas_xxe_report_is_rejected(tls_material):
    with FakeGvmd(tls_material, report=GVM_XXE_REPORT) as server:
        ctx = _gmp_ctx(server, ca_pem=tls_material["ca_pem"])
        with pytest.raises(ConnectorError) as e:
            openvas.Connector().sync(ctx)
    assert e.value.kind == "HTTP" and [x.kind for x in ctx.errors] == ["PARSE"]
    assert not ctx.evidence and not _objects(ctx, "openvas.vulnerability")


def test_openvas_end_to_end_through_the_api_and_resync_dedupes(app_client, gvmd, tls_material):
    _tid, h = org(app_client)
    c = _create(app_client, h, openvas_payload(gvmd, ca_pem=tls_material["ca_pem"]))
    assert c["base_url"] is None and c["config"]["gmp_port"] == gvmd.port
    t = app_client.post(f"/api/connectors/{c['id']}/test", headers=h).json()
    assert t["ok"] is True, t
    s1 = _sync(app_client, h, c["id"])
    assert s1["status"] == "SUCCEEDED" and s1["evidence_created"] == 3 and s1["objects_seen"] == 5
    first = _counts(c["id"])
    s2 = _sync(app_client, h, c["id"])
    assert s2["status"] == "SUCCEEDED" and s2["objects_changed"] == 0
    assert _counts(c["id"]) == first
    # self-signed without a CA, through the API: a TLS error row, nothing collected
    c2 = _create(app_client, h, openvas_payload(gvmd, name="GVM no CA"))
    t2 = app_client.post(f"/api/connectors/{c2['id']}/test", headers=h).json()
    assert t2["ok"] is False and t2["error_kind"] == "TLS"
    errs = app_client.get(f"/api/connectors/{c2['id']}/errors", headers=h).json()
    assert errs[0]["kind"] == "TLS"
    # skip verification, through the API
    c3 = _create(app_client, h, openvas_payload(gvmd, name="GVM unverified", verify_tls=False))
    assert c3["verify_tls"] is False
    assert app_client.post(f"/api/connectors/{c3['id']}/test", headers=h).json()["ok"] is True


# ═══ SSRF on every endpoint ══════════════════════════════════════════════════════════════

PUBLIC = "93.184.216.34"


@pytest.mark.parametrize("payload, needle", [
    (lambda: wazuh_payload() | {"base_url": "https://127.0.0.1:55000",
                                "config": {"indexer_url": f"https://{PUBLIC}:9200"}}, "127.0.0.1"),
    (lambda: wazuh_payload() | {"base_url": f"https://{PUBLIC}:55000",
                                "config": {"indexer_url": "https://10.0.0.9:9200"}}, "Indexer URL"),
    (lambda: wazuh_payload() | {"base_url": f"https://{PUBLIC}:55000",
                                "config": {"indexer_url": "http://169.254.169.254/"}}, "Indexer URL"),
    (lambda: zabbix_payload(base="http://169.254.169.254/zabbix"), "169.254.169.254"),
    (lambda: zabbix_payload(base="https://192.168.1.20/zabbix"), "192.168.1.20"),
    (lambda: nessus_payload() | {"base_url": "https://172.17.0.1:8834"}, "172.17.0.1"),
    (lambda: openvas_payload(None, host="127.0.0.1"), "GMP host"),
    (lambda: openvas_payload(None, host="10.1.2.3"), "GMP host"),
    (lambda: openvas_payload(None, host="localhost"), "GMP host"),
])
def test_ssrf_guard_refuses_private_targets_at_save(app_client, monkeypatch, payload, needle):
    _no_private(monkeypatch)
    _tid, h = org(app_client)
    r = app_client.post("/api/connectors", headers=h, json=payload())
    assert r.status_code == 400, r.text
    assert needle in r.json()["detail"] and "INTEGRATIONS_ALLOW_PRIVATE_TARGETS" in r.json()["detail"]


def test_ssrf_guard_also_runs_at_sync_time_for_secondary_endpoints(app_client, transport, monkeypatch,
                                                                    gvmd, tls_material):
    fake = transport(FakeWazuh())
    _tid, h = org(app_client)
    # saved while private targets were allowed (on-prem), then the server is locked down
    w = _create(app_client, h, wazuh_payload() | {"base_url": f"https://{PUBLIC}:55000",
                                                  "config": {"indexer_url": "https://10.0.0.9:9200"}})
    o = _create(app_client, h, openvas_payload(gvmd, ca_pem=tls_material["ca_pem"]))
    _no_private(monkeypatch)
    before = len(fake.requests)
    s = _sync(app_client, h, w["id"])
    assert s["status"] == "FAILED" and s["errors"][0]["kind"] == "CONFIG"
    assert "10.0.0.9" in s["errors"][0]["message"] and len(fake.requests) == before
    seen = gvmd.connections
    t = app_client.post(f"/api/connectors/{o['id']}/test", headers=h).json()
    assert t["ok"] is False and t["error_kind"] == "CONFIG"
    assert gvmd.connections == seen, "the socket must not be opened"


def test_gmp_client_pins_the_vetted_address(monkeypatch):
    c = gmp.GmpClient("gvm.example.com", 9390, allow_private=False,
                      resolver=lambda h: [PUBLIC])
    assert c._addresses == [PUBLIC]
    with pytest.raises(ConnectorError) as e:
        gmp.GmpClient("rebind.example.com", 9390, allow_private=False,
                      resolver=lambda h: [PUBLIC, "10.0.0.5"])
    assert e.value.kind == "CONFIG"
    with pytest.raises(ConnectorError) as e:
        gmp.GmpClient("169.254.169.254", 9390, allow_private=False)
    assert e.value.kind == "CONFIG"


def test_wazuh_indexer_client_shares_tls_options(monkeypatch):
    seen = {}
    real = IntegrationHttp.__init__

    def spy(self, base_url, **kw):
        seen.setdefault(base_url, kw)
        real(self, base_url, **kw)
    monkeypatch.setattr(IntegrationHttp, "__init__", spy)
    ctx = _ctx(FakeWazuh(), key="wazuh", base=WAZUH_MANAGER,
               config={"indexer_url": WAZUH_INDEXER, "verify_tls": False, "ca_pem": "PEM"},
               credentials=WAZUH_CREDS)
    wazuh._secondary_http(ctx, WAZUH_INDEXER).close()
    assert seen[WAZUH_INDEXER]["verify_tls"] is False and seen[WAZUH_INDEXER]["ca_pem"] == "PEM"
    assert seen[WAZUH_INDEXER]["mode"] == "EXTERNAL"


# ═══ failure isolation ══════════════════════════════════════════════════════════════════

def _snapshot_state(cid):
    return {
        "evidence": sorted((r["evidence_id"], r["file_id"]) for r in _q(
            "SELECT es.evidence_id, e.file_id FROM evidence_sources es JOIN evidence e "
            "ON e.id = es.evidence_id WHERE es.connector_id=:c", c=cid)),
        "hosts": sorted((r["external_id"], r["status"]) for r in _q(
            "SELECT external_id, status FROM integration_hosts WHERE connector_id=:c", c=cid)),
        "objects": sorted((r["object_type"], r["external_id"], r["content_sha256"]) for r in _q(
            "SELECT object_type, external_id, content_sha256 FROM connector_objects "
            "WHERE connector_id=:c AND gone_at IS NULL", c=cid)),
        "counts": _counts(cid),
    }


def test_a_failed_sync_deletes_nothing(app_client, transport, no_sleep, gvmd, tls_material):
    _tid, h = org(app_client)
    wz = FakeWazuh()
    nz = FakeNessus()
    zb = FakeZabbix("7.0.6")

    def route(req):
        host = req.url.host
        if host.startswith("wazuh"):
            return wz(req)
        if host.startswith("nessus"):
            return nz(req)
        return zb(req)
    transport(route)
    made = [_create(app_client, h, wazuh_payload()), _create(app_client, h, zabbix_payload()),
            _create(app_client, h, nessus_payload()),
            _create(app_client, h, openvas_payload(gvmd, ca_pem=tls_material["ca_pem"]))]
    states = {}
    for c in made:
        assert _sync(app_client, h, c["id"])["status"] == "SUCCEEDED"
        states[c["id"]] = _snapshot_state(c["id"])
    # now every upstream fails
    wz.manager_password = "changed"
    zb.token = "revoked"
    nz.keys["access_key"] = "revoked"
    gvmd.password = "changed"
    for c in made:
        s = _sync(app_client, h, c["id"])
        assert s["status"] == "FAILED" and s["errors"][0]["kind"] == "AUTH", s
        assert _snapshot_state(c["id"]) == states[c["id"]], c["connector_type"]
        conn = app_client.get(f"/api/connectors/{c['id']}", headers=h).json()
        assert conn["consecutive_failures"] == 1 and conn["last_success_at"]
        assert not any(sec in (conn["last_error"] or "") for sec in ALL_SECRETS)
    # and the API keeps serving
    assert app_client.get("/api/connectors", headers=h).status_code == 200


# ═══ secrets ════════════════════════════════════════════════════════════════════════════

def test_credentials_are_encrypted_at_rest_and_never_returned(app_client, transport, no_sleep,
                                                              gvmd, tls_material):
    from api.integrations import crypto, registry
    tid, h = org(app_client)
    wz, zb, nz = FakeWazuh(), FakeZabbix("6.0.25"), FakeNessus()

    def route(req):
        host = req.url.host
        return wz(req) if host.startswith("wazuh") else nz(req) if host.startswith("nessus") else zb(req)
    transport(route)
    bodies: list[str] = []

    def call(method, url, **kw):
        r = getattr(app_client, method)(url, headers=h, **kw)
        bodies.append(r.text)
        return r

    made = []
    for payload in (wazuh_payload(), zabbix_payload(), nessus_payload(),
                    openvas_payload(gvmd, ca_pem=tls_material["ca_pem"])):
        r = call("post", "/api/connectors", json=payload)
        assert r.status_code == 201, r.text
        made.append(r.json())
    for c in made:
        cid = c["id"]
        call("post", f"/api/connectors/{cid}/test")
        s = call("post", f"/api/connectors/{cid}/sync").json()
        # an edit with blank secrets keeps the stored ones
        fields = registry.get_type(c["connector_type"]).credential_fields
        r = call("patch", f"/api/connectors/{cid}", json={
            "name": c["name"] + " (edited)", "credentials": {f.name: "" for f in fields}})
        assert r.status_code == 200 and r.json()["credentials_set"] is True
        for url in [f"/api/connectors/{cid}", f"/api/connectors/{cid}/syncs",
                    f"/api/connectors/{cid}/syncs/{s['sync_id']}", f"/api/connectors/{cid}/errors",
                    f"/api/connectors/{cid}/objects", f"/api/connectors/{cid}/hosts",
                    f"/api/connectors/{cid}/evidence", f"/api/connectors/{cid}/syncs.csv"]:
            assert call("get", url).status_code == 200, url
        for eid in [r["evidence_id"] for r in _q(
                "SELECT evidence_id FROM evidence_sources WHERE connector_id=:c", c=cid)]:
            assert call("get", f"/api/evidence/{eid}/file").status_code == 200
            call("get", f"/api/connectors/evidence/{eid}/snapshots")
        row = _q("SELECT * FROM connectors WHERE id=:c", c=cid)[0]
        stored = json.dumps({k: v for k, v in row.items()}, default=str)
        assert row["credentials_ciphertext"] and row["credentials_key_id"]
        assert not any(sec in stored for sec in ALL_SECRETS), c["connector_type"]
        plain = crypto.decrypt(tid, cid, row["credentials_ciphertext"], row["credentials_key_id"])
        assert set(plain) == {f.name for f in fields}
    for url in ("/api/connectors", "/api/connectors/types", "/api/evidence"):
        call("get", url)
    # a failing sync (bad Wazuh indexer) must not leak either
    wz.indexer_password = "rotated"
    call("post", f"/api/connectors/{made[0]['id']}/sync")
    call("get", f"/api/connectors/{made[0]['id']}/errors")
    assert len(bodies) > 50
    for body in bodies:
        for sec in ALL_SECRETS:
            assert sec not in body
        assert "credentials_ciphertext" not in body
    for tbl, col in (("connector_sync_errors", "message"), ("connector_syncs", "summary")):
        for r in _q(f"SELECT {col} AS v FROM {tbl} WHERE tenant_id=:t", t=tid):
            assert not any(sec in (r["v"] or "") for sec in ALL_SECRETS)
    for r in _q("SELECT detail FROM activity_log WHERE tenant_id=:t", t=tid):
        assert not any(sec in json.dumps(r["detail"], default=str) for sec in ALL_SECRETS)
    for r in _q("SELECT payload FROM connector_objects WHERE tenant_id=:t", t=tid):
        assert not any(sec in json.dumps(r["payload"]) for sec in ALL_SECRETS)


# ═══ tenant isolation and RBAC ══════════════════════════════════════════════════════════

def test_tenant_isolation_across_two_orgs(app_client, transport):
    transport(FakeWazuh())
    tid_a, a = org(app_client)
    tid_b, b = org(app_client)
    c = _create(app_client, a, wazuh_payload())
    _sync(app_client, a, c["id"])
    # the same name in another org is fine — names are per tenant
    _create(app_client, b, wazuh_payload())
    cid = c["id"]
    for method, url in [("get", f"/api/connectors/{cid}"), ("patch", f"/api/connectors/{cid}"),
                        ("post", f"/api/connectors/{cid}/test"), ("post", f"/api/connectors/{cid}/sync"),
                        ("delete", f"/api/connectors/{cid}"), ("get", f"/api/connectors/{cid}/hosts"),
                        ("get", f"/api/connectors/{cid}/objects"),
                        ("get", f"/api/connectors/{cid}/evidence"),
                        ("get", f"/api/connectors/{cid}/syncs")]:
        kw = {"json": {"name": "stolen"}} if method == "patch" else {}
        assert getattr(app_client, method)(url, headers=b, **kw).status_code == 404, url
    assert {x["id"] for x in app_client.get("/api/connectors", headers=b).json()}.isdisjoint({cid})
    from api.core.database import engine
    with engine.connect() as conn:
        for tbl in ("connectors", "integration_hosts", "host_check_results", "connector_objects",
                    "evidence_sources", "connector_syncs"):
            conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, false)"), {"t": tid_b})
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl} WHERE tenant_id=:a"),
                                {"a": tid_a}).scalar() == 0, tbl
            conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, false)"), {"t": tid_a})
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl}")).scalar() > 0, tbl
        conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', '', false)"))
        conn.rollback()


def test_rbac_connectors_writes_are_admin_only(app_client, transport):
    transport(FakeZabbix("7.0.6"))
    tid, owner = org(app_client)
    c = _create(app_client, owner, zabbix_payload())
    _sync(app_client, owner, c["id"])
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    cid = c["id"]
    for hd in (owner, admin, editor, viewer):
        for url in ("/api/connectors", f"/api/connectors/{cid}", f"/api/connectors/{cid}/hosts",
                    f"/api/connectors/{cid}/objects", f"/api/connectors/{cid}/syncs"):
            assert app_client.get(url, headers=hd).status_code == 200, url
    for hd in (editor, viewer):
        for payload in (wazuh_payload("W2"), zabbix_payload("Z2"), nessus_payload("N2"),
                        openvas_payload(None, name="O2")):
            assert app_client.post("/api/connectors", headers=hd, json=payload).status_code == 403
        assert app_client.patch(f"/api/connectors/{cid}", headers=hd,
                                json={"name": "x"}).status_code == 403
        assert app_client.post(f"/api/connectors/{cid}/test", headers=hd).status_code == 403
        assert app_client.post(f"/api/connectors/{cid}/sync", headers=hd).status_code == 403
        assert app_client.delete(f"/api/connectors/{cid}", headers=hd).status_code == 403
    assert app_client.post(f"/api/connectors/{cid}/test", headers=admin).json()["ok"] is True
    assert app_client.post("/api/connectors", headers=admin, json=nessus_payload("N3")).status_code == 201
    assert app_client.delete(f"/api/connectors/{cid}", headers=admin).status_code == 200


# ═══ validation ═════════════════════════════════════════════════════════════════════════

def test_create_validates_required_fields(app_client):
    _tid, h = org(app_client)
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "wazuh", "name": "W", "base_url": WAZUH_MANAGER,
        "credentials": {"manager_username": "u", "manager_password": "p"}})
    assert r.status_code == 400 and "Indexer URL is required" in r.json()["detail"]
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "openvas", "name": "O", "config": {"gmp_host": "https://gvm.example.com"},
        "credentials": dict(GVM_CREDS)})
    assert r.status_code == 400 and "without a scheme" in r.json()["detail"]
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "openvas", "name": "O", "config": {"gmp_host": "gvm.example.com",
                                                              "gmp_port": 70000},
        "credentials": dict(GVM_CREDS)})
    assert r.status_code == 400 and "65535" in r.json()["detail"]
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "nessus", "name": "N", "credentials": dict(NESSUS_CREDS)})
    assert r.status_code == 400 and "Base URL is required" in r.json()["detail"]
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "zabbix", "name": "Z", "base_url": ZABBIX_URL, "credentials": {}})
    assert r.status_code == 400 and "API token is required" in r.json()["detail"]
    ok = _create(app_client, h, {"connector_type": "openvas", "name": "O ok",
                                 "config": {"gmp_host": "gvm.example.com"},
                                 "credentials": dict(GVM_CREDS)})
    assert ok["config"]["gmp_port"] == 9390 and ok["config"]["max_reports"] == 20
