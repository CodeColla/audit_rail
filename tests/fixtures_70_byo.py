"""Recorded-shape fake upstreams for the #70 BYO connectors: Wazuh 4.x (manager + indexer),
Zabbix 6.0 / 7.0 JSON-RPC, Nessus REST, and a real TLS socket server speaking GMP.

Shared by tests/test_70_byo_connectors.py and the browser smoke script, so both drive the
connectors against the same data. No network beyond 127.0.0.1.
"""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import json
import re
import socket
import ssl
import tempfile
import threading
from pathlib import Path

import httpx

# ── Wazuh ───────────────────────────────────────────────────────────────────────────────

WAZUH_MANAGER = "https://wazuh.example.com:55000"
WAZUH_INDEXER = "https://wazuh-indexer.example.com:9200"
WAZUH_CREDS = {"manager_username": "auditrail-ro", "manager_password": "Wz-manager-Secret-0001",
               "indexer_username": "auditrail-idx", "indexer_password": "Wz-indexer-Secret-0002"}

WAZUH_AGENTS = [
    {"id": "000", "name": "wazuh-manager", "ip": "127.0.0.1", "status": "active",
     "os": {"name": "Ubuntu", "version": "22.04.4 LTS", "platform": "ubuntu"},
     "version": "Wazuh v4.7.3", "lastKeepAlive": "9999-12-31T23:59:59+00:00",
     "node_name": "node01"},
    {"id": "001", "name": "web-01", "ip": "10.20.0.11", "status": "active",
     "os": {"name": "Ubuntu", "version": "22.04.4 LTS", "platform": "ubuntu"},
     "version": "Wazuh v4.7.3", "lastKeepAlive": "2026-12-24T10:15:02+00:00",
     "node_name": "node01", "group": ["default", "web"]},
    {"id": "002", "name": "db-01", "ip": "10.20.0.12", "status": "disconnected",
     "os": {"name": "Red Hat Enterprise Linux", "version": "9.3", "platform": "rhel"},
     "version": "Wazuh v4.7.2", "lastKeepAlive": "2026-12-20T08:00:00+00:00",
     "node_name": "node01", "group": ["default", "db"]},
    {"id": "003", "name": "build-03", "ip": "any", "status": "never_connected",
     "version": None, "node_name": "unknown", "group": ["default"]},
]
WAZUH_SCA = {
    "000": [{"policy_id": "cis_ubuntu22-04", "name": "CIS Ubuntu Linux 22.04 LTS Benchmark v1.0.0",
             "pass": 141, "fail": 31, "invalid": 4, "total_checks": 176, "score": 82,
             "end_scan": "2026-12-24T09:00:11+00:00"}],
    "001": [{"policy_id": "cis_ubuntu22-04", "name": "CIS Ubuntu Linux 22.04 LTS Benchmark v1.0.0",
             "pass": 108, "fail": 61, "invalid": 7, "total_checks": 176, "score": 64,
             "end_scan": "2026-12-24T09:02:40+00:00"}],
    "002": [{"policy_id": "cis_rhel9", "name": "CIS Red Hat Enterprise Linux 9 Benchmark v1.0.0",
             "pass": 120, "fail": 72, "invalid": 2, "total_checks": 194, "score": 62,
             "end_scan": "2026-12-19T22:10:00+00:00"}],
}
WAZUH_FIM_TOTAL = {"000": 5412, "001": 3120, "002": 2875}


def _alert_aggs(scale: int) -> dict:
    def top(*pairs):
        return {"buckets": [{"key": k, "doc_count": v * scale} for k, v in pairs]}
    return {
        "hits": {"total": {"value": 412 * scale, "relation": "eq"}, "max_score": None, "hits": []},
        "aggregations": {
            "severity": {"buckets": {
                "low": {"to": 4.0, "doc_count": 280 * scale},
                "medium": {"from": 4.0, "to": 8.0, "doc_count": 101 * scale},
                "high": {"from": 8.0, "to": 12.0, "doc_count": 27 * scale},
                "critical": {"from": 12.0, "doc_count": 4 * scale}}},
            "categories": {"buckets": {
                "fim": {"doc_count": 38 * scale, "top_agents": top(("web-01", 30), ("db-01", 8)),
                        "top_rules": top(("Integrity checksum changed.", 33))},
                "auth_failed": {"doc_count": 57 * scale,
                                "top_agents": top(("web-01", 50), ("wazuh-manager", 7)),
                                "top_rules": top(("sshd: authentication failed.", 49))},
                "auth_success": {"doc_count": 140 * scale, "top_agents": top(("web-01", 120)),
                                 "top_rules": top(("sshd: authentication success.", 140))},
                "malware": {"doc_count": 2 * scale, "top_agents": top(("db-01", 2)),
                            "top_rules": top(("Host-based anomaly detection event (rootcheck).", 2))},
                "ids": {"doc_count": 19 * scale, "top_agents": top(("wazuh-manager", 19)),
                        "top_rules": top(("Suricata: Alert - ET SCAN Nmap Scripting Engine", 12))},
            }},
            "top_agents": top(("web-01", 260), ("wazuh-manager", 100), ("db-01", 52)),
        },
    }


class FakeWazuh:
    """Manager + indexer. `expire_after` invalidates the current JWT after that many
    authenticated manager calls (once), as the 900 s TTL would."""

    def __init__(self, *, page_limit: int | None = None, indexer_down: bool = False):
        self.manager_password = WAZUH_CREDS["manager_password"]
        self.indexer_password = WAZUH_CREDS["indexer_password"]
        self.token: str | None = None
        self.logins = 0
        self.authed_calls = 0
        self.expire_after: int | None = None
        self.page_limit = page_limit
        self.indexer_down = indexer_down
        self.requests: list[httpx.Request] = []
        self.searches: list[dict] = []

    @staticmethod
    def _basic(req, user, pw) -> bool:
        want = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
        return req.headers.get("authorization") == want

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if req.url.host == "wazuh-indexer.example.com":
            return self._indexer(req)
        if req.url.host != "wazuh.example.com":
            return httpx.Response(404)
        path, q = req.url.path, dict(req.url.params)
        if path == "/security/user/authenticate" and req.method == "POST":
            if not self._basic(req, WAZUH_CREDS["manager_username"], self.manager_password):
                return httpx.Response(401, json={"title": "Unauthorized", "detail": "Invalid credentials"})
            self.logins += 1
            self.token = f"eyJhbGciOiJFUzUxMiJ9.fixture-{self.logins}"
            return httpx.Response(200, json={"data": {"token": self.token}, "error": 0})
        if not self.token or req.headers.get("authorization") != f"Bearer {self.token}":
            return httpx.Response(401, json={"title": "Unauthorized", "detail": "Invalid token"})
        self.authed_calls += 1
        if self.expire_after is not None and self.authed_calls > self.expire_after:
            self.expire_after = None
            self.token = None                          # the JWT just expired
            return httpx.Response(401, json={"title": "Unauthorized", "detail": "Token expired"})
        if path == "/":
            return httpx.Response(200, json={"data": {"title": "Wazuh API REST",
                                                      "api_version": "4.7.3",
                                                      "hostname": "wazuh-manager"}, "error": 0})
        if path == "/agents/summary/status":
            return httpx.Response(200, json={"data": {
                "connection": {"active": 2, "disconnected": 1, "never_connected": 1,
                               "pending": 0, "total": 4},
                "configuration": {"synced": 3, "not_synced": 1, "total": 4}}, "error": 0})
        if path == "/agents":
            offset, limit = int(q.get("offset", 0)), int(q.get("limit", 500))
            if self.page_limit:
                limit = min(limit, self.page_limit)
            items = WAZUH_AGENTS[offset:offset + limit]
            return _wz(items, len(WAZUH_AGENTS))
        m = re.fullmatch(r"/sca/(\d+)", path)
        if m:
            items = WAZUH_SCA.get(m.group(1), [])
            return _wz(items[int(q.get("offset", 0)):], len(items))
        m = re.fullmatch(r"/syscheck/(\d+)", path)
        if m:
            total = WAZUH_FIM_TOTAL.get(m.group(1), 0)
            items = [{"file": "/etc/ssh/sshd_config", "date": "2026-12-23T17:45:10Z"}] if total else []
            return _wz(items, total)
        return httpx.Response(404, json={"title": "Not Found"})

    def _indexer(self, req: httpx.Request) -> httpx.Response:
        if self.indexer_down:
            raise httpx.ConnectError("connection refused", request=req)
        if not self._basic(req, WAZUH_CREDS["indexer_username"], self.indexer_password):
            return httpx.Response(401, json={"error": {"type": "security_exception"}, "status": 401})
        if not req.url.path.endswith("/_search") or "wazuh-alerts-" not in req.url.path:
            return httpx.Response(404, json={"error": "index_not_found_exception"})
        body = json.loads(req.content or b"{}")
        self.searches.append(body)
        assert body.get("size") == 0, "the indexer must only ever be asked for aggregations"
        rng = json.dumps(body.get("query"))
        scale = 7 if "now-7d" in rng else 1
        if "aggs" not in body:
            return httpx.Response(200, json={"hits": {"total": {"value": 412 * scale}}})
        return httpx.Response(200, json=_alert_aggs(scale))


def _wz(items, total):
    return httpx.Response(200, json={"data": {"affected_items": items,
                                              "total_affected_items": total,
                                              "total_failed_items": 0, "failed_items": []},
                                     "message": "ok", "error": 0})


# ── Zabbix ──────────────────────────────────────────────────────────────────────────────

ZABBIX_URL = "https://zabbix.example.com/zabbix"
ZABBIX_TOKEN = "f3c0e5a2b9d84a7c1e6f0b2d4a8c9e1f3b5d7a9c0e2f4a6b8c0d2e4f6a8b0c2d"

ZABBIX_HOSTS = [
    {"hostid": "10084", "host": "Zabbix server", "name": "Zabbix server", "status": "0",
     "maintenance_status": "0",
     "interfaces": [{"interfaceid": "1", "ip": "127.0.0.1", "dns": "", "type": "1", "main": "1",
                     "available": "1", "useip": "1"}],
     "inventory": {"type": "", "type_full": "", "os": "Linux 5.15", "os_short": "Linux",
                   "vendor": "", "model": "", "hardware": ""},
     "_groups": ["Zabbix servers"]},
    {"hostid": "10101", "host": "core-rtr-01", "name": "core-rtr-01", "status": "0",
     "maintenance_status": "0",
     "interfaces": [{"interfaceid": "2", "ip": "10.0.0.1", "dns": "", "type": "2", "main": "1",
                     "available": "1", "useip": "1"}],
     "inventory": {"type": "Router", "type_full": "Cisco ISR 4331", "os": "IOS XE 17.6",
                   "os_short": "IOS XE", "vendor": "Cisco", "model": "ISR4331", "hardware": ""},
     "_groups": ["Network devices"]},
    {"hostid": "10102", "host": "edge-fw-01", "name": "edge-fw-01", "status": "0",
     "maintenance_status": "0",
     "interfaces": [{"interfaceid": "3", "ip": "10.0.0.2", "dns": "", "type": "2", "main": "1",
                     "available": "2", "useip": "1"}],
     "inventory": [], "_groups": ["Firewalls", "Perimeter"]},
    {"hostid": "10103", "host": "db-02", "name": "db-02.corp.example", "status": "0",
     "maintenance_status": "0",
     "interfaces": [{"interfaceid": "4", "ip": "10.20.0.22", "dns": "", "type": "1", "main": "1",
                     "available": "0", "useip": "1"}],
     "inventory": {"type": "", "os": "Red Hat Enterprise Linux 9", "os_short": "RHEL"},
     "_groups": ["Linux servers"]},
    {"hostid": "10104", "host": "sw-access-3", "name": "sw-access-3", "status": "0",
     "maintenance_status": "0",
     "interfaces": [{"interfaceid": "5", "ip": "10.0.3.3", "dns": "", "type": "2", "main": "1",
                     "available": "1", "useip": "1"},
                    {"interfaceid": "6", "ip": "10.0.3.3", "dns": "", "type": "1", "main": "1",
                     "available": "1", "useip": "1"}],
     "inventory": {"type": ""}, "_groups": ["Access switches"]},
    {"hostid": "10105", "host": "legacy-app", "name": "legacy-app", "status": "1",
     "maintenance_status": "0",
     "interfaces": [{"interfaceid": "7", "ip": "10.20.0.40", "dns": "", "type": "1",
                     "main": "1", "available": "0", "useip": "1"}],
     "inventory": [], "_groups": ["Linux servers"]},
]
ZABBIX_PROBLEMS = [
    {"eventid": "9001", "objectid": "20001", "name": "edge-fw-01: Unavailable by ICMP ping",
     "severity": "4", "acknowledged": "0", "clock": "1798106000"},
    {"eventid": "9002", "objectid": "20002", "name": "Zabbix server: High CPU utilization",
     "severity": "2", "acknowledged": "1", "clock": "1798107000"},
    {"eventid": "9003", "objectid": "20003", "name": "db-02: Zabbix agent is not available",
     "severity": "3", "acknowledged": "0", "clock": "1798108000"},
]
ZABBIX_TRIGGER_HOSTS = {"20001": ["10102"], "20002": ["10084"], "20003": ["10103"]}


class FakeZabbix:
    def __init__(self, version: str = "7.0.6", *, token: str = ZABBIX_TOKEN):
        self.version, self.token = version, token
        self.calls: list[tuple[str, dict, dict]] = []

    @property
    def _v(self) -> tuple[int, int]:
        a, b = self.version.split(".")[:2]
        return int(a), int(b)

    def __call__(self, req: httpx.Request) -> httpx.Response:
        if not req.url.path.endswith("/api_jsonrpc.php") or req.method != "POST":
            return httpx.Response(404, text="Not Found")
        body = json.loads(req.content)
        method, params, rid = body["method"], body.get("params"), body.get("id")
        self.calls.append((method, body, dict(req.headers)))

        def err(message, data, code=-32602):
            return httpx.Response(200, json={"jsonrpc": "2.0", "error": {
                "code": code, "message": message, "data": data}, "id": rid})

        def ok(result):
            return httpx.Response(200, json={"jsonrpc": "2.0", "result": result, "id": rid})

        if method == "apiinfo.version":
            if "auth" in body or req.headers.get("authorization"):
                return err("Invalid params.", 'The "apiinfo.version" method must be called '
                                              'without the "auth" parameter.')
            return ok(self.version)
        # authentication, per version
        if self._v >= (6, 4):
            if req.headers.get("authorization") != f"Bearer {self.token}":
                return err("Invalid params.", "Not authorised.")
            if "auth" in body:
                return err("Invalid params.", 'Unexpected parameter "auth".')
        else:
            if body.get("auth") != self.token:
                return err("Invalid params.", "Not authorised.")
        if method == "host.get":
            if params.get("countOutput"):
                return ok(str(len(ZABBIX_HOSTS)))
            if self._v >= (7, 0) and "selectGroups" in params:
                return err("Invalid params.", 'Invalid parameter "/": unexpected parameter "selectGroups".')
            if self._v < (6, 2) and "selectHostGroups" in params:
                return err("Invalid params.", 'Invalid parameter "/": unexpected parameter "selectHostGroups".')
            key = "hostgroups" if "selectHostGroups" in params else "groups"
            out = []
            for h in ZABBIX_HOSTS:
                row = {k: v for k, v in h.items() if k != "_groups"}
                row[key] = [{"groupid": str(i + 1), "name": g} for i, g in enumerate(h["_groups"])]
                out.append(row)
            return ok(out)
        if method == "problem.get":
            assert params.get("suppressed") is False and params.get("recent") is False
            return ok(ZABBIX_PROBLEMS)
        if method == "trigger.get":
            if params.get("countOutput"):
                return ok("3" if params.get("filter") else "148")
            return ok([{"triggerid": t, "hosts": [{"hostid": h} for h in hs]}
                       for t, hs in ZABBIX_TRIGGER_HOSTS.items() if t in params["triggerids"]])
        return err("Method not found.", f"Incorrect method \"{method}\".", -32601)


# ── Nessus ──────────────────────────────────────────────────────────────────────────────

NESSUS_URL = "https://nessus.example.com:8834"
NESSUS_CREDS = {"access_key": "a1" * 32, "secret_key": "5e" * 32}

NESSUS_XML = b"""<?xml version="1.0" ?>
<NessusClientData_v2>
<Policy><policyName>Advanced Network Scan</policyName></Policy>
<Report name="Weekly internal" xmlns:cm="http://www.nessus.org/cm">
<ReportHost name="10.20.0.11"><HostProperties>
<tag name="HOST_END">Thu Dec 24 03:10:00 2026</tag>
<tag name="host-ip">10.20.0.11</tag>
<tag name="host-fqdn">web-01.corp.example</tag>
<tag name="operating-system">Linux Kernel 5.15 on Ubuntu 22.04</tag>
</HostProperties>
<ReportItem port="0" svc_name="general" protocol="tcp" severity="0" pluginID="19506" pluginName="Nessus Scan Information" pluginFamily="Settings">
<description>This plugin displays information about the Nessus scan.</description>
<risk_factor>None</risk_factor><plugin_output>Nessus version : 10.7.1</plugin_output>
</ReportItem>
<ReportItem port="8080" svc_name="http" protocol="tcp" severity="4" pluginID="156032" pluginName="Apache Log4Shell RCE detection via callback correlation (Direct Check HTTP)" pluginFamily="Web Servers">
<cve>CVE-2021-44228</cve><cve>CVE-2021-45046</cve>
<cvss3_base_score>10.0</cvss3_base_score><cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H</cvss3_vector>
<cvss_base_score>10.0</cvss_base_score><cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:C/I:C/A:C</cvss_vector>
<description>The remote web server is affected by a remote code execution vulnerability in Apache Log4j.</description>
<solution>Upgrade to Apache Log4j version 2.17.1 or later.</solution>
<risk_factor>Critical</risk_factor>
<plugin_output>&lt;html&gt; callback received from 10.20.0.11 &lt;/html&gt;</plugin_output>
</ReportItem>
<ReportItem port="8080" svc_name="http" protocol="tcp" severity="4" pluginID="156032" pluginName="Apache Log4Shell RCE detection via callback correlation (Direct Check HTTP)" pluginFamily="Web Servers">
<cve>CVE-2021-44228</cve>
<cvss3_base_score>10.0</cvss3_base_score>
<risk_factor>Critical</risk_factor>
</ReportItem>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="2" pluginID="51192" pluginName="SSL Certificate Cannot Be Trusted" pluginFamily="General">
<cvss3_base_score>6.5</cvss3_base_score><cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N</cvss3_vector>
<description>The server's X.509 certificate cannot be trusted.</description>
<solution>Purchase or generate a proper SSL certificate for this service.</solution>
<plugin_output><![CDATA[<!DOCTYPE html> quoted inside plugin output is fine]]></plugin_output>
</ReportItem>
</ReportHost>
<ReportHost name="10.20.0.12"><HostProperties>
<tag name="host-ip">10.20.0.12</tag>
</HostProperties>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="42873" pluginName="SSL Medium Strength Cipher Suites Supported (SWEET32)" pluginFamily="General">
<cve>CVE-2016-2183</cve>
<cvss3_base_score>7.5</cvss3_base_score><cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N</cvss3_vector>
<solution>Reconfigure the affected application to avoid medium strength ciphers.</solution>
</ReportItem>
<ReportItem port="22" svc_name="ssh" protocol="tcp" pluginID="70658" pluginName="SSH Server CBC Mode Ciphers Enabled" pluginFamily="Misc.">
<risk_factor>Low</risk_factor><cvss_base_score>2.6</cvss_base_score>
</ReportItem>
</ReportHost>
</Report>
</NessusClientData_v2>
"""

XXE_XML = b"""<?xml version="1.0"?>
<!DOCTYPE NessusClientData_v2 [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<NessusClientData_v2><Report name="x"><ReportHost name="10.0.0.1">
<ReportItem port="0" protocol="tcp" severity="4" pluginID="1" pluginName="&xxe;"/>
</ReportHost></Report></NessusClientData_v2>
"""

BILLION_LAUGHS = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
<!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">]>
<report id="x"><results><result><nvt oid="1"/><name>&lol3;</name></result></results></report>
"""


class FakeNessus:
    def __init__(self, *, export_xml: bytes = NESSUS_XML, nessus_type: str = "Nessus Manager"):
        self.export_xml = export_xml
        self.nessus_type = nessus_type
        self.keys = dict(NESSUS_CREDS)
        self.requests: list[httpx.Request] = []
        self.polls = 0
        self.exports: list[dict] = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        want = f"accessKey={self.keys['access_key']}; secretKey={self.keys['secret_key']}"
        if req.headers.get("x-apikeys") != want:
            return httpx.Response(401, json={"error": "Invalid Credentials"})
        path = req.url.path
        if path == "/server/properties":
            return httpx.Response(200, json={"nessus_type": self.nessus_type,
                                             "server_version": "10.7.1",
                                             "license": {"type": "manager"}})
        if path == "/scans":
            return httpx.Response(200, json={
                "folders": [{"id": 2, "type": "custom", "name": "My Scans"},
                            {"id": 3, "type": "trash", "name": "Trash"}],
                "scans": [
                    {"id": 5, "uuid": "template-ignored", "name": "Weekly internal",
                     "status": "completed", "folder_id": 2, "last_modification_date": 1798081800},
                    {"id": 6, "name": "Running now", "status": "running", "folder_id": 2,
                     "last_modification_date": 1798086000},
                    {"id": 7, "name": "Deleted scan", "status": "completed", "folder_id": 3,
                     "last_modification_date": 1798076000},
                ], "timestamp": 1798086100})
        if path == "/scans/5":
            return httpx.Response(200, json={
                "info": {"name": "Weekly internal", "uuid": "a7b1c2d3-0000-4e5f-8a9b-scan5",
                         "targets": "10.20.0.0/24", "hostcount": 2, "policy": "Advanced Network Scan",
                         "scan_start": 1798079400, "scan_end": 1798081800, "status": "completed"},
                "history": [
                    {"history_id": 11, "uuid": "hist-11-old", "status": "completed",
                     "last_modification_date": 1797476000},
                    {"history_id": 12, "uuid": "hist-12-latest", "status": "completed",
                     "last_modification_date": 1798081800},
                    {"history_id": 13, "uuid": "hist-13-aborted", "status": "aborted",
                     "last_modification_date": 1798085000}]})
        if path == "/scans/5/export" and req.method == "POST":
            self.exports.append({"params": dict(req.url.params), "body": json.loads(req.content)})
            return httpx.Response(200, json={"file": 4242, "token": "dl-token"})
        if path == "/scans/5/export/4242/status":
            self.polls += 1
            return httpx.Response(200, json={"status": "loading" if self.polls == 1 else "ready"})
        if path == "/scans/5/export/4242/download":
            return httpx.Response(200, content=self.export_xml,
                                  headers={"content-type": "application/octet-stream"})
        return httpx.Response(404, json={"error": "The requested file was not found."})


# ── GMP (OpenVAS / GVM) over a real TLS socket ──────────────────────────────────────────

GVM_CREDS = {"username": "auditrail", "password": "Gvm-Observer-Secret-0003"}

GVM_REPORT = """<get_reports_response status="200" status_text="OK">
<report id="5c1a9e3b-rep1-4d55-9f3e-0c1d2e3f4a5b" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5" extension="xml" content_type="text/xml">
<owner><name>admin</name></owner><name>2026-12-23T02:00:05Z</name>
<task id="c0ffee00-task-4a1b-8c2d-000000000001"><name>DMZ weekly</name></task>
<report id="5c1a9e3b-rep1-4d55-9f3e-0c1d2e3f4a5b">
<scan_run_status>Done</scan_run_status>
<hosts><count>2</count></hosts>
<scan_start>2026-12-23T02:00:05Z</scan_start>
<results start="1" max="-1">
<result id="r-1"><name>OpenSSH &lt; 9.6 Terrapin prefix truncation (CVE-2023-48795)</name>
<host>203.0.113.10<asset asset_id="a-1"/><hostname>bastion.dmz.example</hostname></host>
<port>22/tcp</port>
<nvt oid="1.3.6.1.4.1.25623.1.0.151346"><type>nvt</type><name>OpenSSH Terrapin</name><family>General</family>
<cvss_base>5.9</cvss_base>
<severities score="5.9"><severity type="cvss_base_v3"><score>5.9</score><value>CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N</value></severity></severities>
<tags>cvss_base_vector=CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N|summary=The remote SSH server is vulnerable to a prefix truncation attack.|solution_type=VendorFix</tags>
<solution type="VendorFix">Update OpenSSH to version 9.6 or later.</solution>
<refs><ref type="cve" id="CVE-2023-48795"/><ref type="url" id="https://terrapin-attack.com"/></refs></nvt>
<threat>Medium</threat><severity>5.9</severity><qod><value>80</value></qod>
<description>Installed version: 8.9p1</description></result>
<result id="r-2"><name>Apache HTTP Server mod_proxy SSRF (CVE-2021-40438)</name>
<host>203.0.113.11<hostname>www.dmz.example</hostname></host><port>443/tcp</port>
<nvt oid="1.3.6.1.4.1.25623.1.0.117708"><name>Apache mod_proxy SSRF</name>
<severities score="9.0"><severity type="cvss_base_v3"><score>9.0</score><value>CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H</value></severity></severities>
<tags>summary=mod_proxy forwards requests to an origin server chosen by the remote user.</tags>
<solution type="VendorFix">Update to version 2.4.49 or later.</solution>
<refs><ref type="cve" id="CVE-2021-40438"/></refs></nvt>
<threat>High</threat><severity>9.0</severity><description>Installed version: 2.4.48</description></result>
<result id="r-2b"><name>Apache HTTP Server mod_proxy SSRF (CVE-2021-40438)</name>
<host>203.0.113.11<hostname>www.dmz.example</hostname></host><port>443/tcp</port>
<nvt oid="1.3.6.1.4.1.25623.1.0.117708"><name>Apache mod_proxy SSRF</name>
<refs><ref type="cve" id="CVE-2021-40438"/></refs></nvt>
<threat>High</threat><severity>9.0</severity></result>
<result id="r-3"><name>TCP timestamps</name><host>203.0.113.11</host><port>general/tcp</port>
<nvt oid="1.3.6.1.4.1.25623.1.0.80091"><name>TCP timestamps</name><cvss_base>2.6</cvss_base></nvt>
<threat>Low</threat><severity>2.6</severity></result>
<result id="r-4"><name>OS Detection Consolidation and Reporting</name><host>203.0.113.10</host>
<port>general/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.105937"><name>OS Detection</name></nvt>
<threat>Log</threat><severity>0.0</severity></result>
<result id="r-5"><name>Overridden noise</name><host>203.0.113.10</host><port>80/tcp</port>
<nvt oid="1.3.6.1.4.1.25623.1.0.999999"><name>Noise</name></nvt>
<threat>False Positive</threat><severity>-1.0</severity></result>
</results>
<scan_end>2026-12-23T02:41:37Z</scan_end>
</report></report></get_reports_response>"""

GVM_XXE_REPORT = """<?xml version="1.0"?>
<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/hostname">]>
<get_reports_response status="200" status_text="OK"><report id="evil"><report id="evil"><results>
<result><name>&x;</name><nvt oid="1"/></result></results></report></report></get_reports_response>"""

GVM_TASKS = """<get_tasks_response status="200" status_text="OK">
<task id="c0ffee00-task-4a1b-8c2d-000000000001"><name>DMZ weekly</name><status>Done</status>
<target id="t-1"><name>DMZ hosts</name></target>
<last_report><report id="5c1a9e3b-rep1-4d55-9f3e-0c1d2e3f4a5b"><timestamp>2026-12-23T02:00:05Z</timestamp>
<scan_end>2026-12-23T02:41:37Z</scan_end></report></last_report></task>
<task id="c0ffee00-task-4a1b-8c2d-000000000002"><name>New, never run</name><status>New</status>
<target id="t-2"><name>Office</name></target></task>
</get_tasks_response>"""


def make_tls_material(tmp: Path) -> dict:
    """A self-signed CA (as gvm-manage-certs makes) and a server certificate it issued for
    localhost / 127.0.0.1. Returns file paths and the CA PEM text."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "AuditRail Test GVM CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                       content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    pem = serialization.Encoding.PEM
    cert_path, key_path = tmp / "server.pem", tmp / "server.key"
    cert_path.write_bytes(cert.public_bytes(pem) + ca.public_bytes(pem))
    key_path.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return {"cert": str(cert_path), "key": str(key_path),
            "ca_pem": ca.public_bytes(pem).decode()}


_COMMAND = re.compile(rb"\s*(<(\w+)(?:\s[^>]*)?/>|<authenticate>.*?</authenticate>)", re.S)


class FakeGvmd:
    """gvmd's GMP over TLS, on 127.0.0.1, one thread per connection. Responses are sent in
    small chunks so the client's incremental parsing is exercised."""

    def __init__(self, tls: dict | None = None, *, report: str = GVM_REPORT):
        self.tls = tls or make_tls_material(Path(tempfile.mkdtemp(prefix="ar-gvm-")))
        self.report = report
        self.password = GVM_CREDS["password"]
        self.commands: list[str] = []
        self.connections = 0
        self.handshake_failures = 0
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(self.tls["cert"], self.tls["key"])
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            self.connections += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _send(self, s, text: str):
        data = text.encode()
        for i in range(0, len(data), 700):
            s.sendall(data[i:i + 700])

    def _handle(self, raw):
        raw.settimeout(5)
        try:
            s = self._ctx.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            self.handshake_failures += 1
            raw.close()
            return
        authed, buf = False, b""
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return
                buf += chunk
                while True:
                    m = _COMMAND.match(buf)
                    if not m:
                        break
                    cmd, buf = m.group(1).decode(), buf[m.end():]
                    name = re.match(r"<(\w+)", cmd).group(1)
                    self.commands.append(name)
                    if name == "get_version":
                        self._send(s, '<get_version_response status="200" status_text="OK">'
                                      "<version>22.5</version></get_version_response>")
                    elif name == "authenticate":
                        user = re.search(r"<username>(.*?)</username>", cmd).group(1)
                        pw = re.search(r"<password>(.*?)</password>", cmd).group(1)
                        if user == GVM_CREDS["username"] and pw == self.password:
                            authed = True
                            self._send(s, '<authenticate_response status="200" status_text="OK">'
                                          "<role>Observer</role><timezone>UTC</timezone>"
                                          "</authenticate_response>")
                        else:
                            self._send(s, '<authenticate_response status="400" '
                                          'status_text="Authentication failed"/>')
                    elif not authed:
                        self._send(s, f'<{name}_response status="403" '
                                      'status_text="Authenticate first"/>')
                    elif name == "get_tasks":
                        self._send(s, GVM_TASKS)
                    elif name == "get_reports":
                        if "5c1a9e3b-rep1" in cmd:
                            self._send(s, self.report)
                        else:
                            self._send(s, '<get_reports_response status="404" '
                                          'status_text="Failed to find report"/>')
                    else:
                        self._send(s, f'<{name}_response status="400" status_text="Bogus command"/>')
        except (ssl.SSLError, OSError):
            return
        finally:
            try:
                s.close()
            except OSError:
                pass
