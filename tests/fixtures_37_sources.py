"""Scripted integration sources for the #37 control-test suites.

The real connector TYPEs (GitHub, Fleet, Wazuh, Zabbix, Nessus, OpenVAS) are re-registered with
a scripted class, so a test writes exactly what a real sync would — through `engine.run_sync`,
the same objects / hosts / checks / evidence snapshots / vulnerability-register rows — without
any upstream. No credentials are needed or stored: the scripted TYPE declares no credential
fields. Shared by test_37_control_tests.py and test_140_integration_journey.py.
"""

from __future__ import annotations

import dataclasses
import uuid
from typing import Callable

import pytest
from sqlalchemy import text as sqltext

from api.integrations.base import BaseConnector, ConnectorError, TestResult

SCRIPTED_TYPES = ("github", "fleet", "wazuh", "zabbix", "nessus", "openvas")
#: connector id → fn(ctx). Replaced per test; the fake never makes a request.
SCRIPTS: dict[str, Callable] = {}


class Scripted(BaseConnector):
    def test(self, ctx) -> TestResult:
        return TestResult(True, "scripted")

    def sync(self, ctx) -> None:
        script = SCRIPTS.get(ctx.connector["id"])
        if script is None:
            raise ConnectorError("INTERNAL", "no script for this connection")
        script(ctx)


@pytest.fixture
def scripted():
    """Swap the real connector classes for the scripted one, for one test."""
    from api.integrations import registry
    registry.all_types()                                  # load the real ones first
    saved = {k: (registry._TYPES[k], registry._CLASSES[k]) for k in SCRIPTED_TYPES
             if k in registry._TYPES}
    for k, (ctype, _cls) in saved.items():
        registry.register(dataclasses.replace(ctype, credential_fields=()), Scripted)
    yield SCRIPTS
    for k, (ctype, cls) in saved.items():
        registry.register(ctype, cls)
    SCRIPTS.clear()


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def connect(tenant_id: str, ctype: str, script: Callable, *, name: str | None = None,
            interval: int = 1440) -> str:
    """An ACTIVE connection of `ctype` driven by `script`; returns its id (not yet synced)."""
    cid = str(uuid.uuid4())
    with _owner().begin() as c:
        c.execute(sqltext(
            "INSERT INTO connectors (id, tenant_id, connector_type, name, status, "
            "sync_interval_minutes) VALUES (:i, :t, :ct, :n, 'ACTIVE', :iv)"),
            {"i": cid, "t": tenant_id, "ct": ctype, "n": name or f"{ctype} {cid[:6]}",
             "iv": interval})
    SCRIPTS[cid] = script
    return cid


def sync(tenant_id: str, cid: str, script: Callable | None = None) -> dict:
    from api.integrations import engine
    if script is not None:
        SCRIPTS[cid] = script
    out = engine.run_sync(cid, tenant_id, "MANUAL")
    assert out is not None, "the sync could not start"
    return out


def age_connector(cid: str, hours: int) -> None:
    """Make the connection's last success `hours` old (stale-data tests)."""
    with _owner().begin() as c:
        c.execute(sqltext(
            "UPDATE connectors SET last_success_at = to_char((now() - make_interval(hours => :h)) "
            "AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"') WHERE id = :i"),
            {"h": hours, "i": cid})


# ── per-source scripts ──────────────────────────────────────────────────────────────────

def github(*, two_fa_required: bool | None = True, members: dict[str, bool | None] | None = None,
           repos: dict[str, bool] | None = None, fail: bool = False):
    members = {"alice": False, "bob": False} if members is None else members
    repos = {"api": True, "web": True} if repos is None else repos

    def run(ctx):
        if fail:
            raise ConnectorError("AUTH", "GitHub rejected the token (401)", http_status=401)
        ctx.emit_evidence("github.org_security_settings", {"two_factor_required": two_fa_required},
                          summary={"two_factor_required": two_fa_required})
        for login, disabled in sorted(members.items()):
            ctx.emit_object("github.member", login, {"login": login, "two_factor_disabled": disabled},
                            display_name=login)
        for repo, protected in sorted(repos.items()):
            ctx.emit_object("github.repo", repo, {"name": repo, "default_branch": "main",
                                                  "protected": protected, "protection_visible": True},
                            display_name=f"acme/{repo}")
    return run


def fleet_host(hid: str, name: str, *, os_name="Ubuntu", os_version="24.04", platform="ubuntu",
               status="ONLINE", last_seen_at: str | None = None, checks: dict | None = None,
               cves: list[tuple[str, float]] | None = None, failed_logins: int | None = None,
               ips: tuple[str, ...] = ()):
    return {"id": hid, "name": name, "os_name": os_name, "os_version": os_version,
            "platform": platform, "status": status, "last_seen_at": last_seen_at,
            "checks": checks or {}, "cves": cves or [], "failed_logins": failed_logins,
            "ips": ips}


def fleet(hosts: list[dict]):
    def run(ctx):
        for h in hosts:
            ctx.upsert_host(h["id"], hostname=h["name"], ip_addresses=h["ips"], os_name=h["os_name"],
                            os_version=h["os_version"], platform=h["platform"], status=h["status"],
                            last_seen_at=h["last_seen_at"] or ctx_now())
            for key, (category, result) in sorted(h["checks"].items()):
                ctx.record_check(h["id"], key, key, result, category=category)
            if h["cves"]:
                ctx.emit_object("fleet.host_cves", h["id"], {"cves": [
                    {"cve": cve, "cvss_score": score} for cve, score in h["cves"]]},
                    display_name=h["name"])
            if h["failed_logins"] is not None:
                ctx.emit_object("fleet.host_report", f"{h['id']}:fleet.failed_logins",
                                {"evidence_key": "fleet.failed_logins",
                                 "rows": [{"user": "root"}] * h["failed_logins"]},
                                display_name=f"{h['name']} failed logins")
    return run


def wazuh(agents: dict[str, str], *, critical_24h: int | None = 0):
    """agents: hostname → ONLINE / OFFLINE. critical_24h None = no alert summary (indexer down)."""
    def run(ctx):
        for i, (name, status) in enumerate(sorted(agents.items())):
            ctx.upsert_host(f"{i:03d}", hostname=name, status=status, os_name="Ubuntu",
                            os_version="22.04", last_seen_at=ctx_now())
        if critical_24h is not None:
            ctx.emit_object("wazuh.alert_summary", "alerts", {
                "24h": {"total": 10 + critical_24h, "by_severity": {
                    "critical": critical_24h, "high": 3, "medium": 4, "low": 3}},
                "7d": {"total": 50, "by_severity": {"critical": critical_24h}}},
                display_name="Alerts")
    return run


def zabbix(hosts: dict[str, tuple[str, int]], *, summary: bool = True):
    """hosts: hostname → (ONLINE/OFFLINE, open disaster problems)."""
    def run(ctx):
        total = 0
        for i, (name, (status, disaster)) in enumerate(sorted(hosts.items())):
            ctx.upsert_host(f"10{i}", hostname=name, status=status, last_seen_at=ctx_now())
            sev = {"not_classified": 0, "information": 0, "warning": 1, "average": 0,
                   "high": 0, "disaster": disaster}
            ctx.emit_object("zabbix.host", f"10{i}", {"host": name, "problems_by_severity": sev},
                            display_name=name)
            total += disaster
        if summary:
            ctx.emit_object("zabbix.problems_summary", "active", {"by_severity": {
                "warning": len(hosts), "disaster": total}}, display_name="Active problems")
    return run


def scanner(source: str, rule_source: str, items: list[tuple[str, str, str]], *, scan_date: str):
    """items: (title, severity, host). Files a scan into the #69 register like Nessus/OpenVAS."""
    def run(ctx):
        from api.integrations.vuln_bridge import ParsedVuln, ingest_from_connector
        parsed = [ParsedVuln(title=title, severity=sev, rule_source=rule_source,
                             rule_id=f"{rule_source}-{i}", cve_ids=[], cvss_score=None,
                             cvss_vector=None, host=host, ip_address=None, port=443,
                             protocol="tcp", url=None, description=title, remediation="patch",
                             raw_excerpt=None) for i, (title, sev, host) in enumerate(items)]
        ingest_from_connector(ctx, source=source, external_scan_id=f"scan-{scan_date}",
                              scan_name=f"{rule_source} {scan_date}", scan_date=scan_date,
                              items=parsed)
    return run


def ctx_now() -> str:
    import datetime as dt
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
