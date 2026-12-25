"""Fleet / osquery host-posture tests, over what the #56 Fleet connector collected: enrolled
hosts, the AuditRail policy pack results (host_check_results), per-host CVEs and query reports.
"""

from __future__ import annotations

import re

from api.control_tests.base import (EvalContext, NotApplicable, Outcome, Param, TestDef, pct,
                                    plural, ref)
from api.control_tests.data import host_checks, host_ref_label, hosts, objects
from api.integrations.connectors.fleet import severity_for

#: The AuditRail pack's disk-encryption policies (api/domain/fleet_packs.py). Linux has no
#: reliable osquery signal for LUKS on the root volume, so Linux hosts are not judged here.
DISK_ENCRYPTION_KEYS = ("cis.windows.bitlocker", "cis.darwin.filevault")


def _names(items: list[str], limit: int = 10) -> str:
    return ", ".join(items[:limit]) + ("…" if len(items) > limit else "")


def _host_refs(rows: list[dict]) -> list[dict]:
    seen, out = set(), []
    for r in rows:
        if r["host_id"] in seen:
            continue
        seen.add(r["host_id"])
        out.append(ref("host", r["host_id"], r["hostname"], connector_id=r["connector_id"]))
    return out


def disk_encryption(ctx: EvalContext) -> Outcome:
    rows = [r for r in host_checks(ctx, keys=DISK_ENCRYPTION_KEYS) if r["result"] in ("PASS", "FAIL")]
    if not rows:
        raise NotApplicable("No Windows or macOS host reports a disk-encryption result "
                            "(Linux hosts are not checked).")
    bad = [r for r in rows if r["result"] == "FAIL"]
    details = {"hosts_checked": len({r["host_id"] for r in rows}),
               "hosts_unencrypted": len({r["host_id"] for r in bad})}
    if bad:
        return Outcome("FAIL", f"{plural(details['hosts_unencrypted'], 'host')} without disk "
                       f"encryption: {_names(sorted({r['hostname'] for r in bad}))}.",
                       details, _host_refs(bad))
    return Outcome("PASS", f"Disk encryption is on for all {plural(details['hosts_checked'], 'host')} "
                   "checked (BitLocker / FileVault).", details)


def cis_pass_rate_min(ctx: EvalContext) -> Outcome:
    rows = [r for r in host_checks(ctx, category="CIS") if r["result"] in ("PASS", "FAIL")]
    if not rows:
        raise NotApplicable("No host has reported a CIS hardening result yet.")
    passed = sum(1 for r in rows if r["result"] == "PASS")
    rate = pct(passed, len(rows))
    want = ctx.params["min_pct"]
    bad = [r for r in rows if r["result"] == "FAIL"]
    details = {"checks": len(rows), "passed": passed, "pass_rate_pct": rate, "min_pct": want,
               "hosts_failing": len({r["host_id"] for r in bad})}
    msg = f"CIS hardening pass rate is {rate}% ({passed} of {len(rows)} checks); the minimum is {want}%."
    return Outcome("PASS" if rate >= want else "FAIL", msg, details,
                   [] if rate >= want else _host_refs(bad))


# Supported floors as of the 1.4.0 release (Dec 2026). Revisit with each release: these only
# ever move up. Windows 10 left mainstream support in Oct 2025 (LTSC editions excepted).
_UNSUPPORTED = (
    (re.compile(r"windows server (2003|2008|2012)\b"), "Windows Server 2012 R2 and older"),
    (re.compile(r"windows (xp|vista|7|8|8\.1)\b"), "Windows 8.1 and older"),
    (re.compile(r"windows 10\b(?!.*ltsc)"), "Windows 10 (non-LTSC)"),
    (re.compile(r"centos linux|centos (5|6|7|8)\b|centos stream (8)\b"), "CentOS Linux / Stream 8"),
)
_VERSION_FLOORS = (                     # (distribution pattern, minimum major[.minor], label)
    (re.compile(r"\bubuntu\b"), (22, 4), "Ubuntu older than 22.04"),
    (re.compile(r"\bdebian\b"), (12, 0), "Debian older than 12"),
    (re.compile(r"red hat|rhel"), (8, 0), "RHEL older than 8"),
    (re.compile(r"\brocky\b|\balma"), (8, 0), "Rocky / Alma older than 8"),
    (re.compile(r"macos|mac os x|darwin"), (15, 0), "macOS older than 15"),
)
_VER = re.compile(r"(\d+)(?:\.(\d+))?")


def unsupported_reason(os_name: str | None, os_version: str | None, platform: str | None) -> str | None:
    """Why this OS is out of vendor support, or None (supported, or not recognised)."""
    text = " ".join(x for x in (os_name, os_version, platform) if x).lower()
    if not text:
        return None
    for pattern, label in _UNSUPPORTED:
        if pattern.search(text):
            return label
    for pattern, floor, label in _VERSION_FLOORS:
        if not pattern.search(text):
            continue
        tail = text[pattern.search(text).end():]
        m = _VER.search(tail) or _VER.search(os_version or "")
        if not m:
            return None
        ver = (int(m.group(1)), int(m.group(2) or 0))
        return label if ver < floor else None
    return None


def no_unsupported_os(ctx: EvalContext) -> Outcome:
    rows = hosts(ctx)
    if not rows:
        raise NotApplicable("No host is enrolled in Fleet yet.")
    bad = []
    for h in rows:
        why = unsupported_reason(h["os_name"], h["os_version"], h["platform"])
        if why:
            bad.append((h, why))
    details = {"hosts": len(rows), "unsupported": len(bad),
               "by_reason": {w: sum(1 for _h, x in bad if x == w) for w in sorted({w for _h, w in bad})}}
    if bad:
        return Outcome("FAIL", f"{plural(len(bad), 'host')} run an operating system out of vendor "
                       f"support: {_names([f'{host_ref_label(h)} ({h['os_version'] or h['os_name']})' for h, _w in bad])}.",
                       details, [ref("host", h["id"], host_ref_label(h), connector_id=h["connector_id"],
                                     reason=w) for h, w in bad])
    return Outcome("PASS", f"All {plural(len(rows), 'host')} run a supported operating system.", details)


def no_critical_host_cves(ctx: EvalContext) -> Outcome:
    by_ext = {(h["connector_id"], h["external_id"]): h for h in hosts(ctx)}
    if not by_ext:
        raise NotApplicable("No host is enrolled in Fleet yet.")
    bad = []
    for o in objects(ctx, "fleet.host_cves"):
        crit = sorted(c["cve"] for c in (o["payload"] or {}).get("cves") or []
                      if severity_for(c.get("cvss_score")) == "CRITICAL")
        h = by_ext.get((o["connector_id"], o["external_id"]))
        if crit and h:
            bad.append((h, crit))
    total = sum(len(c) for _h, c in bad)
    details = {"hosts": len(by_ext), "hosts_with_critical": len(bad), "critical_cves": total}
    if bad:
        return Outcome("FAIL", f"{plural(len(bad), 'host')} have critical CVEs ({total} in all): "
                       f"{_names([host_ref_label(h) for h, _c in bad])}.", details,
                       [ref("host", h["id"], host_ref_label(h), connector_id=h["connector_id"],
                            cves=c[:20]) for h, c in bad])
    return Outcome("PASS", f"No critical CVE on any of {plural(len(by_ext), 'host')}.", details)


def av_present(ctx: EvalContext) -> Outcome:
    rows = [r for r in host_checks(ctx, category="AV") if r["result"] in ("PASS", "FAIL")]
    if not rows:
        raise NotApplicable("No host has reported an antivirus / EDR result yet.")
    bad = [r for r in rows if r["result"] == "FAIL"]
    n_hosts = len({r["host_id"] for r in rows})
    details = {"hosts_checked": n_hosts, "hosts_without_av": len({r["host_id"] for r in bad})}
    if bad:
        return Outcome("FAIL", f"{plural(details['hosts_without_av'], 'host')} without a running, "
                       f"current antivirus / EDR: {_names(sorted({r['hostname'] for r in bad}))}.",
                       details, _host_refs(bad))
    return Outcome("PASS", f"Antivirus / EDR is present on all {plural(n_hosts, 'host')} checked.", details)


def failed_login_threshold(ctx: EvalContext) -> Outcome:
    by_ext = {(h["connector_id"], h["external_id"]): h for h in hosts(ctx)}
    if not by_ext:
        raise NotApplicable("No host is enrolled in Fleet yet.")
    limit = ctx.params["max_per_host"]
    counts = []
    for o in objects(ctx, "fleet.host_report"):
        p = o["payload"] or {}
        if p.get("evidence_key") != "fleet.failed_logins":
            continue
        hid = o["external_id"].split(":", 1)[0]
        h = by_ext.get((o["connector_id"], hid))
        if h:
            counts.append((h, len(p.get("rows") or [])))
    bad = [(h, n) for h, n in counts if n > limit]
    details = {"hosts": len(by_ext), "hosts_reporting": len(counts), "max_per_host": limit,
               "failed_logins": sum(n for _h, n in counts), "hosts_over": len(bad)}
    if bad:
        return Outcome("FAIL", f"{plural(len(bad), 'host')} over {limit} failed logins: "
                       f"{_names([f'{host_ref_label(h)} ({n})' for h, n in bad])}.", details,
                       [ref("host", h["id"], host_ref_label(h), connector_id=h["connector_id"],
                            count=n) for h, n in bad])
    return Outcome("PASS", f"No host is over {limit} failed logins "
                   f"({details['failed_logins']} across {plural(len(by_ext), 'host')}).", details)


def agents_reporting(ctx: EvalContext) -> Outcome:
    rows = hosts(ctx)
    if not rows:
        raise NotApplicable("No host is enrolled in Fleet yet.")
    hours = ctx.params["max_hours"]
    cutoff = ctx.hours_ago(hours)
    bad = [h for h in rows if not h["last_seen_at"] or h["last_seen_at"] < cutoff]
    details = {"hosts": len(rows), "silent": len(bad), "max_hours": hours}
    if bad:
        return Outcome("FAIL", f"{plural(len(bad), 'agent')} not seen for over {hours} hours: "
                       f"{_names([host_ref_label(h) for h in bad])}.", details,
                       [ref("host", h["id"], host_ref_label(h), connector_id=h["connector_id"],
                            last_seen_at=h["last_seen_at"]) for h in bad])
    return Outcome("PASS", f"All {plural(len(rows), 'agent')} reported in the last {hours} hours.", details)


TESTS = (
    TestDef("fleet.disk_encryption", "Disk encryption on every host",
            "Windows hosts have BitLocker on the system drive and macOS hosts have FileVault.",
            "fleet", disk_encryption, ("VP 4.a",)),
    TestDef("fleet.cis_pass_rate_min", "CIS hardening pass rate",
            "The share of passing CIS-lite hardening checks across all hosts is at or above the "
            "minimum.", "fleet", cis_pass_rate_min, ("VP 4.a",),
            (Param("min_pct", "Minimum pass rate", 90, 1, 100, "%"),)),
    TestDef("fleet.no_unsupported_os", "No host on an unsupported OS",
            "No enrolled host runs an operating system release that is out of vendor support.",
            "fleet", no_unsupported_os, ("VP 6.a", "VP 3.a")),
    TestDef("fleet.no_critical_host_cves", "No critical CVEs on hosts",
            "No enrolled host has installed software with a critical (CVSS ≥ 9.0) CVE.",
            "fleet", no_critical_host_cves, ("VP 3.a", "VP 6.a")),
    TestDef("fleet.av_present", "Antivirus / EDR on every host",
            "Every host that reports one has a running, up-to-date antivirus or EDR agent.",
            "fleet", av_present, ("VP 4.a",)),
    TestDef("fleet.failed_login_threshold", "Failed logins below threshold",
            "No host recorded more failed logins than the threshold in its latest report.",
            "fleet", failed_login_threshold, ("LM 4.a",),
            (Param("max_per_host", "Maximum failed logins per host", 20, 0, 100000),)),
    TestDef("fleet.agents_reporting", "Every agent is reporting",
            "Every enrolled host checked in recently, so the other host tests are current.",
            "fleet", agents_reporting, ("VP 6.a", "LM 4.a"),
            (Param("max_hours", "Maximum hours since last seen", 48, 1, 720, "h"),)),
)
