"""Nmap XML (`-oX`) → VulnItems. Import only: AuditRail never runs or ships Nmap (NPSL).

Nmap has no severity of its own:
  • every open port/service is an INFO item (an inventory fact an auditor asks for);
  • each CVE the `vulners` NSE script lists becomes an item banded by its CVSS score;
  • any other script reporting `State: VULNERABLE` (the `vuln` category) becomes an item,
    banded by a CVSS score in its output when there is one, else HIGH (exploitable) or MEDIUM
    ("likely vulnerable").
"""

from __future__ import annotations

import re

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, cvss_band, excerpt, hosts_of, parse_xml, to_float, to_port)

_STATE = re.compile(r"State:\s*(LIKELY VULNERABLE|VULNERABLE(?:\s*\(Exploitable\))?)", re.I)
_SCORE = re.compile(r"(?:CVSS(?:v\d)?|Risk factor)[^0-9]{0,20}(\d{1,2}\.\d)", re.I)


def _vulners(script) -> list[tuple[str, float | None, bool]]:
    out = []
    for tbl in script.iter("table"):
        elems = {e.get("key"): (e.text or "").strip() for e in tbl.findall("elem")}
        vid = elems.get("id")
        if not vid:
            continue
        if (elems.get("type") or "cve").lower() not in ("cve", ""):
            continue
        out.append((vid.upper(), to_float(elems.get("cvss")),
                    (elems.get("is_exploit") or "").lower() == "true"))
    if not out:                                    # older vulners: text lines "CVE-x  7.5  url"
        for line in (script.get("output") or "").splitlines():
            m = re.match(r"\s*(CVE-\d{4}-\d+)\s+(\d{1,2}\.\d)", line, re.I)
            if m:
                out.append((m.group(1).upper(), to_float(m.group(2)), "*EXPLOIT*" in line))
    return out


def _script_items(script, *, host, ip, port, proto, service) -> list[VulnItem]:
    sid = script.get("id") or "script"
    output = script.get("output") or ""
    if sid == "vulners":
        return [VulnItem(
            title=f"{cve} in {service or 'service'} on {port or '-'}/{proto or '-'}",
            severity=cvss_band(score), rule_source="nmap", rule_id=cve, cve_ids=[cve],
            cvss_score=score, cvss_vector=None, host=host, ip_address=ip, port=port,
            protocol=proto, url=None,
            description=f"The Nmap vulners script matched {cve} to the detected "
                        f"{service or 'service'}" + (" (a public exploit exists)." if exploit else "."),
            remediation="Upgrade or patch the affected software, then re-scan.",
            raw_excerpt=excerpt(output)) for cve, score, exploit in _vulners(script)]
    state = _STATE.search(output)
    if not state:
        return []
    score = None
    m = _SCORE.search(output)
    if m:
        score = to_float(m.group(1))
    sev = cvss_band(score) if score else ("MEDIUM" if "LIKELY" in state.group(1).upper() else "HIGH")
    title_line = next((ln.strip() for ln in output.splitlines()
                       if ln.strip() and not ln.strip().startswith("State:")
                       and ln.strip().upper() != "VULNERABLE:"), sid)
    return [VulnItem(
        title=f"{title_line} ({sid})"[:300], severity=sev, rule_source="nmap", rule_id=sid,
        cve_ids=cves_in(output), cvss_score=score, cvss_vector=None, host=host, ip_address=ip,
        port=port, protocol=proto, url=None, description=output.strip()[:4000] or None,
        remediation=None, raw_excerpt=excerpt(output))]


def parse(data: bytes, *, include_info: bool = True) -> ParseResult:
    root = parse_xml(data)
    if root.tag != "nmaprun":
        raise ParseError(f"not an Nmap XML report (-oX): the root element is <{root.tag}>, "
                         "expected <nmaprun>")
    items: list[VulnItem] = []
    scanned: set[str] = set()
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") not in (None, "up"):
            continue
        ip = next((a.get("addr") for a in h.findall("address")
                   if a.get("addrtype") in ("ipv4", "ipv6")), None)
        names = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        host = names[0] if names else None
        scanned |= hosts_of(ip, *names)
        for p in h.findall("ports/port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            port, proto = to_port(p.get("portid")), (p.get("protocol") or "tcp").lower()
            svc = p.find("service")
            service = None
            if svc is not None:
                bits = [svc.get("name"), svc.get("product"), svc.get("version")]
                service = " ".join(b for b in bits if b) or None
            if include_info:
                items.append(VulnItem(
                    title=f"Open port {port}/{proto}" + (f" ({service})" if service else ""),
                    severity="INFO", rule_source="nmap", rule_id="open-port", cve_ids=[],
                    cvss_score=None, cvss_vector=None, host=host, ip_address=ip, port=port,
                    protocol=proto, url=None,
                    description=f"Nmap found {port}/{proto} open"
                                + (f", running {service}." if service else "."),
                    remediation="Confirm the service is needed and restricted to the networks "
                                "that must reach it.", raw_excerpt=None))
            for script in p.findall("script"):
                items += _script_items(script, host=host, ip=ip, port=port, proto=proto,
                                       service=service)
        for script in h.findall("hostscript/script"):
            items += _script_items(script, host=host, ip=ip, port=None, proto=None, service=None)
    return ParseResult(items=items, scanned_hosts=scanned, tool="Nmap (imported)",
                       meta={"nmap_version": root.get("version"), "args": root.get("args")})
