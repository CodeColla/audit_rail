"""OpenVAS / Greenbone XML report (GMP `get_reports` or the web UI's XML export) → VulnItems.

Severity is the result's CVSS `severity` score banded (Greenbone's `threat` has no Critical);
`threat` is the fallback (Log/Debug → INFO). The report may be wrapped in
<get_reports_response> and/or a second <report>; results are found wherever they sit.
"""

from __future__ import annotations

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, cvss_band, excerpt, hosts_of, is_ip, parse_xml,
    severity_word, text_of, to_float, to_port)

_ROOTS = ("report", "get_reports_response", "reports")


def _tags(raw: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (raw or "").split("|"):
        k, sep, v = part.partition("=")
        if sep:
            out[k.strip()] = v.strip()
    return out


def severity_of(score: float | None, threat: str | None) -> str:
    if score is not None:
        return cvss_band(score)
    if threat and threat.strip().lower() in ("log", "debug", "false positive"):
        return "INFO"
    return severity_word(threat) or "INFO"


def parse(data: bytes, *, include_info: bool = True) -> ParseResult:
    root = parse_xml(data)
    if root.tag not in _ROOTS:
        raise ParseError(f"not an OpenVAS/Greenbone XML report: the root element is <{root.tag}>")
    items: list[VulnItem] = []
    scanned: set[str] = set()
    for h in root.iter("host"):
        ip = text_of(h, "ip") or (h.text or "").strip() or None
        scanned |= hosts_of(ip, text_of(h, "hostname"))
    for r in root.iter("result"):
        nvt = r.find("nvt")
        if nvt is None:
            continue
        host_el = r.find("host")
        ip = (host_el.text or "").strip() if host_el is not None and host_el.text else None
        hostname = text_of(host_el, "hostname") if host_el is not None else None
        if ip and not is_ip(ip):
            hostname, ip = hostname or ip, None
        scanned |= hosts_of(ip, hostname)
        score = to_float(text_of(r, "severity"))
        if score is None:
            score = to_float(text_of(nvt, "cvss_base"))
        sev = severity_of(score, text_of(r, "threat"))
        if sev == "INFO" and not include_info:
            continue
        tags = _tags(text_of(nvt, "tags"))
        port_raw = text_of(r, "port") or ""
        p, _, proto = port_raw.partition("/")
        refs = [ref.get("id") for ref in nvt.iter("ref") if (ref.get("type") or "").lower() == "cve"]
        cves = cves_in(*refs, text_of(nvt, "cve"))
        vector = tags.get("cvss_base_vector")
        for sv in nvt.iter("severity"):
            vector = text_of(sv, "value") or vector
        items.append(VulnItem(
            title=text_of(nvt, "name") or text_of(r, "name") or "OpenVAS finding",
            severity=sev, rule_source="openvas", rule_id=nvt.get("oid"),
            cve_ids=cves, cvss_score=score if score and score > 0 else None, cvss_vector=vector,
            host=hostname, ip_address=ip, port=to_port(p),
            protocol=(proto or "").lower() or None, url=None,
            description=tags.get("summary") or text_of(r, "description"),
            remediation=text_of(nvt, "solution") or tags.get("solution"),
            raw_excerpt=excerpt(text_of(r, "description"))))
    return ParseResult(items=items, scanned_hosts=scanned, tool="OpenVAS / Greenbone")
