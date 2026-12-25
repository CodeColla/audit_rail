""".nessus (NessusClientData_v2) → VulnItems. Severity from the `severity` attribute (0–4),
falling back to `risk_factor`; CVSS v3 preferred over v2."""

from __future__ import annotations

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, excerpt, hosts_of, is_ip, parse_xml, severity_word,
    text_of, to_float, to_port)

SEVERITY = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}


def severity_of(severity_attr: str | None, risk_factor: str | None) -> str:
    if severity_attr is not None and severity_attr.strip() in SEVERITY:
        return SEVERITY[severity_attr.strip()]
    return severity_word(risk_factor) or "INFO"


def parse(data: bytes, *, include_info: bool = True) -> ParseResult:
    root = parse_xml(data)
    if root.tag != "NessusClientData_v2":
        raise ParseError("not a Nessus v2 report (.nessus): the root element is "
                         f"<{root.tag}>, expected <NessusClientData_v2>")
    items: list[VulnItem] = []
    scanned: set[str] = set()
    for rh in root.iter("ReportHost"):
        name = (rh.get("name") or "").strip() or None
        props = {t.get("name"): (t.text or "").strip() for t in rh.findall("HostProperties/tag")}
        ip = props.get("host-ip") or (name if is_ip(name) else None)
        host = props.get("host-fqdn") or props.get("hostname") or (None if is_ip(name) else name)
        scanned |= hosts_of(host, ip, name)
        for ri in rh.findall("ReportItem"):
            sev = severity_of(ri.get("severity"), text_of(ri, "risk_factor"))
            if sev == "INFO" and not include_info:
                continue
            score = to_float(text_of(ri, "cvss3_base_score")) or to_float(text_of(ri, "cvss_base_score"))
            vector = text_of(ri, "cvss3_vector") or text_of(ri, "cvss_vector")
            cves = cves_in(*[c.text for c in ri.findall("cve")])
            desc = text_of(ri, "description") or text_of(ri, "synopsis")
            items.append(VulnItem(
                title=(ri.get("pluginName") or text_of(ri, "plugin_name") or "Nessus finding").strip(),
                severity=sev, rule_source="nessus", rule_id=ri.get("pluginID"),
                cve_ids=cves, cvss_score=score, cvss_vector=vector,
                host=host, ip_address=ip, port=to_port(ri.get("port")),
                protocol=(ri.get("protocol") or "").lower() or None, url=None,
                description=desc, remediation=text_of(ri, "solution"),
                raw_excerpt=excerpt(text_of(ri, "plugin_output"))))
    return ParseResult(items=items, scanned_hosts=scanned, tool="Nessus",
                       meta={"report": (root.find("Report").get("name")
                                        if root.find("Report") is not None else None)})
