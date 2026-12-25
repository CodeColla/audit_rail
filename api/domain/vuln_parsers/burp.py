"""Burp Suite "Report issues as XML" export → VulnItems.

Severity: High/Medium/Low/Information. Confidence is kept: a Tentative issue is still imported
(it may be real) but says so at the top of its description, so triage can see it at a glance.
"""

from __future__ import annotations

import base64
from urllib.parse import urlsplit

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, excerpt, hosts_of, parse_xml, severity_word, strip_html,
    text_of)

SEVERITY = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "information": "INFO",
            "info": "INFO", "critical": "CRITICAL"}


def severity_of(value: str | None) -> str:
    return SEVERITY.get((value or "").strip().lower()) or severity_word(value) or "INFO"


def _request_excerpt(issue) -> str | None:
    req = issue.find("requestresponse/request")
    if req is None or not req.text:
        return None
    raw = req.text
    if (req.get("base64") or "").lower() == "true":
        try:
            raw = base64.b64decode(raw).decode("utf-8", "replace")
        except (ValueError, TypeError):
            return None
    return excerpt(raw)


def parse(data: bytes, *, include_info: bool = True) -> ParseResult:
    root = parse_xml(data)
    if root.tag != "issues":
        raise ParseError(f"not a Burp Suite XML export: the root element is <{root.tag}>, "
                         "expected <issues>")
    items: list[VulnItem] = []
    scanned: set[str] = set()
    for issue in root.findall("issue"):
        sev = severity_of(text_of(issue, "severity"))
        if sev == "INFO" and not include_info:
            continue
        host_el = issue.find("host")
        base = (host_el.text or "").strip() if host_el is not None and host_el.text else ""
        ip = host_el.get("ip") if host_el is not None else None
        path = text_of(issue, "path") or ""
        url = (base.rstrip("/") + path) if base else None
        parts = urlsplit(base) if base else None
        hostname = parts.hostname if parts else None
        port = (parts.port or {"https": 443, "http": 80}.get(parts.scheme)) if parts else None
        scanned |= hosts_of(hostname, ip)
        confidence = text_of(issue, "confidence")
        detail = strip_html(text_of(issue, "issueDetail"))
        background = strip_html(text_of(issue, "issueBackground"))
        desc = "\n\n".join(x for x in (detail, background) if x) or None
        if (confidence or "").lower() == "tentative":
            desc = "Burp confidence: Tentative — verify before acting.\n\n" + (desc or "")
        remediation = "\n\n".join(x for x in (strip_html(text_of(issue, "remediationDetail")),
                                              strip_html(text_of(issue, "remediationBackground")))
                                  if x) or None
        items.append(VulnItem(
            title=text_of(issue, "name") or "Burp issue", severity=sev, rule_source="burp",
            rule_id=text_of(issue, "type"),
            cve_ids=cves_in(text_of(issue, "vulnerabilityClassifications"), detail),
            cvss_score=None, cvss_vector=None, host=hostname, ip_address=ip, port=port,
            protocol="tcp" if port else None, url=url, description=desc,
            remediation=remediation, raw_excerpt=_request_excerpt(issue)))
    return ParseResult(items=items, scanned_hosts=scanned, tool="Burp Suite",
                       meta={"burp_version": root.get("burpVersion")})
