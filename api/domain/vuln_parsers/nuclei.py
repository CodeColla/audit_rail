"""nuclei JSONL (`-jsonl`, or the `-json-export` array) → VulnItems. Severity is
`info.severity`; CVE and CVSS come from `info.classification`; `info.tags` becomes `rule_tags`
(#95), which the severity rules match on (e.g. `default-login`)."""

from __future__ import annotations

from urllib.parse import urlsplit

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, excerpt, hosts_of, is_ip, parse_jsonl, severity_word,
    split_host, to_float, to_port)


def _one(row: dict) -> VulnItem | None:
    tid = row.get("template-id") or row.get("templateID") or row.get("template_id")
    if not tid:
        return None
    info = row.get("info") or {}
    cls = info.get("classification") or {}
    matched = row.get("matched-at") or row.get("matched") or row.get("url") or row.get("host")
    host, port, url = split_host(matched)
    if not host:
        host, port2, _u = split_host(row.get("host"))
        port = port or port2
    port = to_port(row.get("port")) or port
    ip = row.get("ip") or (host if is_ip(host) else None)
    if host and is_ip(host):
        host = None
    matcher = row.get("matcher-name") or row.get("matcher_name")
    cve_field = cls.get("cve-id") or cls.get("cve_id") or []
    if isinstance(cve_field, str):
        cve_field = [cve_field]
    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]
    desc = info.get("description")
    extracted = row.get("extracted-results") or row.get("extracted_results")
    if extracted:
        desc = (desc or "").rstrip() + "\n\nExtracted: " + ", ".join(map(str, extracted))[:1000]
    return VulnItem(
        title=info.get("name") or tid, severity=severity_word(info.get("severity")) or "INFO",
        rule_source="nuclei", rule_id=f"{tid}:{matcher}" if matcher else tid,
        cve_ids=cves_in(*cve_field), cvss_score=to_float(cls.get("cvss-score")),
        cvss_vector=cls.get("cvss-metrics"), host=host, ip_address=ip, port=port,
        protocol=(row.get("type") or "").lower() or None,
        url=url if url and urlsplit(url).scheme in ("http", "https") else None,
        description=(desc or "").strip() or None, remediation=info.get("remediation"),
        raw_excerpt=excerpt(row.get("request") or row.get("curl-command") or matched),
        rule_tags=_tags(info.get("tags")))


def _tags(raw) -> list[str]:
    """`info.tags` is a comma-separated string in templates and most exports, a list in some."""
    if isinstance(raw, str):
        raw = raw.split(",")
    if not isinstance(raw, list):
        return []
    return sorted({str(x).strip().lower() for x in raw if isinstance(x, (str, int)) and str(x).strip()})


def parse(data: bytes, *, include_info: bool = True, truncated: bool = False) -> ParseResult:
    rows = parse_jsonl(data, truncated=truncated)
    if rows and not any(r.get("template-id") or r.get("templateID") or r.get("template_id")
                        for r in rows):
        raise ParseError("not nuclei output: no line has a template-id")
    items, scanned = [], set()
    for r in rows:
        it = _one(r)
        if it is None:
            continue
        scanned |= hosts_of(it.host, it.ip_address)
        if it.severity == "INFO" and not include_info:
            continue
        items.append(it)
    return ParseResult(items=items, scanned_hosts=scanned, tool="nuclei")
