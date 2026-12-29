"""naabu JSONL (`-json`) → one INFO item per open port."""

from __future__ import annotations

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, hosts_of, is_ip, parse_jsonl, to_port)


def parse(data: bytes, *, include_info: bool = True, truncated: bool = False) -> ParseResult:
    rows = parse_jsonl(data, truncated=truncated)
    items, scanned = [], set()
    for r in rows:
        port = to_port(r.get("port"))
        if isinstance(r.get("port"), dict):          # naabu v2.2+: {"Port": 443, "Protocol": 0}
            port = to_port(r["port"].get("Port"))
        ip = r.get("ip")
        host = r.get("host")
        if host and is_ip(host):
            ip, host = ip or host, None
        if port is None or not (host or ip):
            continue
        scanned |= hosts_of(host, ip)
        proto = str(r.get("protocol") or "tcp").lower()
        if proto not in ("tcp", "udp"):
            proto = "tcp"
        if include_info:
            items.append(VulnItem(
                title=f"Open port {port}/{proto}", severity="INFO", rule_source="naabu",
                rule_id="open-port", cve_ids=[], cvss_score=None, cvss_vector=None, host=host,
                ip_address=ip, port=port, protocol=proto, url=None,
                description=f"naabu found {port}/{proto} open.",
                remediation="Confirm the service is needed and restricted to the networks that "
                            "must reach it.", raw_excerpt=None))
    if rows and not scanned:
        raise ParseError("not naabu output: no line names a host or ip and a port")
    return ParseResult(items=items, scanned_hosts=scanned, tool="naabu")
