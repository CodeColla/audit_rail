"""CSV and generic JSON imports: any tool's export reshaped into named columns.

Columns (case-insensitive; spaces, dashes and dots read as underscores), with aliases:

  title (name, vulnerability, issue, finding, plugin_name)       required
  severity (risk, risk_factor, priority, level)                  word or CVSS score; default INFO
  host (hostname, fqdn, asset, target)   ip (ip_address, address)   port   protocol (proto)
  cve (cves, cve_ids)   cvss (cvss_score, cvss3_base_score)   cvss_vector
  description (synopsis, details)   remediation (solution, fix, recommendation)
  url (uri, location, matched_at)   rule_id (plugin_id, id, check_id, template_id)

Generic JSON is a list of such objects, or an object holding one under `vulnerabilities`,
`findings`, `issues`, `results` or `items`.
"""

from __future__ import annotations

import csv
import io
import re

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, excerpt, hosts_of, is_ip, parse_json, severity_word,
    split_host, to_float, to_port)

ALIASES = {
    "title": ("title", "name", "vulnerability", "vulnerability_name", "issue", "finding",
              "plugin_name", "summary"),
    "severity": ("severity", "risk", "risk_factor", "priority", "level", "risk_rating"),
    "host": ("host", "hostname", "fqdn", "asset", "target", "dns_name"),
    "ip": ("ip", "ip_address", "address", "host_ip"),
    "port": ("port", "port_number"),
    "protocol": ("protocol", "proto"),
    "cve": ("cve", "cves", "cve_ids", "cve_id"),
    "cvss": ("cvss", "cvss_score", "cvss3_base_score", "cvss_base_score", "score"),
    "cvss_vector": ("cvss_vector", "cvss3_vector", "vector"),
    "description": ("description", "synopsis", "details", "detail"),
    "remediation": ("remediation", "solution", "fix", "recommendation", "resolution"),
    "url": ("url", "uri", "location", "matched_at", "endpoint"),
    "rule_id": ("rule_id", "plugin_id", "pluginid", "id", "check_id", "template_id", "rule"),
}
_JSON_KEYS = ("vulnerabilities", "findings", "issues", "results", "items")


def _norm(key) -> str:
    return re.sub(r"[\s\-.]+", "_", str(key).strip().lower())


def _pick(row: dict, field: str):
    for alias in ALIASES[field]:
        v = row.get(alias)
        if v not in (None, ""):
            return v
    return None


def _item(row: dict, source: str, n: int) -> VulnItem:
    row = {_norm(k): v for k, v in row.items()}
    title = _pick(row, "title")
    if not title or not str(title).strip():
        raise ParseError(f"row {n} has no title (columns: title, name or vulnerability)")
    raw_host = _pick(row, "host")
    host, port_from_host, url_from_host = split_host(str(raw_host)) if raw_host else (None, None, None)
    ip = _pick(row, "ip")
    if host and is_ip(host):
        ip, host = ip or host, None
    cves = _pick(row, "cve")
    cve_list = cves_in(*(cves if isinstance(cves, list) else [cves]))
    sev_raw = _pick(row, "severity")
    sev = severity_word(sev_raw)
    if sev_raw not in (None, "") and sev is None:
        raise ParseError(f"row {n}: severity {sev_raw!r} is not critical, high, medium, low, "
                         "info or a CVSS score")
    rid = _pick(row, "rule_id")
    return VulnItem(
        title=str(title).strip()[:500], severity=sev or "INFO", rule_source=source,
        rule_id=str(rid).strip() if rid not in (None, "") else None, cve_ids=cve_list,
        cvss_score=to_float(_pick(row, "cvss")), cvss_vector=_pick(row, "cvss_vector"),
        host=host, ip_address=str(ip).strip() if ip else None,
        port=to_port(_pick(row, "port")) or port_from_host,
        protocol=(str(_pick(row, "protocol") or "").lower() or None),
        url=_pick(row, "url") or url_from_host,
        description=_pick(row, "description"), remediation=_pick(row, "remediation"),
        raw_excerpt=excerpt({k: v for k, v in row.items() if v not in (None, "")}))


def _result(items: list[VulnItem], include_info: bool, tool: str) -> ParseResult:
    scanned: set[str] = set()
    for it in items:
        scanned |= hosts_of(it.host, it.ip_address)
    if not include_info:
        items = [i for i in items if i.severity != "INFO"]
    return ParseResult(items=items, scanned_hosts=scanned, tool=tool)


def parse_csv(data: bytes, *, include_info: bool = True) -> ParseResult:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseError("the CSV is not UTF-8 text") from None
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ParseError("the CSV has no header row")
    heads = {_norm(h) for h in reader.fieldnames if h}
    if not heads & set(ALIASES["title"]):
        raise ParseError("the CSV needs a title column (title, name or vulnerability)")
    items = [_item(r, "csv", n) for n, r in enumerate(reader, 2)
             if any((v or "").strip() for v in r.values() if isinstance(v, str))]
    return _result(items, include_info, "CSV import")


def parse_json_generic(data: bytes, *, include_info: bool = True) -> ParseResult:
    doc = parse_json(data)
    rows = doc
    if isinstance(doc, dict):
        rows = next((doc[k] for k in _JSON_KEYS if isinstance(doc.get(k), list)), None)
    if not isinstance(rows, list):
        raise ParseError("expected a JSON array of findings, or an object with a "
                         "`vulnerabilities`/`findings` array")
    items = [_item(r, "json", n) for n, r in enumerate(rows, 1) if isinstance(r, dict)]
    return _result(items, include_info, "JSON import")
