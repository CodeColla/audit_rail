"""Vulnerability scanner plumbing shared by the Nessus and OpenVAS connectors (#70).

- `ParsedVuln` mirrors #69's frozen `VulnItem` contract (PLAN.md §5.6) field for field, so a
  parsed finding converts to #69's type without any mapping, and `compute_fingerprint` is the
  same formula #69 dedupes its register on. Findings that #70 lists on the connection page
  and findings #69 files in the register therefore agree on what "the same finding" means.
- `parse_nessus_xml` / `parse_openvas_xml` are pure functions over hardened `lxml.etree`
  (scanner output is attacker-influenced: a scanned host controls banners and plugin output).
- `try_ingest_to_vm` hands findings to #69's register when #69 is installed, and is a quiet
  no-op until then; the connectors work standalone either way.
"""

from __future__ import annotations

import dataclasses
import hashlib
import importlib
import re
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlsplit

from lxml import etree

from api.core.logging import logger
from api.integrations.base import ConnectorError

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}      # INFO=0 … CRITICAL=4

#: Large enough for a real multi-thousand-host export, small enough that a hostile or broken
#: server cannot exhaust the API process (which also serves users) with one response.
MAX_XML_BYTES = 50 * 1024 * 1024
MAX_EXCERPT = 4096          # vulnerability_occurrences.raw_excerpt CHECK in #69
MAX_TEXT = 8000

_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
_START_TAG = re.compile(rb"<[A-Za-z_]")
_DECLARATION = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.I)


@dataclass
class ParsedVuln:
    title: str
    severity: str
    rule_source: str
    rule_id: str | None
    cve_ids: list[str]
    cvss_score: float | None
    cvss_vector: str | None
    host: str | None
    ip_address: str | None
    port: int | None
    protocol: str | None
    url: str | None
    description: str | None
    remediation: str | None
    raw_excerpt: str | None
    integration_host_id: str | None = None

    @property
    def fingerprint(self) -> str:
        return compute_fingerprint(self.host, self.ip_address, self.port, self.protocol,
                                   self.rule_source, self.rule_id, self.cve_ids, self.url)

    def public(self) -> dict:
        """What the connection page and the evidence payload show. No raw_excerpt: plugin
        output can be long and is already kept, bounded, for #69's occurrences."""
        d = dataclasses.asdict(self)
        d.pop("raw_excerpt", None)
        d.pop("integration_host_id", None)
        d["fingerprint"] = self.fingerprint
        return d


def compute_fingerprint(host: str | None, ip_address: str | None, port: int | None,
                        protocol: str | None, rule_source: str, rule_id: str | None,
                        cve_ids: Iterable[str] | None, url: str | None) -> str:
    """sha256(lower(host or ip) | port | protocol | rule_source | (rule_id or sorted(cve_ids))
    | url-path), exactly as PLAN.md §5.6 freezes it for #69."""
    who = (host or ip_address or "").strip().lower()
    rule = (rule_id or "").strip() or ",".join(sorted({c.strip().upper() for c in cve_ids or ()
                                                       if c and c.strip()}))
    path = urlsplit(url).path if url else ""
    parts = [who, "" if port is None else str(port), (protocol or "").strip().lower(),
             (rule_source or "").strip().lower(), rule, path]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


def severity_counts(items: Iterable[ParsedVuln]) -> dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for v in items:
        out[v.severity] = out.get(v.severity, 0) + 1
    return out


def sort_key(v: ParsedVuln) -> tuple:
    return (-_RANK.get(v.severity, 0), -(v.cvss_score or 0.0), v.title.lower(),
            (v.host or v.ip_address or ""), v.port or 0, v.fingerprint)


def dedupe(items: Iterable[ParsedVuln]) -> list[ParsedVuln]:
    """One finding per fingerprint, keeping the worst severity and score seen and the union of
    CVEs. Used within one scan (a plugin reported twice) and across scans of a sync."""
    by_fp: dict[str, ParsedVuln] = {}
    for v in items:
        fp = v.fingerprint
        cur = by_fp.get(fp)
        if cur is None:
            by_fp[fp] = dataclasses.replace(v, cve_ids=sorted(set(v.cve_ids)))
            continue
        if _RANK[v.severity] > _RANK[cur.severity]:
            cur.severity = v.severity
        if v.cvss_score is not None and (cur.cvss_score is None or v.cvss_score > cur.cvss_score):
            cur.cvss_score, cur.cvss_vector = v.cvss_score, v.cvss_vector or cur.cvss_vector
        cur.cve_ids = sorted(set(cur.cve_ids) | set(v.cve_ids))
        for attr in ("description", "remediation", "raw_excerpt", "host", "ip_address"):
            if not getattr(cur, attr) and getattr(v, attr):
                setattr(cur, attr, getattr(v, attr))
    return sorted(by_fp.values(), key=sort_key)


def findings_digest(items: list[ParsedVuln]) -> list[dict]:
    """One row per rule (plugin / NVT) with the number of hosts it was found on, worst first:
    the "top findings" an auditor reads, rather than one row per host."""
    hosts: dict[str, set] = {}
    by_rule: dict[tuple, ParsedVuln] = {}
    for v in items:
        key = (v.rule_id or v.title, v.title)
        hosts.setdefault(key, set()).add(v.ip_address or v.host or "?")
        cur = by_rule.get(key)
        if cur is None or sort_key(v) < sort_key(cur):
            by_rule[key] = v
    rows = [{"title": v.title, "severity": v.severity, "rule_id": v.rule_id,
             "cvss_score": v.cvss_score, "cve_ids": v.cve_ids, "hosts": len(hosts[k])}
            for k, v in by_rule.items()]
    rows.sort(key=lambda r: (-_RANK[r["severity"]], -(r["cvss_score"] or 0),
                             -r["hosts"], r["title"].lower()))
    return rows


# ── hardened XML ────────────────────────────────────────────────────────────────────────

def _parser(**extra) -> etree.XMLParser:
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False,
                           dtd_validation=False, huge_tree=False, remove_comments=True,
                           remove_pis=True, **extra)


def reject_declarations(data: bytes, what: str) -> None:
    """A DOCTYPE can only appear before the root element, so the prolog is all that needs
    looking at (a CDATA section in plugin output may legitimately quote `<!DOCTYPE html>`)."""
    m = _START_TAG.search(data)
    prolog = data[: m.start()] if m else data
    if _DECLARATION.search(prolog):
        raise ConnectorError("PARSE", f"the {what} declares a DTD or entities, which is not "
                                      "accepted (possible XXE / entity-expansion payload)")


def parse_xml(data: bytes | str, what: str = "XML document",
              max_bytes: int = MAX_XML_BYTES) -> etree._Element:
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > max_bytes:
        raise ConnectorError("PARSE", f"the {what} is larger than {max_bytes // (1024 * 1024)} MB")
    if not data.strip():
        raise ConnectorError("PARSE", f"the {what} is empty")
    reject_declarations(data, what)
    try:
        root = etree.fromstring(data, _parser())
    except etree.XMLSyntaxError:
        raise ConnectorError("PARSE", f"the {what} is not well-formed XML") from None
    if root is None:
        raise ConnectorError("PARSE", f"the {what} is empty")
    info = root.getroottree().docinfo
    if info.doctype or info.internalDTD is not None:
        raise ConnectorError("PARSE", f"the {what} declares a DTD, which is not accepted")
    return root


def _text(el, tag: str) -> str | None:
    if el is None:
        return None
    child = el.find(tag)
    if child is None or child.text is None:
        return None
    value = child.text.strip()
    return value or None


def _clip(value: str | None, n: int = MAX_TEXT) -> str | None:
    if not value:
        return None
    value = value.strip()
    return value if len(value) <= n else value[: n - 1] + "…"


def _float(value) -> float | None:
    try:
        f = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if f != f or f < 0:          # NaN or negative
        return None
    return round(min(f, 10.0), 1)


def _port(value) -> int | None:
    try:
        p = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return p if 0 < p <= 65535 else None


def _is_ip(value: str | None) -> bool:
    if not value:
        return False
    import ipaddress
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _cves(values: Iterable[str | None]) -> list[str]:
    out: set[str] = set()
    for v in values:
        for m in _CVE.findall(v or ""):
            out.add(m.upper())
    return sorted(out)


# ── Nessus (.nessus v2) ─────────────────────────────────────────────────────────────────

_NESSUS_SEVERITY = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH", "4": "CRITICAL"}
_RISK_FACTOR = {"none": "INFO", "info": "INFO", "low": "LOW", "medium": "MEDIUM",
                "high": "HIGH", "critical": "CRITICAL"}


def parse_nessus_xml(xml_bytes: bytes | str, *, max_bytes: int = MAX_XML_BYTES) -> list[ParsedVuln]:
    root = parse_xml(xml_bytes, "Nessus report", max_bytes)
    if root.tag != "NessusClientData_v2" and root.find(".//ReportHost") is None:
        raise ConnectorError("PARSE", "the file is not a .nessus (NessusClientData_v2) report")
    out: list[ParsedVuln] = []
    for rh in root.iter("ReportHost"):
        props = {t.get("name"): (t.text or "").strip()
                 for t in rh.findall("./HostProperties/tag") if t.get("name")}
        name = (rh.get("name") or "").strip()
        ip = props.get("host-ip") or (name if _is_ip(name) else None)
        host = props.get("host-fqdn") or props.get("hostname") or props.get("netbios-name") \
            or (name if name and not _is_ip(name) else None)
        for item in rh.iter("ReportItem"):
            sev = _NESSUS_SEVERITY.get((item.get("severity") or "").strip())
            if sev is None:
                sev = _RISK_FACTOR.get((_text(item, "risk_factor") or "").lower(), "INFO")
            v3 = _float(_text(item, "cvss3_base_score"))
            v2 = _float(_text(item, "cvss_base_score"))
            score = v3 if v3 is not None else v2
            vector = _text(item, "cvss3_vector") if v3 is not None else _text(item, "cvss_vector")
            cves = _cves(c.text for c in item.findall("cve"))
            protocol = (item.get("protocol") or "").strip().lower() or None
            title = item.get("pluginName") or _text(item, "plugin_name") or _text(item, "synopsis") \
                or f"Nessus plugin {item.get('pluginID')}"
            description = _text(item, "description") or _text(item, "synopsis")
            out.append(ParsedVuln(
                title=_clip(title, 500), severity=sev, rule_source="nessus",
                rule_id=(item.get("pluginID") or "").strip() or None, cve_ids=cves,
                cvss_score=score, cvss_vector=_clip(vector, 200), host=_clip(host, 255),
                ip_address=_clip(ip, 64), port=_port(item.get("port")), protocol=protocol,
                url=None, description=_clip(description), remediation=_clip(_text(item, "solution")),
                raw_excerpt=_clip(_text(item, "plugin_output"), MAX_EXCERPT)))
    return out


def nessus_report_meta(xml_bytes: bytes | str) -> dict:
    """Policy name and host count from the same document, for the scan record."""
    root = parse_xml(xml_bytes, "Nessus report")
    report = root.find("Report")
    return {"report_name": report.get("name") if report is not None else None,
            "hosts": len(root.findall(".//ReportHost"))}


# ── OpenVAS / GVM (report format "XML") ──────────────────────────────────────────────────

_THREAT = {"high": "HIGH", "medium": "MEDIUM", "low": "LOW", "log": "INFO", "critical": "CRITICAL"}
_SKIP_THREATS = {"false positive", "debug"}


def _tags(value: str | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (value or "").split("|"):
        k, sep, v = part.partition("=")
        if sep and k.strip():
            out[k.strip()] = v.strip()
    return out


def _openvas_port(value: str | None) -> tuple[int | None, str | None]:
    """'443/tcp' → (443, 'tcp'); 'general/tcp' → (None, 'tcp'); 'package' → (None, None)."""
    if not value:
        return None, None
    num, _, proto = value.strip().partition("/")
    return _port(num), (proto.strip().lower() or None)


def parse_openvas_xml(xml_bytes: bytes | str, *, max_bytes: int = MAX_XML_BYTES) -> list[ParsedVuln]:
    """Accepts a `get_reports_response` (GMP) or a downloaded XML report (root `report`)."""
    return parse_openvas_element(parse_xml(xml_bytes, "OpenVAS report", max_bytes))


def parse_openvas_element(root) -> list[ParsedVuln]:
    """The same, over an element already parsed by the hardened parser (a GMP response)."""
    if root.tag not in ("get_reports_response", "report") and root.find(".//report") is None:
        raise ConnectorError("PARSE", "the document is not an OpenVAS / GVM XML report")
    out: list[ParsedVuln] = []
    for res in root.iter("result"):
        # Results also appear nested as <delta>/<override> context in some exports; a real
        # finding always carries an NVT.
        nvt = res.find("nvt")
        if nvt is None:
            continue
        threat = (_text(res, "threat") or "").lower()
        if threat in _SKIP_THREATS:
            continue
        score = _float(_text(res, "severity"))
        vector = None
        sevs = nvt.find("severities")
        if sevs is not None:
            sev_el = sevs.find("severity")
            if sev_el is not None:
                vector = _text(sev_el, "value")
                if score is None:
                    score = _float(_text(sev_el, "score")) or _float(sevs.get("score"))
        tags = _tags(_text(nvt, "tags"))
        if not vector:
            vector = tags.get("cvss_base_vector")
        if score is None:
            score = _float(_text(nvt, "cvss_base"))
        sev = severity_from_cvss(score) or _THREAT.get(threat, "INFO")
        if threat == "log":
            sev = "INFO"
        host_el = res.find("host")
        ip = (host_el.text or "").strip() if host_el is not None and host_el.text else None
        hostname = _text(host_el, "hostname") if host_el is not None else None
        if ip and not _is_ip(ip):
            hostname, ip = hostname or ip, None
        port, proto = _openvas_port(_text(res, "port"))
        cves = _cves([r.get("id") for r in nvt.findall("./refs/ref") if (r.get("type") or "").lower() == "cve"]
                     + [_text(nvt, "cve")])
        solution = _text(nvt, "solution") or tags.get("solution")
        description = tags.get("summary") or _text(res, "description")
        title = _text(res, "name") or _text(nvt, "name") or f"OpenVAS NVT {nvt.get('oid')}"
        out.append(ParsedVuln(
            title=_clip(title, 500), severity=sev, rule_source="openvas",
            rule_id=(nvt.get("oid") or "").strip() or None, cve_ids=cves, cvss_score=score,
            cvss_vector=_clip(vector, 200), host=_clip(hostname, 255), ip_address=_clip(ip, 64),
            port=port, protocol=proto, url=None, description=_clip(description),
            remediation=_clip(solution), raw_excerpt=_clip(_text(res, "description"), MAX_EXCERPT)))
    return out


def openvas_report_meta(root) -> dict:
    """Report id, task, scan times and host count from a GMP `get_reports_response` or a
    downloaded report."""
    outer = root if root.tag == "report" else root.find("report")
    if outer is None:
        return {}
    inner = outer.find("report") if outer.find("report") is not None else outer
    task = outer.find("task")
    hosts = {(h.text or "").strip() for h in inner.iter("host") if h.text and h.text.strip()
             and h.getparent() is not None and h.getparent().tag == "result"}
    count = _text(inner.find("hosts"), "count") if inner.find("hosts") is not None else None
    return {"report_id": outer.get("id") or inner.get("id"),
            "task_id": task.get("id") if task is not None else None,
            "task_name": _text(task, "name") if task is not None else None,
            "scan_start": _text(inner, "scan_start"), "scan_end": _text(inner, "scan_end"),
            "scan_status": _text(inner, "scan_run_status"),
            "hosts": int(count) if count and count.isdigit() else len(hosts)}


# ── #69 bridge ──────────────────────────────────────────────────────────────────────────

_VM_MODULE = "api.domain.vulnerabilities"


def vm_module():
    """#69's domain module, or None while #69 is not installed on this server."""
    try:
        return importlib.import_module(_VM_MODULE)
    except ModuleNotFoundError as e:
        if e.name and _VM_MODULE.startswith(e.name):
            return None
        raise


def _to_vm_items(mod, items: Iterable[ParsedVuln]) -> list:
    cls = getattr(mod, "VulnItem")
    names = {f.name for f in dataclasses.fields(cls)} if dataclasses.is_dataclass(cls) else None
    out = []
    for v in items:
        d = dataclasses.asdict(v)
        if names is not None:
            d = {k: d[k] for k in names if k in d}
        out.append(cls(**d))
    return out


def _scan_row(conn, *, tenant_id: str, connector_id: str, source: str, external_scan_id: str,
              scan_name: str, scan_date: str) -> str:
    """Find or create #69's `vuln_scans` row (PLAN.md §5.6), unique per tenant/source/external id.

    Goes through #69's own `find_scan` / `create_scan` when it offers them, so the row gets
    #69's defaults (scope_key = the source, which lets a later sync of the same connector
    close findings it no longer detects). The direct insert is the fallback."""
    mod = vm_module()
    if mod is not None and hasattr(mod, "find_scan") and hasattr(mod, "create_scan"):
        found = mod.find_scan(conn, tenant_id, source, external_scan_id)
        if found:
            return found["id"]
        return mod.create_scan(conn, tenant_id=tenant_id, name=scan_name, source=source,
                               scan_date=scan_date or None, status="COMPLETED",
                               connector_id=connector_id, external_scan_id=external_scan_id)
    from sqlalchemy import select
    from sqlalchemy.dialects.postgresql import insert as pg_insert

    from api.core.database import t
    from api.core.util import now_iso

    vs = t("vuln_scans")
    now = now_iso()
    stmt = pg_insert(vs).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, name=scan_name[:200], source=source,
        connector_id=connector_id, status="COMPLETED", external_scan_id=external_scan_id,
        scan_date=scan_date, finished_at=now, created_at=now
    ).on_conflict_do_nothing()
    conn.execute(stmt)
    return conn.execute(select(vs.c.id).where(
        vs.c.tenant_id == tenant_id, vs.c.source == source,
        vs.c.external_scan_id == external_scan_id)).scalar()


def try_ingest_to_vm(conn, *, tenant_id: str, connector_id: str, source: str,
                     external_scan_id: str, scan_name: str, scan_date: str,
                     items: list[ParsedVuln]) -> dict:
    """File a scan's findings in #69's register. Returns `{"status": "skipped"}` when #69 is
    not installed, `{"status": "ingested", "scan_id", "result"}` when it is. #69 may expose a
    one-call `ingest_external_scan`; otherwise the scan row is found or created here and the
    frozen `ingest(conn, tenant_id=, scan_id=, items=)` is called."""
    mod = vm_module()
    if mod is None or not hasattr(mod, "ingest") or not hasattr(mod, "VulnItem"):
        return {"status": "skipped", "reason": "vulnerability management (#69) is not installed"}
    vm_items = _to_vm_items(mod, items)
    if hasattr(mod, "ingest_external_scan"):
        result = mod.ingest_external_scan(
            conn, tenant_id=tenant_id, connector_id=connector_id, source=source,
            external_scan_id=external_scan_id, scan_name=scan_name, scan_date=scan_date,
            items=vm_items)
        return {"status": "ingested", "scan_id": getattr(result, "scan_id", None),
                "result": _result_dict(result)}
    scan_id = _scan_row(conn, tenant_id=tenant_id, connector_id=connector_id, source=source,
                        external_scan_id=external_scan_id, scan_name=scan_name,
                        scan_date=scan_date)
    result = mod.ingest(conn, tenant_id=tenant_id, scan_id=scan_id, items=vm_items)
    return {"status": "ingested", "scan_id": scan_id, "result": _result_dict(result)}


def _result_dict(result: Any) -> dict:
    if result is None:
        return {}
    if dataclasses.is_dataclass(result):
        return dataclasses.asdict(result)
    if isinstance(result, dict):
        return result
    return {"value": str(result)}


def ingest_from_connector(ctx, *, source: str, external_scan_id: str, scan_name: str,
                          scan_date: str, items: list[ParsedVuln]) -> dict:
    """The connector-side call: a short tenant-scoped transaction of its own (no HTTP inside
    it), only when #69 is present. A failure here is a PARTIAL sync, never a lost scan: the
    findings are still on the connection page and in its evidence."""
    if vm_module() is None:
        return {"status": "skipped", "reason": "vulnerability management (#69) is not installed"}
    from api.core.database import engine, tenant_scope
    tenant_id = ctx.connector["tenant_id"]
    try:
        with tenant_scope(tenant_id), engine.begin() as conn:
            return try_ingest_to_vm(conn, tenant_id=tenant_id, connector_id=ctx.connector["id"],
                                    source=source, external_scan_id=external_scan_id,
                                    scan_name=scan_name, scan_date=scan_date, items=items)
    except Exception as e:  # noqa: BLE001 — #69's failure must not fail the whole sync
        logger.error(f"vulnerability ingest of {source} scan {external_scan_id} failed: {e!r}")
        ctx.error("INTERNAL", f"scan {scan_name!r} was collected but could not be filed in "
                              "Vulnerability Management — see the server log")
        return {"status": "error"}
