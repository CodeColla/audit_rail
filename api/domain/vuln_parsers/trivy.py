"""Trivy JSON (`--format json`, schema v2) → VulnItems, one per (vulnerability, package), plus
misconfigurations. The "host" is the scanned artifact (image reference, filesystem, SBOM)."""

from __future__ import annotations

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, excerpt, hosts_of, parse_json, severity_word, to_float)


def _cvss(v: dict) -> tuple[float | None, str | None]:
    best: tuple[float | None, str | None] = (None, None)
    for vendor in ("nvd", "redhat", "ghsa"):
        c = (v.get("CVSS") or {}).get(vendor) or {}
        score = to_float(c.get("V3Score")) or to_float(c.get("V2Score"))
        if score is not None:
            return score, c.get("V3Vector") or c.get("V2Vector")
    for c in (v.get("CVSS") or {}).values():
        if isinstance(c, dict):
            score = to_float(c.get("V3Score"))
            if score is not None:
                return score, c.get("V3Vector")
    return best


def parse(data: bytes, *, include_info: bool = True) -> ParseResult:
    doc = parse_json(data)
    if not isinstance(doc, dict) or not ("Results" in doc or "SchemaVersion" in doc):
        raise ParseError("not a Trivy JSON report: expected SchemaVersion and Results")
    artifact = doc.get("ArtifactName") or "artifact"
    items: list[VulnItem] = []
    for res in doc.get("Results") or []:
        target = res.get("Target") or artifact
        for v in res.get("Vulnerabilities") or []:
            sev = severity_word(v.get("Severity")) or "INFO"
            if sev == "INFO" and not include_info:
                continue
            vid = v.get("VulnerabilityID") or "unknown"
            pkg = v.get("PkgName") or v.get("PkgID") or ""
            score, vector = _cvss(v)
            fixed = v.get("FixedVersion")
            remediation = (f"Upgrade {pkg} from {v.get('InstalledVersion') or '?'} to {fixed}."
                           if fixed else "No fixed version published yet; mitigate or accept.")
            items.append(VulnItem(
                title=f"{vid} in {pkg}" + (f": {v['Title']}" if v.get("Title") else ""),
                severity=sev, rule_source="trivy", rule_id=f"{vid}:{pkg}",
                cve_ids=cves_in(vid), cvss_score=score, cvss_vector=vector,
                host=artifact, ip_address=None, port=None, protocol=None, url=None,
                description=v.get("Description"), remediation=remediation,
                raw_excerpt=excerpt({"target": target, "package": pkg,
                                     "installed": v.get("InstalledVersion"), "fixed": fixed,
                                     "url": v.get("PrimaryURL")})))
        for m in res.get("Misconfigurations") or []:
            if (m.get("Status") or "FAIL").upper() != "FAIL":
                continue
            sev = severity_word(m.get("Severity")) or "INFO"
            if sev == "INFO" and not include_info:
                continue
            mid = m.get("ID") or m.get("AVDID") or "misconfig"
            items.append(VulnItem(
                title=f"{mid}: {m.get('Title') or 'misconfiguration'}", severity=sev,
                rule_source="trivy", rule_id=f"{mid}:{target}", cve_ids=[], cvss_score=None,
                cvss_vector=None, host=artifact, ip_address=None, port=None, protocol=None,
                url=None, description=m.get("Description") or m.get("Message"),
                remediation=m.get("Resolution"), raw_excerpt=excerpt(m.get("Message"))))
    return ParseResult(items=items, scanned_hosts=hosts_of(artifact), tool="Trivy",
                       meta={"artifact": artifact, "artifact_type": doc.get("ArtifactType")})
