"""SARIF 2.1.0 (SAST/DAST/IaC tools: Semgrep, CodeQL, ZAP, Checkov…) → VulnItems.

Severity: a rule's `security-severity` property (a CVSS-like score, GitHub's convention) when
present, else the result/rule `level` (error → HIGH, warning → MEDIUM, note → LOW, none → INFO).
The "host" is the repository (versionControlProvenance) when the run names one; the URL is
the file path, so the line number moving does not make a new finding.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from api.domain.vulnerabilities import VulnItem
from api.domain.vuln_parsers._common import (
    ParseError, ParseResult, cves_in, cvss_band, excerpt, hosts_of, parse_json, to_float)

LEVEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}


def _text(obj) -> str | None:
    if isinstance(obj, dict):
        return obj.get("text") or obj.get("markdown")
    return None


def parse(data: bytes, *, include_info: bool = True) -> ParseResult:
    doc = parse_json(data)
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise ParseError("not a SARIF log: expected a top-level `runs` array")
    items: list[VulnItem] = []
    scanned: set[str] = set()
    tools: list[str] = []
    for run in doc["runs"]:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = driver.get("name") or "sarif"
        tools.append(tool)
        rules = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        repo = None
        for vcp in run.get("versionControlProvenance") or []:
            uri = vcp.get("repositoryUri")
            if uri:
                parts = urlsplit(uri)
                repo = ((parts.netloc + parts.path).strip("/") or uri).lower()
                break
        if repo:
            scanned |= hosts_of(repo)
        for res in run.get("results") or []:
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or "rule"
            rule = rules.get(rid) or {}
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            score = to_float(props.get("security-severity"))
            level = (res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                     or "warning").lower()
            sev = cvss_band(score) if score is not None else LEVEL.get(level, "MEDIUM")
            if sev == "INFO" and not include_info:
                continue
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri")
            line = (loc.get("region") or {}).get("startLine")
            msg = _text(res.get("message"))
            title = _text(rule.get("shortDescription")) or msg or rid
            desc = "\n\n".join(x for x in (msg, _text(rule.get("fullDescription"))) if x) or None
            if uri:
                desc = f"{uri}" + (f":{line}" if line else "") + "\n\n" + (desc or "")
            items.append(VulnItem(
                title=str(title)[:300], severity=sev, rule_source="sarif",
                rule_id=f"{tool}:{rid}", cve_ids=cves_in(rid, *(props.get("tags") or []), msg),
                cvss_score=score, cvss_vector=None, host=repo, ip_address=None, port=None,
                protocol=None, url=uri, description=desc,
                remediation=_text(rule.get("help")), raw_excerpt=excerpt(msg)))
    return ParseResult(items=items, scanned_hosts=scanned, tool=", ".join(dict.fromkeys(tools)))
