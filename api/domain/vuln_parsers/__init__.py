"""Scanner report parsers (#69). Pure functions: bytes in, `ParseResult` out, no database.

`parse(fmt, data)` dispatches; `detect(filename, data)` guesses the format for `fmt="auto"`.
#70's Nessus and OpenVAS API connectors reuse `nessus.parse` / `openvas.parse` directly.
"""

from __future__ import annotations

import json
import re

from api.domain.vuln_parsers import burp, naabu, nessus, nmap, nuclei, openvas, sarif, trivy
from api.domain.vuln_parsers._common import ParseError, ParseResult, expand
from api.domain.vuln_parsers.tabular import parse_csv, parse_json_generic

#: format key → (parser, vuln_scans.source, rule_source, label)
FORMATS: dict[str, tuple] = {
    "nessus":  (nessus.parse, "IMPORT_NESSUS", "nessus", "Nessus (.nessus)"),
    "openvas": (openvas.parse, "IMPORT_OPENVAS", "openvas", "OpenVAS / Greenbone XML"),
    "burp":    (burp.parse, "IMPORT_BURP", "burp", "Burp Suite XML"),
    "nmap":    (nmap.parse, "IMPORT_NMAP", "nmap", "Nmap XML"),
    "nuclei":  (nuclei.parse, "IMPORT_NUCLEI", "nuclei", "nuclei JSONL"),
    "naabu":   (naabu.parse, "IMPORT_NAABU", "naabu", "naabu JSONL"),
    "trivy":   (trivy.parse, "IMPORT_TRIVY", "trivy", "Trivy JSON"),
    "sarif":   (sarif.parse, "IMPORT_SARIF", "sarif", "SARIF"),
    "csv":     (parse_csv, "IMPORT_CSV", "csv", "CSV"),
    "json":    (parse_json_generic, "IMPORT_JSON", "json", "Generic JSON"),
}

_XML_ROOT = re.compile(rb"<(?!\?|!)([A-Za-z_][\w.\-]*)")


def detect(filename: str | None, data: bytes) -> str:
    """Best guess from the extension and the first bytes. Raises ParseError if unsure."""
    name = (filename or "").lower()
    for ext in (".gz", ".zip"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    if name.endswith(".nessus"):
        return "nessus"
    if name.endswith(".sarif") or name.endswith(".sarif.json"):
        return "sarif"
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith(b"<"):
        m = _XML_ROOT.search(head)
        root = m.group(1).decode() if m else ""
        return {"NessusClientData_v2": "nessus", "nmaprun": "nmap", "issues": "burp",
                "report": "openvas", "get_reports_response": "openvas"}.get(root) or _unknown()
    if head.startswith(b"{") or head.startswith(b"["):
        first_line = head.split(b"\n", 1)[0]
        try:
            doc = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            doc = None
        if isinstance(doc, dict):
            if isinstance(doc.get("runs"), list):
                return "sarif"
            if "SchemaVersion" in doc or "ArtifactName" in doc:
                return "trivy"
            return "json"
        sample = first_line if doc is None else json.dumps(doc[0] if isinstance(doc, list) and doc else {}).encode()
        if b"template-id" in sample or b"templateID" in sample:
            return "nuclei"
        if doc is None and b'"port"' in sample and (b'"ip"' in sample or b'"host"' in sample):
            return "naabu"
        if isinstance(doc, list):
            return "json"
        return _unknown()
    if name.endswith(".csv") or b"," in head.split(b"\n", 1)[0]:
        return "csv"
    return _unknown()


def _unknown() -> str:
    raise ParseError("could not tell which scanner produced this file — choose the format")


def parse(fmt: str, data: bytes, *, filename: str | None = None,
          include_info: bool = True) -> tuple[str, ParseResult]:
    """(format actually used, result). `fmt="auto"` detects it."""
    data = expand(data)
    if fmt == "auto":
        fmt = detect(filename, data)
    if fmt not in FORMATS:
        raise ParseError(f"unknown format {fmt!r}; expected one of {', '.join(FORMATS)}")
    return fmt, FORMATS[fmt][0](data, include_info=include_info)


__all__ = ["FORMATS", "ParseError", "ParseResult", "detect", "parse"]
