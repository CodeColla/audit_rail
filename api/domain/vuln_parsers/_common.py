"""Shared helpers for the scanner-report parsers (#69). Pure: no database, no I/O.

Every parser here reads a file a user uploaded, so XML goes through `defusedxml` only. Its
defaults refuse entity declarations (billion laughs) and external entities or DTD fetches
(XXE); a plain `<!DOCTYPE nmaprun>` without entities is allowed, because Nmap writes one.
"""

from __future__ import annotations

import gzip
import html
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import defusedxml
from defusedxml import ElementTree as DET

from api.domain.vulnerabilities import SEVERITIES, VulnItem, strip_nul

#: Decompressed size cap for a .gz/.zip upload, so a small compressed bomb cannot exhaust memory.
MAX_EXPANDED_BYTES = 200 * 1024 * 1024
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_TAG = re.compile(r"<[^>]+>")


class ParseError(ValueError):
    """The file is not a report this parser understands, or is unsafe. Shown to the user."""


@dataclass
class ParseResult:
    items: list[VulnItem]
    #: Every host (name and address) the report says was scanned, findings or not. Drives the
    #: re-scan auto-close rule: only these hosts can have a missing finding closed.
    scanned_hosts: set[str] = field(default_factory=set)
    tool: str = ""
    meta: dict = field(default_factory=dict)


def expand(data: bytes) -> bytes:
    """Unwrap a .gz or single-report .zip (real Nessus/OpenVAS exports often exceed 25 MB raw)."""
    if data[:2] == b"\x1f\x8b":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
                out = g.read(MAX_EXPANDED_BYTES + 1)
        except (OSError, EOFError) as e:
            raise ParseError(f"the .gz file could not be read ({e.__class__.__name__})") from None
        if len(out) > MAX_EXPANDED_BYTES:
            raise ParseError("the compressed report expands beyond 200 MB")
        return out
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                members = [m for m in z.infolist() if not m.is_dir()]
                if len(members) != 1:
                    raise ParseError("a .zip upload must contain exactly one report file")
                if members[0].file_size > MAX_EXPANDED_BYTES:
                    raise ParseError("the compressed report expands beyond 200 MB")
                with z.open(members[0]) as f:
                    return f.read(MAX_EXPANDED_BYTES + 1)
        except zipfile.BadZipFile:
            raise ParseError("the .zip file could not be read") from None
    return data


def parse_xml(data: bytes):
    """Root element of an uploaded XML file. Unsafe constructs and syntax errors are ParseError."""
    try:
        return DET.fromstring(data, forbid_dtd=False, forbid_entities=True, forbid_external=True)
    except defusedxml.DefusedXmlException as e:
        raise ParseError(f"refused unsafe XML ({e.__class__.__name__}): entity declarations and "
                         "external references are not allowed in uploaded reports") from None
    except (DET.ParseError, ValueError) as e:
        raise ParseError(f"not well-formed XML: {e}") from None


def parse_json(data: bytes):
    try:
        return strip_nul(json.loads(data.decode("utf-8-sig")))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ParseError(f"not valid JSON: {e.__class__.__name__}") from None


def parse_jsonl(data: bytes, *, truncated: bool = False) -> list[dict]:
    """JSON Lines, or a JSON array of objects (nuclei's -json-export writes an array).

    `truncated`: the producer cut the output at a size limit (the bundled runner does at
    RESULT_LIMIT), so the last line may be a fragment. It is dropped instead of failing the
    whole file; a bad line anywhere else is still an error."""
    try:
        text = data.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        raise ParseError("not UTF-8 text") from None
    if not text:
        return []
    if text.startswith("["):
        rows = parse_json(text.encode())
        if not isinstance(rows, list):
            raise ParseError("expected a JSON array of results")
        return [r for r in rows if isinstance(r, dict)]
    out = []
    lines = text.splitlines()
    for n, line in enumerate(lines, 1):
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            if truncated and n == len(lines):
                break
            raise ParseError(f"line {n} is not valid JSON") from None
        if isinstance(row, dict):
            out.append(strip_nul(row))
    return out


def text_of(el, path: str | None = None) -> str | None:
    node = el.find(path) if path else el
    if node is None or node.text is None:
        return None
    value = node.text.strip()
    return value or None


def strip_html(value: str | None) -> str | None:
    if not value:
        return None
    out = html.unescape(_TAG.sub(" ", value))
    out = re.sub(r"[ \t]+", " ", out)
    out = re.sub(r"\n\s*\n+", "\n\n", out).strip()
    return out or None


def cves_in(*values) -> list[str]:
    found: set[str] = set()
    for v in values:
        if v:
            found.update(m.upper() for m in _CVE.findall(str(v)))
    return sorted(found)


def to_float(value) -> float | None:
    try:
        f = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return f if 0 <= f <= 10 else None


def to_port(value) -> int | None:
    try:
        p = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return p if 0 < p <= 65535 else None


def cvss_band(score: float | None) -> str:
    """CVSS v3 qualitative bands (FIRST): 9.0+ critical, 7.0+ high, 4.0+ medium, >0 low."""
    if score is None or score <= 0:
        return "INFO"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


_WORDS = {
    "critical": "CRITICAL", "crit": "CRITICAL", "urgent": "CRITICAL",
    "high": "HIGH", "important": "HIGH", "error": "HIGH",
    "medium": "MEDIUM", "moderate": "MEDIUM", "med": "MEDIUM", "warning": "MEDIUM",
    "low": "LOW", "minor": "LOW", "note": "LOW",
    "info": "INFO", "informational": "INFO", "information": "INFO", "none": "INFO",
    "log": "INFO", "debug": "INFO", "unknown": "INFO", "negligible": "INFO",
}


def severity_word(value) -> str | None:
    """A severity word in any common spelling, or a CVSS score, as one of SEVERITIES."""
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    if s.upper() in SEVERITIES:
        return s.upper()
    word = _WORDS.get(s.lower())
    if word:
        return word
    score = to_float(s)
    return cvss_band(score) if score is not None else None


def split_host(value: str | None) -> tuple[str | None, int | None, str | None]:
    """`https://h:8443/p`, `h:22` or `h` → (host, port, url-or-None)."""
    if not value:
        return None, None, None
    v = value.strip()
    if "://" in v:
        parts = urlsplit(v)
        port = parts.port or {"https": 443, "http": 80}.get(parts.scheme)
        return parts.hostname, port, v if parts.scheme in ("http", "https") else None
    if v.count(":") == 1:
        h, _, p = v.partition(":")
        return h or None, to_port(p), None
    return v, None, None


def is_ip(value: str | None) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


def excerpt(value) -> str | None:
    if value is None:
        return None
    s = value if isinstance(value, str) else json.dumps(value, sort_keys=True, default=str)
    return s[:4000] or None


def hosts_of(*values) -> set[str]:
    return {v.strip().lower() for v in values if v and v.strip()}
