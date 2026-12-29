"""#69 — the scan-report parsers: every fixture, the severity mapping of each tool, format
detection, compressed uploads, malformed input, and the XML attacks (XXE, billion laughs) that
must be refused cleanly rather than parsed. Pure: no database."""

import gzip
import io
import re
import zipfile
from pathlib import Path

import pytest

from api.domain import vuln_parsers as vp
from api.domain.vuln_parsers import FORMATS, ParseError, detect, parse
from api.domain.vuln_parsers._common import cvss_band, severity_word

FIX = Path(__file__).resolve().parent / "fixtures" / "vuln"
PARSERS = Path(vp.__file__).resolve().parent


def _load(name: str) -> bytes:
    return (FIX / name).read_bytes()


def _sev(result) -> list[str]:
    return [i.severity for i in result.items]


def _by_rule(result) -> dict:
    return {i.rule_id: i for i in result.items}


# ── every fixture, end to end ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("name, fmt, count, hosts", [
    ("scan1.nessus", "nessus", 5, {"10.20.0.5", "10.20.0.6", "web01.acme.test"}),
    ("scan2.nessus", "nessus", 5, {"10.20.0.5", "10.20.0.6", "web01.acme.test"}),
    ("openvas.xml", "openvas", 4, {"192.168.10.20", "192.168.10.21", "db01.lan"}),
    ("burp.xml", "burp", 3, {"203.0.113.10", "portal.acme.test"}),
    ("nmap.xml", "nmap", 5, {"10.30.0.2", "mail.acme.test"}),
    ("nuclei.jsonl", "nuclei", 4, {"10.40.0.8", "intranet.acme.test"}),
    ("naabu.jsonl", "naabu", 3, {"10.40.0.8", "10.40.0.9", "intranet.acme.test"}),
    ("trivy.json", "trivy", 5, {"registry.acme.test/payments:1.4"}),
    ("sample.sarif", "sarif", 3, {"git.acme.test/payments/api"}),
    ("sample.csv", "csv", 3, {"10.50.0.1", "shop.acme.test"}),
    ("sample.json", "json", 2, {"acme-backups", "ad.acme.test"}),
])
def test_every_fixture_parses_and_is_detected(name, fmt, count, hosts):
    data = _load(name)
    assert detect(name, data) == fmt
    got, res = parse("auto", data, filename=name)
    assert got == fmt
    assert len(res.items) == count
    assert res.scanned_hosts == hosts
    rule_source = FORMATS[fmt][2]
    for item in res.items:
        assert item.title and item.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        assert item.rule_source == rule_source
        assert item.host or item.ip_address
        assert item.raw_excerpt is None or len(item.raw_excerpt) <= 4096
    # an explicit format gives the same answer as detection
    assert len(parse(fmt, data, filename=name)[1].items) == count


def test_detection_works_without_a_helpful_filename():
    for name, fmt in [("scan1.nessus", "nessus"), ("openvas.xml", "openvas"), ("burp.xml", "burp"),
                      ("nmap.xml", "nmap"), ("trivy.json", "trivy"), ("sample.sarif", "sarif"),
                      ("nuclei.jsonl", "nuclei"), ("naabu.jsonl", "naabu")]:
        assert detect("upload.bin", _load(name)) == fmt, name


def test_include_info_false_drops_informational_items():
    _fmt, res = parse("nessus", _load("scan1.nessus"), include_info=False)
    assert "INFO" not in _sev(res) and len(res.items) == 4
    _fmt, res = parse("naabu", _load("naabu.jsonl"), include_info=False)
    assert res.items == []
    # the hosts were still scanned, which is what the rescan auto-close needs to know
    assert "10.40.0.9" in res.scanned_hosts


# ── severity mapping, per tool ──────────────────────────────────────────────────────────

def test_nessus_severity_numbers_and_cves():
    res = parse("nessus", _load("scan1.nessus"))[1]
    rules = _by_rule(res)
    assert rules["156860"].severity == "CRITICAL" and rules["156860"].cve_ids == ["CVE-2021-44228"]
    assert float(rules["156860"].cvss_score) == 10.0
    assert rules["42873"].severity == "MEDIUM"
    assert rules["19506"].severity == "INFO" and rules["19506"].port is None
    assert rules["70658"].severity == "LOW"
    assert rules["99999"].severity == "HIGH" and rules["99999"].port == 3306
    assert rules["156860"].host == "web01.acme.test" and rules["156860"].ip_address == "10.20.0.5"
    assert rules["156860"].remediation


def test_openvas_bands_cvss_and_maps_log_to_info():
    rules = _by_rule(parse("openvas", _load("openvas.xml"))[1])
    by_score = {i.cvss_score: i.severity for i in rules.values()}
    assert by_score[9.8] == "CRITICAL" and by_score[4.3] == "MEDIUM" and by_score[2.6] == "LOW"
    assert [i for i in rules.values() if i.title.startswith("OS Detection")][0].severity == "INFO"


def test_burp_severity_and_tentative_confidence_is_flagged():
    res = parse("burp", _load("burp.xml"))[1]
    assert _sev(res) == ["HIGH", "LOW", "INFO"]
    cookie = [i for i in res.items if "HttpOnly" in i.title][0]
    assert cookie.description.startswith("Burp confidence: Tentative")
    assert res.items[0].url and res.items[0].url.startswith("https://portal.acme.test")


def test_nmap_open_ports_are_info_and_cves_are_banded():
    res = parse("nmap", _load("nmap.xml"))[1]
    sev = {(i.rule_id, i.port): i.severity for i in res.items}
    assert sev[("open-port", 22)] == "INFO" and sev[("open-port", 443)] == "INFO"
    assert sev[("CVE-2020-15778", 22)] == "MEDIUM"
    assert sev[("CVE-2023-38408", 22)] == "CRITICAL"
    assert sev[("ssl-heartbleed", 443)] == "HIGH"          # State: VULNERABLE
    # the host that was down contributes nothing
    assert "10.30.0.3" not in res.scanned_hosts


def test_nuclei_severity_and_matcher_names():
    rules = _by_rule(parse("nuclei", _load("nuclei.jsonl"))[1])
    assert rules["CVE-2021-41773"].severity == "CRITICAL"
    assert rules["CVE-2021-41773"].cve_ids == ["CVE-2021-41773"]
    assert rules["http-missing-security-headers:x-frame-options"].severity == "INFO"
    assert rules["exposed-git"].severity == "MEDIUM"
    # #95: no tags in this fixture: an empty list, never None
    assert all(it.rule_tags == [] for it in rules.values())


def test_nuclei_tags_become_rule_tags():
    """#95: info.tags (a comma-separated string, or a list) lands in rule_tags, lower-cased,
    de-duplicated and sorted; the severity rules match on it (e.g. default-login)."""
    import json as _json
    lines = [
        {"template-id": "tomcat-default-login", "ip": "198.51.100.46", "port": "8080",
         "matched-at": "http://198.51.100.46:8080/manager", "type": "http",
         "info": {"name": "Tomcat default login", "severity": "high",
                  "tags": "default-login, Tomcat,apache,tomcat"}},
        {"template-id": "ssh-password-auth", "ip": "10.0.0.46", "port": "22",
         "matched-at": "10.0.0.46:22", "type": "javascript",
         "info": {"name": "SSH password auth", "severity": "info", "tags": ["ssh", "network"]}},
        {"template-id": "no-tags", "ip": "10.0.0.46", "matched-at": "10.0.0.46:443",
         "info": {"name": "n", "severity": "info", "tags": 7}},
    ]
    data = "\n".join(_json.dumps(x) for x in lines).encode()
    rules = _by_rule(parse("nuclei", data)[1])
    assert rules["tomcat-default-login"].rule_tags == ["apache", "default-login", "tomcat"]
    assert rules["ssh-password-auth"].rule_tags == ["network", "ssh"]
    assert rules["no-tags"].rule_tags == []
    # the other parsers never set tags
    _fmt, res = parse("naabu", _load("naabu.jsonl"))
    assert all(it.rule_tags == [] for it in res.items)


def test_trivy_one_item_per_package_and_unknown_is_info():
    rules = _by_rule(parse("trivy", _load("trivy.json"))[1])
    assert rules["CVE-2023-4911:libc6"].severity == "HIGH"
    assert rules["CVE-2023-4911:libc-bin"].severity == "HIGH"
    assert rules["CVE-2011-3374:apt"].severity == "LOW"
    assert rules["TEMP-0841856-B18BAF:bash"].severity == "INFO"
    assert rules["DS002:Dockerfile"].severity == "HIGH"          # a misconfiguration


def test_sarif_security_severity_then_level():
    rules = {i.rule_id.split(":", 1)[1]: i for i in parse("sarif", _load("sample.sarif"))[1].items}
    assert rules["python.lang.security.audit.eval-detected"].severity == "HIGH"
    assert rules["python.flask.debug-enabled"].severity == "MEDIUM"     # level=warning
    assert rules["generic.secrets.gitleaks"].severity == "LOW"          # level=note
    assert rules["generic.secrets.gitleaks"].cve_ids == ["CVE-2099-0001"]


def test_csv_and_json_aliases_and_words():
    res = parse("csv", _load("sample.csv"))[1]
    assert _sev(res) == ["MEDIUM", "HIGH", "INFO"]       # "informational" → INFO; BOM tolerated
    assert res.items[0].cve_ids == ["CVE-2020-11022", "CVE-2020-11023"]
    assert res.items[1].protocol == "udp" and res.items[1].port == 161
    res = parse("json", _load("sample.json"))[1]
    assert _sev(res) == ["CRITICAL", "MEDIUM"]           # "5.0" is a CVSS score → MEDIUM


@pytest.mark.parametrize("score, band", [(10.0, "CRITICAL"), (9.0, "CRITICAL"), (8.9, "HIGH"),
                                         (7.0, "HIGH"), (6.9, "MEDIUM"), (4.0, "MEDIUM"),
                                         (3.9, "LOW"), (0.1, "LOW"), (0.0, "INFO"), (None, "INFO")])
def test_cvss_bands(score, band):
    assert cvss_band(score) == band


@pytest.mark.parametrize("word, sev", [("Critical", "CRITICAL"), ("high", "HIGH"),
                                       ("Moderate", "MEDIUM"), ("medium", "MEDIUM"), ("low", "LOW"),
                                       ("Informational", "INFO"), ("none", "INFO"),
                                       ("unknown", "INFO")])
def test_severity_words(word, sev):
    assert severity_word(word) == sev


# ── compressed uploads ──────────────────────────────────────────────────────────────────

def test_gzip_and_zip_are_expanded_before_detection():
    raw = _load("scan1.nessus")
    gz = gzip.compress(raw)
    assert parse("auto", gz, filename="scan1.nessus.gz")[0] == "nessus"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("report.nessus", raw)
    fmt, res = parse("auto", buf.getvalue(), filename="export.zip")
    assert fmt == "nessus" and len(res.items) == 5


def test_a_decompression_bomb_is_refused():
    bomb = gzip.compress(b"\0" * (210 * 1024 * 1024))
    with pytest.raises(ParseError):
        parse("auto", bomb, filename="x.gz")


# ── malformed input is a ParseError, never a crash ──────────────────────────────────────

@pytest.mark.parametrize("fmt, data", [
    ("nessus", b"<NessusClientData_v2><Report><ReportHost name='a'>"),        # truncated
    ("nessus", b"<somethingElse/>"),
    ("openvas", b"not xml at all"),
    ("burp", b"<issues><issue><severity>High"),
    ("nmap", b""),
    ("nuclei", b"{not json}\n"),
    ("naabu", b"[1, 2, 3"),
    ("trivy", b'{"no": "results here"}'),
    ("sarif", b'{"version": "2.1.0"}'),
    ("csv", b"host,port\n10.0.0.1,22\n"),                                     # no title column
    ("csv", b"title,severity\nThing,apocalyptic\n"),                          # unknown severity
    ("json", b'"just a string"'),
])
def test_malformed_input_is_a_clean_parse_error(fmt, data):
    with pytest.raises(ParseError):
        parse(fmt, data, filename="bad")


def test_undetectable_content_is_a_parse_error():
    with pytest.raises(ParseError):
        parse("auto", b"\x89PNG\r\n\x1a\n binary junk", filename="photo.png")


def test_unknown_format_is_a_parse_error():
    with pytest.raises((ParseError, KeyError, ValueError)):
        parse("qualys-pdf", b"<x/>")


# ── XML attacks ─────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("fixture", ["xxe.xml", "billion_laughs.xml"])
@pytest.mark.parametrize("fmt", ["nessus", "openvas", "burp", "nmap", "auto"])
def test_xxe_and_billion_laughs_are_refused(fixture, fmt):
    with pytest.raises(ParseError, match="unsafe XML"):
        parse(fmt, _load(fixture), filename=fixture)


def test_an_external_entity_never_reaches_the_file(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET-VALUE")
    doc = (f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file://{secret}">]>'
           '<NessusClientData_v2><Report name="r"><ReportHost name="h"><ReportItem port="1" '
           'svc_name="x" protocol="tcp" severity="4" pluginID="1" pluginName="&x;"/>'
           '</ReportHost></Report></NessusClientData_v2>').encode()
    with pytest.raises(ParseError) as e:
        parse("nessus", doc)
    assert "TOP-SECRET-VALUE" not in str(e.value)


def test_a_plain_doctype_without_entities_is_still_accepted():
    # Burp and Nmap both emit a DOCTYPE; refusing every DTD would refuse their real exports.
    assert b"<!DOCTYPE" in _load("burp.xml") and b"<!DOCTYPE" in _load("nmap.xml")
    assert parse("burp", _load("burp.xml"))[1].items


def test_no_parser_imports_the_stdlib_xml_package():
    pattern = re.compile(r"^\s*(import xml\b|from xml\b|import lxml|from lxml)", re.M)
    for path in PARSERS.glob("*.py"):
        assert not pattern.search(path.read_text()), path.name
    assert "defusedxml" in (PARSERS / "_common.py").read_text()
