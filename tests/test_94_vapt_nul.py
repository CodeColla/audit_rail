"""#94 — NUL (0x00) in scanner output must not fail a scan.

nuclei writes a binary banner's NUL bytes as the JSON escape `\\u0000`; `json.loads` turns that
into a real NUL, which PostgreSQL refuses in text and jsonb. Before the fix one such finding
rolled back the whole ingest and left a FULL scan FAILED at 50 %. Covered here: the bundled VAPT
poll reaching COMPLETED / 100 %, the same file and a NUL-bearing CSV as report imports,
`strip_nul` / `normalise` units, the runner's truncated-output flag, no auto-close on a
truncated scan, and the exception class in the failure activity.

The fixture `fixtures/vuln/nuclei-nul.jsonl` is synthetic (acme.test hosts only)."""

import hashlib
import json

import pytest

from tests.test_69_vulnerabilities import (  # noqa: F401  (runner is a fixture)
    _activity, _fixture, _import, _load_runner_module, _org, _q, _scan, _target,
    _vulns, runner)

NUL = "\x00"


def _no_nul(value) -> bool:
    # Walk the values themselves: json.dumps would escape a NUL as text and always pass.
    if isinstance(value, str):
        return NUL not in value
    if isinstance(value, dict):
        return all(_no_nul(k) and _no_nul(v) for k, v in value.items())
    if isinstance(value, (list, tuple, set)):
        return all(_no_nul(v) for v in value)
    return True


def test_no_nul_helper_sees_nested_values_and_keys():
    assert _no_nul({"a": ["b", {"c": "d"}], "n": 1, "z": None})
    assert not _no_nul("a\x00")
    assert not _no_nul({"a": ["b", {"c": "\x00"}]})
    assert not _no_nul({"k\x00": "v"})
    assert not _no_nul(("x", {"y": ["\x00"]}))


def _vapt_org(client):
    o = _org(client)
    assert client.post("/api/vulnerabilities/vapt/enable", headers=o["h"]).status_code == 201
    return o, _target(client, o["h"], "HOST", "intranet.acme.test")


def _start_scan(client, runner, o, target_id, nuclei_jsonl: str, **results_extra):
    runner.results = {"tools": {"naabu": _fixture("naabu.jsonl").decode(),
                                "nuclei": nuclei_jsonl},
                      "versions": {"nuclei": "3.3.7", "naabu": "2.3.3"}, **results_extra}
    runner.next_status = "RUNNING"
    runner.progress = 50                  # where the 2-tool FULL profile sits while nuclei runs
    body = {"name": "Full edge", "profile": "FULL", "target_ids": [target_id], "run_now": True}
    r = client.post("/api/vulnerabilities/scans", headers=o["h"], json=body)
    assert r.status_code == 201, r.text
    return r.json()["scan_id"]


def _full_scan(client, runner, nuclei_jsonl: str, **results_extra):
    o, t1 = _vapt_org(client)
    return o, _start_scan(client, runner, o, t1, nuclei_jsonl, **results_extra)


# ── the regression: a nuclei finding with NUL bytes, through poll() ─────────────────────

def test_poll_completes_full_scan_with_nul_findings(app_client, runner):
    from api.domain import vapt
    raw = _fixture("nuclei-nul.jsonl").decode()
    assert "\\u0000" in raw and NUL not in raw          # nuclei's own encoding, as on the wire
    o, sid = _full_scan(app_client, runner, raw)
    tid, h = o["tid"], o["h"]
    assert vapt.poll(tid, sid) == "RUNNING" and _scan(o, sid)["progress_pct"] == 50

    runner.next_status = "COMPLETED"
    assert vapt.poll(tid, sid) == "COMPLETED"
    s = _scan(o, sid)
    assert (s["status"], s["progress_pct"], s["error"]) == ("COMPLETED", 100, None)
    assert s["finished_at"] and s["report_evidence_id"]
    assert _no_nul(s["covered_hosts"]) and _no_nul(s["tool_versions"]) and _no_nul(s["counts"])

    rows = _q("SELECT * FROM vulnerabilities WHERE tenant_id=:t AND last_scan_id=:s", t=tid, s=sid)
    by_rule = {r["rule_id"]: r for r in rows}
    assert {"mongodb-info-enum:version", "exposed-status-page", "tls-version"} <= set(by_rule)
    assert all(_no_nul(dict(r)) for r in rows)
    mongo = by_rule["mongodb-info-enum:version"]
    assert mongo["title"] == "MongoDB Info Enumeration"
    assert (mongo["host"], mongo["port"]) == ("intranet.acme.test", 27017)
    assert 'Extracted: {"version":"7.0.0"}, ismastertrue' in mongo["description"]
    web = by_rule["exposed-status-page"]
    assert (web["title"], web["severity"], web["url"]) == \
        ("Exposed status page", "MEDIUM", "https://intranet.acme.test/status")
    assert web["remediation"] == "Protect /status." and web["cvss_vector"].endswith("A:N")

    occ = _q("SELECT raw_excerpt FROM vulnerability_occurrences WHERE tenant_id=:t AND scan_id=:s",
             t=tid, s=sid)
    assert occ and all(_no_nul(r["raw_excerpt"]) for r in occ)
    assert any("admin.$cmdisMaster" in (r["raw_excerpt"] or "") for r in occ)

    # the report PDF exists as evidence and downloads
    src = _q("SELECT source_type FROM evidence_sources WHERE evidence_id=:e", e=s["report_evidence_id"])
    assert src == [{"source_type": "BUNDLED_VAPT"}]
    r = app_client.get(f"/api/vulnerabilities/scans/{sid}/report.pdf", headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    acts = [a["action"] for a in _activity(tid, entity_id=sid)]
    assert "vulnerability.scan_completed" in acts and "vulnerability.scan_failed" not in acts
    assert len(_vulns(app_client, h, f"?scan_id={sid}")) == len(rows)


def test_import_of_nul_nuclei_file_succeeds(app_client):
    o = _org(app_client)
    out = _import(app_client, o["h"], "nuclei-nul.jsonl", fmt="nuclei")
    assert out["duplicate"] is False and out["counts"]["new"] == 3
    rows = _q("SELECT * FROM vulnerabilities WHERE tenant_id=:t", t=o["tid"])
    assert len(rows) == 3 and all(_no_nul(dict(r)) for r in rows)
    scan = _q("SELECT covered_hosts, tool_versions, status FROM vuln_scans WHERE id=:i",
              i=out["scan_id"])[0]
    assert scan["status"] == "COMPLETED" and _no_nul(dict(scan))


def test_csv_import_with_nul_bytes_succeeds_and_keeps_the_original_file(app_client):
    from api.core import storage
    o = _org(app_client)
    data = (b"Title,Severity,Host,IP Address,Port,Protocol,CVE,Solution,Plugin ID\r\n"
            b"Old\x00 TLS,High,web\x00.acme.test,,443,tcp,CVE-2024-\x000001,Up\x00grade,TLS-1\r\n"
            b"Open SNMP,medium,,10.50.\x000.1,161,udp,,Restrict\x00,SNMP-1\r\n")
    r = app_client.post("/api/vulnerabilities/imports", headers=o["h"],
                        data={"format": "csv", "name": "Quarterly\x00 import"},
                        files={"file": ("nul.csv", data, "text/csv")})
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["counts"]["new"] == 2
    scan = _q("SELECT * FROM vuln_scans WHERE id=:i", i=out["scan_id"])[0]
    assert scan["status"] == "COMPLETED" and scan["name"] == "Quarterly import"
    assert sorted(scan["covered_hosts"]) == ["10.50.0.1", "web.acme.test"]
    assert _no_nul(dict(scan))
    rows = _q("SELECT * FROM vulnerabilities WHERE tenant_id=:t", t=o["tid"])
    assert {r["title"] for r in rows} == {"Old TLS", "Open SNMP"} and all(_no_nul(dict(r)) for r in rows)
    assert {r["host"] or r["ip_address"] for r in rows} == {"web.acme.test", "10.50.0.1"}
    # the uploaded report is kept as evidence byte for byte, NUL included
    f = _q("SELECT f.storage_key, f.sha256, f.size_bytes FROM files f "
           "WHERE f.id=:i", i=scan["source_file_id"])[0]
    assert f["sha256"] == hashlib.sha256(data).hexdigest() and f["size_bytes"] == len(data)
    assert storage.path_for(f["storage_key"]).read_bytes() == data


# ── pure units ──────────────────────────────────────────────────────────────────────────

def test_strip_nul_walks_nested_values_and_keys():
    from api.domain.vulnerabilities import strip_nul
    src = {"a\x00b": ["x\x00", {"k\x00": "\x00v\x00", "n": 1, "f": 2.5, "z": None, "t": True}],
           "s": "clean", "tup": ("p\x00", "q")}
    assert strip_nul(src) == {"ab": ["x", {"k": "v", "n": 1, "f": 2.5, "z": None, "t": True}],
                              "s": "clean", "tup": ["p", "q"]}
    assert strip_nul("\x00" * 5) == "" and strip_nul(7) == 7 and strip_nul(None) is None
    clean = {"s": "ok"}
    assert strip_nul(clean) == clean


def test_normalise_strips_nul_from_every_text_field():
    from api.domain.vulnerabilities import VulnItem, fingerprint, normalise
    dirty = VulnItem(title="T\x00itle", severity="hi\x00gh", rule_source="Nuc\x00lei",
                     rule_id="r\x00id", cve_ids=["cve-2024-\x000001", "CVE-2024-0001\x00",
                                                 "\x00", "cve-2023-\x009999"],
                     cvss_vector="CVSS\x00:3.1",
                     host="Host\x00.acme.test", ip_address="10.40.\x000.8", protocol="T\x00CP",
                     url="https://h.acme.test/\x00p", description="d\x00", remediation="r\x00",
                     raw_excerpt="\x00raw", integration_host_id=None)
    it = normalise(dirty)
    assert all(NUL not in v for v in vars(it).values() if isinstance(v, str))
    assert (it.title, it.severity, it.rule_source, it.rule_id) == ("Title", "HIGH", "nuclei", "rid")
    # cve_ids is VulnItem's only container field (it has no dict field): entries are cleaned,
    # deduplicated once clean, and an all-NUL entry disappears.
    assert it.cve_ids == ["CVE-2023-9999", "CVE-2024-0001"]
    assert it.protocol == "tcp" and it.raw_excerpt == "raw"
    assert dirty.title == "T\x00itle"                   # the caller's item is not mutated
    clean = VulnItem(title="Title", severity="HIGH", rule_source="nuclei", rule_id="rid",
                     host="Host.acme.test", ip_address="10.40.0.8", protocol="tcp",
                     url="https://h.acme.test/p")
    assert fingerprint(it) == fingerprint(normalise(clean))
    assert _no_nul(vars(it))


def test_parse_jsonl_drops_only_a_truncated_last_line():
    from api.domain.vuln_parsers._common import ParseError, parse_jsonl
    whole = _fixture("nuclei-nul.jsonl")
    cut = whole + b'{"template-id":"x","info":{"na'
    with pytest.raises(ParseError, match="line 4"):
        parse_jsonl(cut)
    rows = parse_jsonl(cut, truncated=True)
    assert len(rows) == 3 and all(_no_nul(r) for r in rows)
    assert list(rows[0]["meta"]) == ["banner"]          # keys are stripped too
    with pytest.raises(ParseError, match="line 2"):     # a bad line elsewhere is still an error
        parse_jsonl(b'{"a":1}\n{bad\n{"b":2}', truncated=True)
    assert len(parse_jsonl(whole, truncated=True)) == 3  # a cut on a line boundary loses nothing


# ── truncated runner output ─────────────────────────────────────────────────────────────

def test_truncated_nuclei_output_completes_with_counts_flag(app_client, runner):
    from api.domain import vapt
    raw = _fixture("nuclei-nul.jsonl").decode() + '{"template-id":"cut-off","info":{"name":"Cu'
    o, sid = _full_scan(app_client, runner, raw, truncated={"nuclei": True})
    runner.next_status = "COMPLETED"
    assert vapt.poll(o["tid"], sid) == "COMPLETED"
    s = _scan(o, sid)
    assert (s["status"], s["progress_pct"]) == ("COMPLETED", 100)
    assert s["counts"]["truncated"] == ["nuclei"] and s["counts"]["new"] >= 3
    assert not _q("SELECT 1 FROM vulnerabilities WHERE tenant_id=:t AND rule_id='cut-off'",
                  t=o["tid"])
    detail = json.loads(_q("SELECT detail FROM activity_log WHERE tenant_id=:t AND entity_id=:s "
                           "AND action='vulnerability.scan_completed'", t=o["tid"], s=sid)[0]["detail"])
    assert detail["truncated"] == ["nuclei"]


def test_truncated_scan_does_not_auto_close_missing_findings(app_client, runner):
    from api.domain import vapt
    o, t1 = _vapt_org(app_client)
    tid = o["tid"]

    def git_status():
        return _q("SELECT status, closed_reason FROM vulnerabilities WHERE tenant_id=:t "
                  "AND rule_id='exposed-git'", t=tid)[0]

    def complete(sid):
        runner.next_status = "COMPLETED"
        assert vapt.poll(tid, sid) == "COMPLETED"
        return _scan(o, sid)

    full = _fixture("nuclei.jsonl").decode()
    without_git = "\n".join(x for x in full.splitlines() if "exposed-git" not in x) + "\n"
    complete(_start_scan(app_client, runner, o, t1, full))
    assert git_status()["status"] == "OPEN"

    # truncated, and the exposed .git finding is not in what survived: it stays open
    s = complete(_start_scan(app_client, runner, o, t1, without_git + '{"template-id":"exposed-g',
                             truncated={"nuclei": True}))
    assert s["counts"]["truncated"] == ["nuclei"] and s["counts"]["closed"] == 0
    assert git_status() == {"status": "OPEN", "closed_reason": None}

    # the same output, complete this time: the missing finding is closed as before
    s = complete(_start_scan(app_client, runner, o, t1, without_git))
    assert "truncated" not in s["counts"] and s["counts"]["closed"] == 1
    assert git_status() == {"status": "CLOSED", "closed_reason": "NOT_DETECTED_ON_RESCAN"}


def test_untruncated_partial_line_still_fails_the_scan(app_client, runner):
    from api.domain import vapt
    raw = _fixture("nuclei-nul.jsonl").decode() + '{"template-id":"cut-off"'
    o, sid = _full_scan(app_client, runner, raw)
    runner.next_status = "COMPLETED"
    vapt.poll(o["tid"], sid)
    s = _scan(o, sid)
    assert s["status"] == "FAILED" and "could not be read" in s["error"]


def test_runner_read_flags_output_cut_at_the_limit(tmp_path, monkeypatch):
    r = _load_runner_module()
    p = tmp_path / "nuclei.jsonl"
    p.write_bytes(b'{"a":1}\n{"b":2}\n')
    assert r._read(str(p)) == ('{"a":1}\n{"b":2}\n', False)
    monkeypatch.setattr(r, "RESULT_LIMIT", 10)
    assert r._read(str(p)) == ('{"a":1}\n{"', True)
    monkeypatch.setattr(r, "RESULT_LIMIT", 16)          # exactly the file size: not cut
    assert r._read(str(p))[1] is False
    assert r._read(str(tmp_path / "missing.jsonl")) == ("", False)


# ── diagnosability: the exception class, never its text ────────────────────────────────

def test_poll_failure_logs_exception_class_not_message(app_client, runner, monkeypatch):
    from api.domain import vapt
    from api.domain import vulnerabilities as vm
    o, sid = _full_scan(app_client, runner, _fixture("nuclei.jsonl").decode())
    runner.next_status = "COMPLETED"

    def boom(*a, **kw):
        raise LookupError("secret payload text that must not leak")
    monkeypatch.setattr(vm, "ingest", boom)
    assert vapt.poll(o["tid"], sid) == "FAILED"
    s = _scan(o, sid)
    assert s["error"] == "internal error while collecting the results"
    detail = json.loads(_q("SELECT detail FROM activity_log WHERE tenant_id=:t AND entity_id=:s "
                           "AND action='vulnerability.scan_failed'", t=o["tid"], s=sid)[0]["detail"])
    assert detail == {"error": "internal error while collecting the results",
                      "exception": "builtins.LookupError"}
    assert "secret" not in json.dumps(detail)
