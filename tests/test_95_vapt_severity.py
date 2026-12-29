"""#95 — context-aware VAPT severity with auditor-editable rules.

A synthetic, KIAM-shaped host (never the real address: 198.51.100.46 is a documentation-range IP,
10.0.0.46 a private one): port 22 open, `ssh-password-auth` and `ssh-sha1-hmac-algo` (all INFO
from the scanner), and the database / broker ports 5432, 27017 and 5672 open (INFO).

  • the engine (pure): exposure inference, rule matching, first SET wins, RAISE/LOWER compose,
    clamping, disabled and empty rules;
  • the same findings grade differently on an internal and an internet-facing host;
  • correlation raises SSH, within one batch and across two scans (the second pass);
  • a target's exposure beats the inference; asset criticality; Nuclei tags (`default-login`);
  • MANUAL survives re-ingest and re-grade, and RESET hands it back; re-ingest keeps the adjusted
    grade (trap 4); `scanner_severity` never changes by rule or hand; SLA recomputed;
  • rule edits regrade nothing until `POST /regrade`; preview counts, with and without a draft;
  • built-ins are seeded lazily and can be disabled or reprioritised, never deleted or rewritten;
  • RBAC (rules write needs approve; Editor 403), two-tenant isolation of rules (API and RLS),
    cross-tenant rule ids refused (API 404 and the composite FK);
  • exports, the scan report PDF, the SLA PDF and raised findings carry both grades and the rule.
"""

from __future__ import annotations

import csv
import io
import json
import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_69_vulnerabilities import _activity, _day, _import, _org, _owner, _q, _vulns
from tests.test_rbac import _member_with_role

PUBLIC_IP = "198.51.100.46"        # documentation range (RFC 5737): never a real host
PRIVATE_IP = "10.0.0.46"


# ── synthetic scanner output ────────────────────────────────────────────────────────────

def _naabu(ip: str, ports, nonce: str = "") -> bytes:
    return "\n".join(json.dumps({"host": ip, "ip": ip, "port": p, "protocol": "tcp",
                                 "timestamp": f"2026-12-29T10:00:00Z{nonce}"})
                     for p in ports).encode() + b"\n"


def _nuclei_line(ip: str, tid: str, *, port=22, severity="info", tags="ssh,network",
                 name=None, nonce="") -> dict:
    return {"template-id": tid, "type": "javascript", "host": ip, "ip": ip, "port": str(port),
            "matched-at": f"{ip}:{port}", "timestamp": f"2026-12-29T10:00:00Z{nonce}",
            "info": {"name": name or tid, "severity": severity, "tags": tags}}


def _nuclei(lines: list[dict]) -> bytes:
    return "\n".join(json.dumps(x) for x in lines).encode() + b"\n"


SSH_WEAK = ("ssh-password-auth", "ssh-sha1-hmac-algo")


def _kiam_shaped(client, h, ip, *, date=None, nonce=""):
    """naabu + nuclei for one host, as two imports (two scans), like a FULL scan's two tools."""
    _import(client, h, "ports.jsonl", _naabu(ip, (22, 5432, 27017, 5672), nonce), fmt="naabu",
            scan_date=date or _day(-10))
    _import(client, h, "nuclei.jsonl", _nuclei([_nuclei_line(ip, t, nonce=nonce) for t in SSH_WEAK]),
            fmt="nuclei", scan_date=date or _day(-10))


def _grades(client, h, ip) -> dict:
    """(rule_id, port) → the row, for one host."""
    return {(v["rule_id"], v["port"]): v for v in _vulns(client, h, f"?host={ip}&status=")}


def _rules(client, h) -> list[dict]:
    r = client.get("/api/vulnerabilities/severity-rules", headers=h)
    assert r.status_code == 200, r.text
    return r.json()["rules"]


def _rule_by_key(client, h, key) -> dict:
    return next(x for x in _rules(client, h) if x["builtin_key"] == key)


CUSTOM = {"name": "Broker port internal", "priority": 70, "action": "RAISE_TO_AT_LEAST",
          "target_severity": "HIGH",
          "conditions": {"ports": [5672], "template_ids": ["open-port"], "exposure_in": ["INTERNAL"]}}


# ── the engine, pure ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("ip,want", [
    ("10.0.0.46", "INTERNAL"), ("172.16.4.1", "INTERNAL"), ("172.31.255.1", "INTERNAL"),
    ("192.168.1.20", "INTERNAL"), ("100.64.0.9", "INTERNAL"), ("127.0.0.1", "INTERNAL"),
    ("169.254.1.1", "INTERNAL"), ("::1", "INTERNAL"), ("fe80::1", "INTERNAL"), ("fd12::7", "INTERNAL"),
    ("::ffff:10.0.0.46", "INTERNAL"),
    ("198.51.100.46", "INTERNET"), ("203.0.113.5", "INTERNET"), ("172.32.0.1", "INTERNET"),
    ("100.128.0.1", "INTERNET"), ("2001:db8::1", "INTERNET"), ("8.8.8.8", "INTERNET"),
    (None, None), ("intranet.example.test", None)])
def test_exposure_is_inferred_from_the_ip(ip, want):
    from api.domain.vuln_severity import infer_exposure
    assert infer_exposure(ip) == want


def test_rule_evaluation_order_composition_and_clamping():
    from api.domain.vuln_severity import Facts, Rule, evaluate
    f = Facts(scanner_severity="LOW", port=22, rule_id="open-port", exposure="INTERNET")
    any22 = {"ports": [22]}

    def rule(i, action, target, prio, cond=any22, enabled=True):
        return Rule(id=f"r{i}", name=f"R{i}", priority=prio, conditions=cond, action=action,
                    target_severity=target, enabled=enabled)
    # the first SET (by priority) wins, a later SET is ignored
    g = evaluate(f, [rule(2, "SET", "CRITICAL", 20), rule(1, "SET", "MEDIUM", 10)])
    assert (g.severity, g.rule_id, g.source) == ("MEDIUM", "r1", "RULE")
    # RAISE and LOWER compose on top of the SET, in order
    g = evaluate(f, [rule(1, "SET", "INFO", 10), rule(2, "RAISE_TO_AT_LEAST", "HIGH", 20),
                     rule(3, "LOWER_TO_AT_MOST", "MEDIUM", 30)])
    assert g.severity == "MEDIUM" and g.rule_id == "r3"
    assert "Scanner said LOW" in g.reason and "R2: INFO → HIGH" in g.reason
    # a raise below the current grade and a lower above it change nothing
    g = evaluate(f, [rule(1, "RAISE_TO_AT_LEAST", "INFO", 10), rule(2, "LOWER_TO_AT_MOST", "CRITICAL", 20)])
    assert (g.severity, g.source, g.rule_id, g.reason) == ("LOW", "SCANNER", None, None)
    # ending where the scanner was is the scanner's grade
    g = evaluate(f, [rule(1, "RAISE_TO_AT_LEAST", "HIGH", 10), rule(2, "LOWER_TO_AT_MOST", "LOW", 20)])
    assert g.source == "SCANNER" and g.severity == "LOW"
    # disabled, unknown, empty and non-matching rules never apply
    g = evaluate(f, [rule(1, "SET", "CRITICAL", 1, enabled=False), rule(2, "BOGUS", "CRITICAL", 2),
                     rule(3, "SET", "CRITICAL", 3, cond={}), rule(4, "SET", "CRITICAL", 4, cond={"ports": [23]}),
                     rule(5, "SET", "NOPE", 5)])
    assert g.severity == "LOW"
    # correlation needs every listed key on the host
    corr = {"ports": [22], "with_rule_ids_on_same_host": list(SSH_WEAK)}
    assert evaluate(f, [rule(1, "SET", "HIGH", 1, cond=corr)]).severity == "LOW"
    f.host_keys = {"ssh-password-auth", "ssh-sha1-hmac-algo", "port:22"}
    assert evaluate(f, [rule(1, "SET", "HIGH", 1, cond=corr)]).severity == "HIGH"
    # template ids match the template part of a nuclei `template:matcher` rule id
    f2 = Facts(scanner_severity="INFO", rule_id="ssh-password-auth:password", exposure="INTERNET")
    assert evaluate(f2, [rule(1, "SET", "HIGH", 1, cond={"template_ids": ["SSH-Password-Auth"]})]).severity == "HIGH"


def test_builtin_rules_are_the_reviewed_proposal():
    from api.domain.vuln_severity import BUILTIN_RULES, HIGH_RISK_PORTS, SENSITIVE_PORTS
    assert set(SENSITIVE_PORTS) == {22, 23, 21, 445, 3389, 5432, 3306, 1433, 27017, 6379, 5672, 9200, 11211}
    assert set(HIGH_RISK_PORTS) <= set(SENSITIVE_PORTS) and {5432, 3389, 23, 445} <= set(HIGH_RISK_PORTS)
    assert not {21, 22, 5672} & set(HIGH_RISK_PORTS)
    assert len({b["builtin_key"] for b in BUILTIN_RULES}) == len(BUILTIN_RULES) == 7
    assert all(b["action"] == "RAISE_TO_AT_LEAST" for b in BUILTIN_RULES)


# ── grading on ingest ───────────────────────────────────────────────────────────────────

def test_the_same_findings_grade_differently_internal_and_internet(app_client):
    o = _org(app_client)
    h = o["h"]
    _kiam_shaped(app_client, h, PUBLIC_IP)
    _kiam_shaped(app_client, h, PRIVATE_IP)
    pub, prv = _grades(app_client, h, PUBLIC_IP), _grades(app_client, h, PRIVATE_IP)
    want_pub = {("open-port", 22): "HIGH", ("ssh-password-auth", 22): "HIGH",
                ("ssh-sha1-hmac-algo", 22): "HIGH", ("open-port", 5432): "HIGH",
                ("open-port", 27017): "HIGH", ("open-port", 5672): "MEDIUM"}
    want_prv = {("open-port", 22): "MEDIUM", ("ssh-password-auth", 22): "MEDIUM",
                ("ssh-sha1-hmac-algo", 22): "MEDIUM", ("open-port", 5432): "INFO",
                ("open-port", 27017): "INFO", ("open-port", 5672): "INFO"}
    assert {k: v["severity"] for k, v in pub.items()} == want_pub
    assert {k: v["severity"] for k, v in prv.items()} == want_prv
    for row in (*pub.values(), *prv.values()):
        assert row["scanner_severity"] == "INFO"
    p22 = pub[("open-port", 22)]
    assert p22["severity_source"] == "RULE" and p22["severity_rule_name"] == \
        "Weak SSH configuration reachable from the internet"
    assert "Scanner said INFO" in p22["severity_reason"] and "INFO → MEDIUM" in p22["severity_reason"]
    assert pub[("ssh-password-auth", 22)]["severity_rule_name"] == "SSH password login reachable from the internet"
    assert prv[("open-port", 5432)]["severity_source"] == "SCANNER"
    assert prv[("open-port", 5432)]["severity_rule_id"] is None
    # nuclei tags captured
    assert pub[("ssh-password-auth", 22)]["rule_tags"] == ["network", "ssh"]
    # the list filter and the KPI read the effective grade
    high = _vulns(app_client, h, "?severity=HIGH")
    assert {v["ip_address"] for v in high} == {PUBLIC_IP} and len(high) == 5
    s = app_client.get("/api/vulnerabilities/summary", headers=h).json()
    assert s["by_severity"]["HIGH"]["open"] == 5 and s["by_severity"]["MEDIUM"]["open"] == 4


def test_correlation_needs_both_weaknesses_and_spans_scans(app_client):
    o = _org(app_client)
    h = o["h"]
    # port 22 and password login only: no correlation, internal stays at the scanner's INFO
    _import(app_client, h, "p.jsonl", _naabu(PRIVATE_IP, (22,)), fmt="naabu", scan_date=_day(-5))
    _import(app_client, h, "n1.jsonl", _nuclei([_nuclei_line(PRIVATE_IP, "ssh-password-auth")]),
            fmt="nuclei", scan_date=_day(-5))
    g = _grades(app_client, h, PRIVATE_IP)
    assert {k: v["severity"] for k, v in g.items()} == {("open-port", 22): "INFO",
                                                       ("ssh-password-auth", 22): "INFO"}
    # a later nuclei scan also finds SHA-1 HMAC: the second pass re-grades the host's other
    # findings too, including the open port that only the earlier naabu scan saw
    res = _import(app_client, h, "n2.jsonl", _nuclei([_nuclei_line(PRIVATE_IP, t) for t in SSH_WEAK]),
                  fmt="nuclei", scan_date=_day(-4))
    g = _grades(app_client, h, PRIVATE_IP)
    assert {k: v["severity"] for k, v in g.items()} == {
        ("open-port", 22): "MEDIUM", ("ssh-password-auth", 22): "MEDIUM", ("ssh-sha1-hmac-algo", 22): "MEDIUM"}
    assert res["counts"]["by_severity"] == {"MEDIUM": 2}
    assert res["counts"]["by_scanner_severity"] == {"INFO": 2} and res["counts"]["adjusted"] == 2
    assert g[("open-port", 22)]["severity_rule_name"] == "Weak SSH configuration on an internal host"
    # a closed weakness no longer correlates (once re-graded)
    tid = o["tid"]
    with _owner().begin() as c:
        c.execute(sqltext("UPDATE vulnerabilities SET status='FALSE_POSITIVE', decision_note='x' "
                          "WHERE tenant_id=:t AND rule_id='ssh-sha1-hmac-algo'"), {"t": tid})
    r = app_client.post("/api/vulnerabilities/regrade", headers=h).json()
    assert r["changed"] == 2 and r["transitions"] == {"MEDIUM→INFO": 2}
    assert _grades(app_client, h, PRIVATE_IP)[("open-port", 22)]["severity"] == "INFO"


def test_target_exposure_beats_inference_and_asset_criticality_counts(app_client):
    o = _org(app_client)
    h = o["h"]
    # a NAT'd public service scanned from inside: tagged INTERNET on its target
    r = app_client.post("/api/vulnerabilities/targets", headers=h, json={
        "name": "nat", "kind": "CIDR", "value": "10.0.0.0/28", "authorised": True, "exposure": "internet"})
    assert r.status_code == 201, r.text
    assert app_client.post("/api/vulnerabilities/targets", headers=h, json={
        "name": "x", "kind": "HOST", "value": "10.0.0.99", "authorised": True,
        "exposure": "SPACE"}).status_code == 400
    _import(app_client, h, "p.jsonl", _naabu("10.0.0.7", (3389,)), fmt="naabu", scan_date=_day(-3))
    assert _grades(app_client, h, "10.0.0.7")[("open-port", 3389)]["severity"] == "HIGH"
    # a more specific HOST target wins over the CIDR
    r = app_client.post("/api/vulnerabilities/targets", headers=h, json={
        "name": "inside", "kind": "HOST", "value": "10.0.0.8", "authorised": True, "exposure": "INTERNAL"})
    _import(app_client, h, "p2.jsonl", _naabu("10.0.0.8", (3389,)), fmt="naabu", scan_date=_day(-3))
    assert _grades(app_client, h, "10.0.0.8")[("open-port", 3389)]["severity"] == "INFO"
    tgt = next(x for x in app_client.get("/api/vulnerabilities/targets", headers=h).json() if x["value"] == "10.0.0.8")
    assert tgt["exposure"] == "INTERNAL"
    # the asset rated High: a sensitive port inside is at least Low
    a = app_client.post("/api/assets", headers=h, json={
        "name": "DB server", "asset_type": "VIRTUAL", "ip_address": PRIVATE_IP, "criticality": "HIGH"})
    assert a.status_code == 201, a.text
    _import(app_client, h, "p3.jsonl", _naabu(PRIVATE_IP, (5432, 8080)), fmt="naabu", scan_date=_day(-3))
    g = _grades(app_client, h, PRIVATE_IP)
    assert g[("open-port", 5432)]["severity"] == "LOW" and g[("open-port", 8080)]["severity"] == "INFO"
    assert g[("open-port", 5432)]["severity_rule_name"] == "Sensitive port on a high-criticality internal asset"
    # PATCH clears and validates exposure
    assert app_client.patch(f"/api/vulnerabilities/targets/{tgt['id']}", headers=h,
                            json={"exposure": None}).status_code == 200
    assert app_client.patch(f"/api/vulnerabilities/targets/{tgt['id']}", headers=h,
                            json={"exposure": "outer-space"}).status_code == 400
    tgt = next(x for x in app_client.get("/api/vulnerabilities/targets", headers=h).json() if x["value"] == "10.0.0.8")
    assert tgt["exposure"] is None


def test_default_login_tag_is_at_least_high(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, "dl.jsonl", _nuclei([
        _nuclei_line(PRIVATE_IP, "tomcat-default-login", port=8080, severity="medium",
                     tags=["default-login", "tomcat"]),
        _nuclei_line(PRIVATE_IP, "grafana-default-login", port=3000, severity="critical",
                     tags="default-login,grafana")]), fmt="nuclei", scan_date=_day(-2))
    g = _grades(app_client, h, PRIVATE_IP)
    assert g[("tomcat-default-login", 8080)]["severity"] == "HIGH"
    assert g[("tomcat-default-login", 8080)]["scanner_severity"] == "MEDIUM"
    assert g[("grafana-default-login", 3000)]["severity"] == "CRITICAL"            # never lowered
    assert g[("grafana-default-login", 3000)]["severity_source"] == "SCANNER"


# ── re-ingest, manual grades, SLA ───────────────────────────────────────────────────────

def test_reingest_keeps_the_adjusted_grade_and_scanner_severity_never_moves(app_client):
    o = _org(app_client)
    h = o["h"]
    _kiam_shaped(app_client, h, PUBLIC_IP, date=_day(-20))
    _kiam_shaped(app_client, h, PUBLIC_IP, date=_day(-1), nonce="b")              # a re-scan
    g = _grades(app_client, h, PUBLIC_IP)
    assert g[("open-port", 22)]["severity"] == "HIGH" and g[("open-port", 22)]["times_seen"] == 2
    assert {v["scanner_severity"] for v in g.values()} == {"INFO"}
    # each sighting records what applied at that scan: the first naabu scan ran before the
    # nuclei results were in (port rule only); the re-scan already knew the SSH weaknesses
    d = app_client.get(f"/api/vulnerabilities/{g[('open-port', 22)]['id']}", headers=h).json()
    assert [x["severity"] for x in d["occurrences"]] == ["INFO", "INFO"]
    assert [x["adjusted_severity"] for x in d["occurrences"]] == ["HIGH", "MEDIUM"]
    assert all("Scanner said INFO" in x["severity_reason"] for x in d["occurrences"])
    pw = app_client.get(f"/api/vulnerabilities/{g[('ssh-password-auth', 22)]['id']}", headers=h).json()
    assert [x["adjusted_severity"] for x in pw["occurrences"]] == ["HIGH", "HIGH"]
    # the scan report PDF shows both grades and the rule
    scans = app_client.get("/api/vulnerabilities/imports", headers=h).json()
    text = _pdf_text(app_client, h, f"/api/vulnerabilities/scans/{scans[0]['id']}/report.pdf")
    assert "Scanner" in text and "Severity adjusted in context" in text and "In context" in text


def _pdf_text(client, h, path) -> str:
    from pypdf import PdfReader
    r = client.get(path, headers=h)
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    return " ".join(" ".join((p.extract_text() or "").split()) for p in PdfReader(io.BytesIO(r.content)).pages)


def test_manual_grade_survives_reingest_and_regrade_and_resets(app_client):
    o = _org(app_client)
    h = o["h"]
    _kiam_shaped(app_client, h, PUBLIC_IP, date=_day(-30))
    v = _grades(app_client, h, PUBLIC_IP)[("open-port", 5432)]
    assert v["severity"] == "HIGH"
    base = f"/api/vulnerabilities/{v['id']}"
    assert app_client.patch(base, headers=h, json={"severity": "LOW"}).status_code == 400   # no reason
    assert app_client.patch(base, headers=h, json={"severity": "BAD", "severity_reason": "why"}).status_code == 400
    assert app_client.patch(base, headers=h, json={"severity_source": "RULE"}).status_code == 400
    assert app_client.patch(base, headers=h, json={"severity_reason": "alone"}).status_code == 400
    r = app_client.patch(base, headers=h, json={"severity": "low", "severity_reason": "Firewalled to the jump host"})
    assert r.status_code == 200, r.text
    v = app_client.get(base, headers=h).json()
    assert (v["severity"], v["severity_source"], v["scanner_severity"]) == ("LOW", "MANUAL", "INFO")
    assert v["severity_reason"] == "Firewalled to the jump host" and v["severity_rule_id"] is None
    assert v["sla_due_at"][:10] == _day(-30 + 180)
    # a re-scan and a re-grade leave the person's grade alone
    _kiam_shaped(app_client, h, PUBLIC_IP, date=_day(-2), nonce="c")
    assert app_client.post("/api/vulnerabilities/regrade", headers=h).json()["manual_kept"] == 1
    v = app_client.get(base, headers=h).json()
    assert (v["severity"], v["severity_source"]) == ("LOW", "MANUAL") and v["times_seen"] == 2
    assert v["occurrences"][0]["adjusted_severity"] == "LOW"
    acts = [a for a in _activity(o["tid"], entity_id=v["id"]) if a["action"] == "vulnerability.updated"]
    assert acts
    # RESET goes back to the rules
    assert app_client.patch(base, headers=h, json={"severity_source": "RESET"}).status_code == 200
    v = app_client.get(base, headers=h).json()
    assert (v["severity"], v["severity_source"]) == ("HIGH", "RULE")
    assert v["sla_due_at"][:10] == _day(-30 + 30)


def test_sla_follows_the_effective_grade_unless_overridden(app_client):
    o = _org(app_client)
    h = o["h"]
    _import(app_client, h, "p.jsonl", _naabu(PUBLIC_IP, (21, 8443)), fmt="naabu", scan_date=_day(-10))
    g = _grades(app_client, h, PUBLIC_IP)
    assert g[("open-port", 21)]["severity"] == "MEDIUM" and g[("open-port", 21)]["sla_due_at"][:10] == _day(80)
    assert g[("open-port", 8443)]["severity"] == "INFO" and g[("open-port", 8443)]["sla_due_at"] is None
    # an SLA set by hand is kept when the grade moves
    vid = g[("open-port", 21)]["id"]
    app_client.patch(f"/api/vulnerabilities/{vid}", headers=h, json={"sla_due_at": _day(3)})
    app_client.patch(f"/api/vulnerabilities/{vid}", headers=h,
                     json={"severity": "CRITICAL", "severity_reason": "Anonymous FTP with client data"})
    v = app_client.get(f"/api/vulnerabilities/{vid}", headers=h).json()
    assert v["severity"] == "CRITICAL" and v["sla_due_at"][:10] == _day(3) and v["sla_overridden"]
    # back to the policy: from the effective grade
    app_client.patch(f"/api/vulnerabilities/{vid}", headers=h, json={"sla_due_at": None})
    assert app_client.get(f"/api/vulnerabilities/{vid}", headers=h).json()["sla_due_at"][:10] == _day(5)


# ── rules: CRUD, preview, regrade on demand ─────────────────────────────────────────────

def test_builtins_are_seeded_lazily_and_protected(app_client):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    assert _q("SELECT count(*) AS n FROM vuln_severity_rules WHERE tenant_id=:t", t=tid)[0]["n"] == 0
    rules = _rules(app_client, h)
    assert [r["builtin_key"] for r in rules] == [
        "sensitive-port-internet", "high-risk-port-internet", "ssh-password-auth-internet",
        "ssh-weak-config-internal", "ssh-weak-config-internet", "default-login",
        "sensitive-port-critical-asset"]
    assert all(r["is_builtin"] and r["enabled"] for r in rules)
    assert len(_rules(app_client, h)) == 7                                  # seeded once
    rid = rules[0]["id"]
    assert app_client.delete(f"/api/vulnerabilities/severity-rules/{rid}", headers=h).status_code == 409
    assert app_client.patch(f"/api/vulnerabilities/severity-rules/{rid}", headers=h,
                            json={"target_severity": "LOW"}).status_code == 400
    assert app_client.patch(f"/api/vulnerabilities/severity-rules/{rid}", headers=h,
                            json={"conditions": {"ports": [1]}}).status_code == 400
    assert app_client.patch(f"/api/vulnerabilities/severity-rules/{rid}", headers=h,
                            json={"enabled": False, "priority": 5}).status_code == 200
    r = _rule_by_key(app_client, h, "sensitive-port-internet")
    assert (r["enabled"], r["priority"]) == (False, 5)
    acts = [a for a in _activity(tid, entity_id=rid)]
    assert [a["action"] for a in acts] == ["vulnerability.severity_rule_updated"]
    detail = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND entity_id=:e", t=tid, e=rid)[0]["detail"]
    detail = json.loads(detail) if isinstance(detail, str) else detail
    assert detail["before"]["enabled"] is True and detail["after"]["enabled"] is False
    # an ingest seeds them too, for an organisation that never opened the rules
    o2 = _org(app_client)
    _import(app_client, o2["h"], "p.jsonl", _naabu(PUBLIC_IP, (22,)), fmt="naabu")
    assert _q("SELECT count(*) AS n FROM vuln_severity_rules WHERE tenant_id=:t", t=o2["tid"])[0]["n"] == 7


def test_rule_changes_regrade_only_on_demand_after_a_preview(app_client):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    _kiam_shaped(app_client, h, PRIVATE_IP)
    before = {k: v["severity"] for k, v in _grades(app_client, h, PRIVATE_IP).items()}
    # nothing pending with the stored rules
    p = app_client.post("/api/vulnerabilities/severity-rules/preview", headers=h).json()
    assert (p["changed"], p["draft"], p["open"]) == (0, False, 6)
    # a draft rule, previewed before it is saved
    p = app_client.post("/api/vulnerabilities/severity-rules/preview", headers=h, json={"rule": CUSTOM}).json()
    assert p["draft"] and p["changed"] == 1 and p["transitions"] == {"INFO→HIGH": 1}
    assert p["items"][0]["port"] == 5672 and p["items"][0]["rule_name"] == "Broker port internal"
    r = app_client.post("/api/vulnerabilities/severity-rules", headers=h, json=CUSTOM)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    # saved, but no finding moved
    assert {k: v["severity"] for k, v in _grades(app_client, h, PRIVATE_IP).items()} == before
    p = app_client.post("/api/vulnerabilities/severity-rules/preview", headers=h).json()
    assert p["changed"] == 1
    # editing the draft of an existing rule replaces it in the preview
    p = app_client.post("/api/vulnerabilities/severity-rules/preview", headers=h,
                        json={"rule_id": rid, "rule": {**CUSTOM, "target_severity": "LOW"}}).json()
    assert p["transitions"] == {"INFO→LOW": 1} and p["changed_without_draft"] == 1
    # the Admin re-grades
    r = app_client.post("/api/vulnerabilities/regrade", headers=h)
    assert r.status_code == 200 and r.json()["changed"] == 1
    g = _grades(app_client, h, PRIVATE_IP)[("open-port", 5672)]
    assert (g["severity"], g["severity_rule_id"], g["severity_rule_name"]) == ("HIGH", rid, "Broker port internal")
    assert g["sla_due_at"][:10] == _day(-10 + 30)
    assert next(x for x in _rules(app_client, h) if x["id"] == rid)["applied_to_open"] == 1
    # order by the log's seq: created_at has one-second resolution and id is a random uuid
    acts = [r["action"] for r in _q(
        "SELECT action FROM activity_log WHERE tenant_id=:t ORDER BY seq", t=tid)
        if r["action"].startswith("vulnerability.severity_rule") or r["action"] == "vulnerability.regraded"]
    assert acts == ["vulnerability.severity_rule_created", "vulnerability.regraded"]
    # deleting the custom rule keeps the grade (FK SET NULL) until the next re-grade
    assert app_client.delete(f"/api/vulnerabilities/severity-rules/{rid}", headers=h).status_code == 200
    g = _grades(app_client, h, PRIVATE_IP)[("open-port", 5672)]
    assert (g["severity"], g["severity_rule_id"]) == ("HIGH", None)
    app_client.post("/api/vulnerabilities/regrade", headers=h)
    assert _grades(app_client, h, PRIVATE_IP)[("open-port", 5672)]["severity"] == "INFO"


@pytest.mark.parametrize("bad", [
    {"conditions": {}},
    {"conditions": {"ports": [70000]}},
    {"conditions": {"ports": [22], "exposure_in": ["MOON"]}},
    {"conditions": {"ports": [22], "asset_criticality_in": ["EXTREME"]}},
    {"action": "DOUBLE"},
    {"target_severity": "SEVERE"},
    {"name": "   "},
    {"priority": -1},
    {"conditions": {"ports": [22], "unknown": [1]}},
])
def test_rule_validation(app_client, bad):
    h = _org(app_client)["h"]
    body = {**CUSTOM, **bad}
    r = app_client.post("/api/vulnerabilities/severity-rules", headers=h, json=body)
    assert r.status_code in (400, 422), r.text


# ── RBAC and isolation ──────────────────────────────────────────────────────────────────

def test_rbac_rules_write_needs_approve(app_client):
    o = _org(app_client)
    h, tid = o["h"], o["tid"]
    _import(app_client, h, "p.jsonl", _naabu(PUBLIC_IP, (22,)), fmt="naabu")
    rid = app_client.post("/api/vulnerabilities/severity-rules", headers=h, json=CUSTOM).json()["id"]
    vid = _vulns(app_client, h)[0]["id"]
    eh, _ = _member_with_role(app_client, tid, "Editor")
    vh, _ = _member_with_role(app_client, tid, "Viewer")
    for who in (eh, vh):
        assert app_client.get("/api/vulnerabilities/severity-rules", headers=who).status_code == 200
        assert app_client.post("/api/vulnerabilities/severity-rules/preview", headers=who).status_code == 200
        for method, path, body in (
                ("post", "/api/vulnerabilities/severity-rules", CUSTOM),
                ("patch", f"/api/vulnerabilities/severity-rules/{rid}", {"enabled": False}),
                ("delete", f"/api/vulnerabilities/severity-rules/{rid}", None),
                ("post", "/api/vulnerabilities/regrade", None)):
            kw = {"json": body} if body is not None else {}
            assert getattr(app_client, method)(path, headers=who, **kw).status_code == 403, (method, path)
    # an Editor may grade one finding by hand (edit); a Viewer may not
    body = {"severity": "LOW", "severity_reason": "Behind the VPN"}
    assert app_client.patch(f"/api/vulnerabilities/{vid}", headers=vh, json=body).status_code == 403
    assert app_client.patch(f"/api/vulnerabilities/{vid}", headers=eh, json=body).status_code == 200
    # a custom role holding vulnerabilities.approve (an auditor) can write rules
    with _owner().begin() as c:
        role = str(uuid.uuid4())
        c.execute(sqltext("INSERT INTO roles (id, tenant_id, name) VALUES (:i, :t, 'Auditor 95')"),
                  {"i": role, "t": tid})
        for action in ("view", "approve"):
            c.execute(sqltext("INSERT INTO role_permissions (role_id, module, action) VALUES (:r, 'vulnerabilities', :a)"),
                      {"r": role, "a": action})
    ah, _ = _member_with_role(app_client, tid, "Auditor 95")
    assert app_client.patch(f"/api/vulnerabilities/severity-rules/{rid}", headers=ah,
                            json={"enabled": False}).status_code == 200


def test_another_organisation_never_sees_or_touches_the_rules(app_client):
    from api.core.database import engine, tenant_scope
    a, b = _org(app_client), _org(app_client)
    rid = app_client.post("/api/vulnerabilities/severity-rules", headers=a["h"], json=CUSTOM).json()["id"]
    _import(app_client, a["h"], "p.jsonl", _naabu(PRIVATE_IP, (5672,)), fmt="naabu")
    app_client.post("/api/vulnerabilities/regrade", headers=a["h"])
    assert rid not in {r["id"] for r in _rules(app_client, b["h"])}
    for method, path, body in (("patch", f"/api/vulnerabilities/severity-rules/{rid}", {"enabled": False}),
                               ("delete", f"/api/vulnerabilities/severity-rules/{rid}", None),
                               ("post", "/api/vulnerabilities/severity-rules/preview",
                                {"rule_id": rid, "rule": CUSTOM})):
        kw = {"json": body} if body is not None else {}
        assert getattr(app_client, method)(path, headers=b["h"], **kw).status_code == 404, (method, path)
    assert next(r for r in _rules(app_client, a["h"]) if r["id"] == rid)["enabled"] is True
    # RLS: the app role in B's scope sees none of A's rules and cannot write one for A
    for scope, want in ((a["tid"], 8), (b["tid"], 0)):
        with tenant_scope(scope), engine.connect() as c:
            n = c.execute(sqltext("SELECT count(*) FROM vuln_severity_rules WHERE tenant_id = :t"),
                          {"t": a["tid"]}).scalar()
            assert n == want, (scope, n)
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO vuln_severity_rules (tenant_id, name, conditions, action, "
                                  "target_severity) VALUES (:t, 'x', '{\"ports\": [1]}', 'SET', 'LOW')"),
                          {"t": a["tid"]})
        with engine.begin() as c:
            n = c.execute(sqltext("UPDATE vuln_severity_rules SET enabled = false WHERE id = :i"),
                          {"i": rid}).rowcount
            assert n == 0
    # the composite FK: B's finding can never point at A's rule
    _import(app_client, b["h"], "p.jsonl", _naabu(PRIVATE_IP, (5672,)), fmt="naabu")
    bvid = _vulns(app_client, b["h"])[0]["id"]
    with pytest.raises(Exception, match="vuln_sev_rule_fk"):
        with _owner().begin() as c:
            c.execute(sqltext("UPDATE vulnerabilities SET severity_rule_id = :r WHERE id = :v"),
                      {"r": rid, "v": bvid})
    rls = _q("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'vuln_severity_rules'")[0]
    assert rls["relrowsecurity"] and rls["relforcerowsecurity"]


# ── exports and findings ────────────────────────────────────────────────────────────────

def test_exports_and_findings_carry_both_grades_and_the_rule(app_client):
    o = _org(app_client)
    h = o["h"]
    _kiam_shaped(app_client, h, PUBLIC_IP)
    r = app_client.get("/api/vulnerabilities/export.csv", headers=h)
    rows = list(csv.DictReader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert {"Severity", "Scanner severity", "Severity rule", "Severity reason"} <= set(rows[0])
    p22 = next(x for x in rows if x["Port"] == "22" and x["Rule"] == "open-port")
    assert (p22["Severity"], p22["Scanner severity"]) == ("HIGH", "INFO")
    assert p22["Severity rule"] == "Weak SSH configuration reachable from the internet"
    assert "Scanner said INFO" in p22["Severity reason"]
    import openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(app_client.get("/api/vulnerabilities/export.xlsx", headers=h).content))
    head = [c.value for c in wb["Vulnerabilities"][1]]
    assert head[:4] == ["Severity", "Scanner severity", "Severity rule", "Severity reason"]
    text = _pdf_text(app_client, h, "/api/vulnerabilities/sla-report.pdf")
    assert "Severity adjusted in context" in text and "Scanner" in text
    # a finding raised from the vulnerability says both grades and the rule
    vid = _grades(app_client, h, PUBLIC_IP)[("open-port", 5432)]["id"]
    f = app_client.post(f"/api/vulnerabilities/{vid}/finding", headers=h, json={})
    assert f.status_code == 201, f.text
    fd = app_client.get(f"/api/findings/{f.json()['id']}", headers=h).json()
    assert "scanner: INFO" in fd["description"] and "Database, RDP, Telnet or SMB port" in fd["description"]
    assert fd["risk_rating"] == "high"
    linked = fd["vulnerabilities"][0]
    assert (linked["severity"], linked["scanner_severity"], linked["severity_source"]) == ("HIGH", "INFO", "RULE")
    # a manual grade is spelled out too
    vid2 = _grades(app_client, h, PUBLIC_IP)[("open-port", 5672)]["id"]
    app_client.patch(f"/api/vulnerabilities/{vid2}", headers=h,
                     json={"severity": "LOW", "severity_reason": "Broker bound to localhost"})
    f2 = app_client.post(f"/api/vulnerabilities/{vid2}/finding", headers=h, json={}).json()
    d2 = app_client.get(f"/api/findings/{f2['id']}", headers=h).json()["description"]
    assert "set by hand" in d2 and "Broker bound to localhost" in d2


def test_static_rule_routes_are_not_taken_for_ids(app_client):
    h = _org(app_client)["h"]
    assert app_client.get("/api/vulnerabilities/severity-rules", headers=h).status_code == 200
    assert app_client.post("/api/vulnerabilities/severity-rules/preview", headers=h).status_code == 200
    assert app_client.post("/api/vulnerabilities/regrade", headers=h).status_code == 200
