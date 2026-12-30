"""#92 — custom Fleet / osquery checks in Control tests.

Against test_56's stateful FakeStack (a fake bundled Fleet on httpx.MockTransport):

  • the guardrails (accept / deny by statement, keyword and table) and every template, whose
    fixtures run in SQLite (osquery's dialect);
  • create → its control_tests row (custom_fleet.<slug>), linked controls, interval, version 1;
  • the push: a global policy named "AuditRail custom · <slug>"; two pack syncs leave it in place,
    and the custom reconcile never deletes an "AuditRail · " pack policy;
  • results map to check_key custom.<slug> (category OTHER, with severity), and the Servers
    drawer shows them under "Custom";
  • evaluation PASS / FAIL / ERROR / SKIP, finding on FAIL, exceptions suppress it, evidence on
    PASS (once, then the 24-hour dedupe), Run all includes custom checks;
  • disable / delete → the Fleet policy goes and the host results are pruned; delete keeps runs;
  • RBAC (Editor cannot add or change a query, Admin can, a custom role with add can);
  • two-tenant isolation on the three tables (RLS) and every /custom route;
  • ensure_catalog never touches custom_fleet.* rows; an external Fleet stays read-only;
  • the hand migration: twice, silent, = schema.sql, refused as app_rw, Admin-only backfill.
"""

from __future__ import annotations

import json
import re
import sqlite3
import uuid
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text as sqltext

from tests.test_56_fleet_agent import FLEET, FakeStack, _host, _org, _sync, bundled, stack  # noqa: F401
from tests.test_rbac import _member_with_role

ROOT = Path(__file__).resolve().parent.parent
MIG = ROOT / "db" / "migrations" / "92-custom-fleet-checks.sql"
TABLES = ("custom_host_checks", "custom_host_check_versions", "control_test_evidence")
PREFIX = "AuditRail custom · "
NOW = "2026-12-01T00:00:00Z"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **p):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), p).mappings().all()


def _scalar(sql, **p):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), p).scalar()


def _exec(sql, **p):
    with _owner().begin() as c:
        c.execute(sqltext(sql), p)


def _control(tid):
    """A control from the library every new organisation is seeded with."""
    cid = _scalar("SELECT id FROM controls WHERE tenant_id=:t AND status='active' ORDER BY code LIMIT 1", t=tid)
    assert cid, "signup seeds the control library"
    return cid


def _create(client, h, *, expect=201, **body):
    payload = {"template_key": "linux_faillock_deny", "template_params": {"max_attempts": 3}}
    payload.update(body)
    r = client.post("/api/control-tests/custom", headers=h, json=payload)
    assert r.status_code == expect, r.text
    return r.json()


def _push(client, h, chk, expect=200):
    r = client.post(f"/api/control-tests/custom/{chk['id']}/sync", headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def _custom_policies(stack):
    return {p["name"]: p for p in stack.policies.values() if p["name"].startswith(PREFIX)}


def _pack_policies(stack):
    from api.domain import fleet_packs as fp
    return {p["name"]: p for p in stack.policies.values() if p["name"].startswith(fp.NAME_PREFIX)}


def _hosts_with(stack, chk, results: dict[int, str]):
    """Fleet reports this custom policy on these hosts: {fleet host id: 'pass' | 'fail' | ''}."""
    pid = _custom_policies(stack)[PREFIX + chk["slug"]]["id"]
    stack.hosts = [_host(1, "web-01"), _host(2, "db-01", ip="10.0.0.11"),
                   _host(3, "win-01", platform="windows", os_version="Microsoft Windows Server 2022",
                         ip="10.0.0.12")]
    stack.host_policies = {hid: [{"id": pid, "name": PREFIX + chk["slug"], "response": resp}]
                           for hid, resp in results.items()}


def _results(o, chk):
    return _scalar("SELECT count(*) FROM host_check_results WHERE tenant_id=:t AND check_key=:k",
                   t=o["tid"], k="custom." + chk["slug"])


def _run(client, h, test_id):
    r = client.post(f"/api/control-tests/{test_id}/run", headers=h)
    assert r.status_code == 202, r.text
    return r.json()


def _http(stack):
    from api.integrations.connectors.fleet import authenticate
    from api.integrations.http import IntegrationHttp
    http = IntegrationHttp(FLEET, mode="BUNDLED", transport=httpx.MockTransport(stack))
    authenticate(http, "fleet-api-token-xyz")
    return http


# ── guardrails ──────────────────────────────────────────────────────────────────────────

GOOD = [
    "SELECT 1 FROM security_profile_info WHERE lockout_bad_count BETWEEN 1 AND 5;",
    "select 1 from users where username = 'root'",
    "WITH admins AS (SELECT uid FROM user_groups WHERE gid = 0) SELECT 1 FROM users u, admins a "
    "WHERE u.uid = a.uid",
    "SELECT 1 FROM processes WHERE name LIKE '%delete%' -- a DROP in a comment is fine",
    "/* header */ SELECT replace(version, '.', '') FROM os_version",
    "SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM deb_packages WHERE name = 'telnet')",
    "SELECT 1 FROM file WHERE path = '/etc/passwd' AND substr(mode, -1) NOT IN ('2', '3')",
    "SELECT 1 FROM yara WHERE path = '/tmp/x' AND sigfile = '/etc/yara/rules.yar'",
    "SELECT 1 FROM (SELECT count(*) AS n FROM users) AS t WHERE t.n > 0",
    'SELECT 1 FROM (SELECT count(*) AS n FROM users) AS t, json_each(t.n) AS j',
    'SELECT 1 FROM users JOIN user_groups USING (uid), groups g',
    "SELECT coalesce(nullif(name, ''), 'x') FROM processes WHERE name = 'curl'",
    "SELECT 1 FROM users JOIN user_groups USING (uid) LEFT JOIN groups g ON g.gid = user_groups.gid",
]

BAD = [
    ("", "empty"),
    ("-- only a comment", "only comments"),
    ("DROP TABLE users", "must start with SELECT"),
    ("SELECT 1; SELECT 2", "one statement"),
    ("SELECT 1;;", "one statement"),
    ("/* SELECT */ DELETE FROM users", "DELETE is not allowed"),
    ("SELECT 1 FROM users WHERE 1 = (UPDATE x SET y = 1)", "UPDATE is not allowed"),
    ("WITH x AS (SELECT 1) INSERT INTO t SELECT * FROM x", "INSERT is not allowed"),
    ("SELECT 1 FROM users; ATTACH DATABASE '/tmp/x' AS y", "ATTACH"),
    ("PRAGMA table_info(users)", "PRAGMA"),
    ("SELECT 1 FROM users WHERE 1; VACUUM", "VACUUM"),
    ("SELECT * FROM curl WHERE url = 'http://198.51.100.1/'", "curl table is not allowed"),
    ("SELECT * FROM curl_certificate WHERE hostname = 'x'", "curl_certificate table"),
    ("SELECT * FROM carves", "carves table"),
    ("SELECT * FROM users u JOIN \"carves\" c ON 1", "carves table"),
    ("SELECT * FROM ec2_instance_metadata", "cloud metadata"),
    ("SELECT * FROM yara WHERE path = '/bin/ls' AND sigurl = 'https://198.51.100.1/r'", "sigurl"),
    ("SELECT * FROM file WHERE path LIKE '/%%'", "root of a drive"),
    ("SELECT * FROM hash WHERE directory LIKE 'C:\\%'", "root of a drive"),
    ("SELECT * FROM macadmins_unified_log", "not a core osquery table"),
    ("SELECT * FROM my_atc_table", "not a core osquery table"),
    ('SELECT 1 FROM os_version JOIN users ON 1 = 1, curl', 'curl table is not allowed'),
    ('SELECT 1 FROM os_version JOIN users, carves', 'carves table'),
    ('SELECT 1 FROM (users), curl', 'curl table is not allowed'),
    ('SELECT 1 FROM os_version, (SELECT 1 FROM users) x, my_atc_table', 'not a core osquery table'),
    ('SELECT 1 FROM os_version JOIN users ON 1 = 1, my_atc_table', 'not a core osquery table'),
    ("SELECT 1 FROM 'curl'", 'single-quoted strings'),
    ('WITH curl AS (SELECT 1) SELECT 1 FROM curl', 'curl table is not allowed'),
    ('SELECT 1 FROM yara WHERE path = \'/bin/ls\' AND "sigurl" = \'https://198.51.100.1/r\'', 'sigurl'),
    ("SELECT load_extension('/tmp/evil.so')", "load_extension"),
    ("SELECT 'unclosed", "never closed"),
    ("SELECT 1 FROM users /* open", "never closed"),
    ("SELECT 1 FROM users WHERE x = '" + "a" * 9000 + "'", "longer than 8 KB"),
]


@pytest.mark.parametrize("query", GOOD)
def test_guard_accepts_read_only_core_queries(query):
    from api.domain import osquery_guard as g
    out = g.check(query)
    assert not out.query.endswith(";") and out.sha256 == g.sha256(out.query)


@pytest.mark.parametrize("query,why", BAD)
def test_guard_denies(query, why):
    from api.domain import osquery_guard as g
    with pytest.raises(g.GuardError) as e:
        g.check(query)
    assert any(why.lower() in p.lower() for p in e.value.problems), e.value.problems


def test_guard_semantics_text_and_prefixes_are_distinct():
    from api.domain import custom_checks as cc
    from api.domain import fleet_packs as fp
    from api.domain import osquery_guard as g
    assert "at least one row" in g.PASS_SEMANTICS
    assert cc.CUSTOM_PREFIX == PREFIX
    # the trap: apply_packs deletes every "AuditRail · …" policy the pack does not have
    assert not (cc.CUSTOM_PREFIX + "x").startswith(fp.NAME_PREFIX)
    assert not (fp.NAME_PREFIX + "x").startswith(cc.CUSTOM_PREFIX)


# ── templates ───────────────────────────────────────────────────────────────────────────

def _sqlite_passes(query: str, tables: dict) -> bool:
    db = sqlite3.connect(":memory:")
    for name, (cols, rows) in tables.items():
        db.execute(f"CREATE TABLE {name} ({', '.join(cols)})")
        db.executemany(f"INSERT INTO {name} VALUES ({', '.join('?' * len(cols))})", rows)
    return bool(db.execute(query).fetchall())


def test_every_template_renders_guarded_sql_that_passes_and_fails_its_fixtures():
    from api.domain import custom_checks as cc
    from api.domain import osquery_guard as g
    from api.domain import osquery_templates as T
    assert {t.key for t in T.TEMPLATES} == {
        "windows_lockout_threshold", "linux_faillock_deny", "service_running",
        "registry_value_equals", "file_not_world_writable", "package_installed", "kernel_parameter"}
    for tpl in T.TEMPLATES:
        assert tpl.fixtures, tpl.key
        assert {f.passes for f in tpl.fixtures} == {True, False}, tpl.key
        for fx in tpl.fixtures:
            out = tpl.render(fx.params)
            g.check(out["query"])                                  # the guard accepts it
            assert out["platforms"] and set(out["platforms"]) <= set(cc.PLATFORMS)
            assert out["severity"] in cc.SEVERITIES and out["name"] and out["resolution"]
            assert _sqlite_passes(out["query"], fx.tables) is fx.passes, (tpl.key, fx.params)
        assert tpl.public()["params"]


@pytest.mark.parametrize("key,params,why", [
    ("windows_lockout_threshold", {"max_attempts": 0}, "between 1 and 50"),
    ("windows_lockout_threshold", {"max_attempts": "three"}, "whole number"),
    ("windows_lockout_threshold", {"nope": 1}, "not a setting"),
    ("service_running", {"os": "linux", "service": "auditd'; DROP TABLE x; --"}, "not valid"),
    ("service_running", {"os": "solaris", "service": "auditd"}, "one of"),
    ("registry_value_equals", {"key": "HKEY_LOCAL_MACHINE\\Soft'ware", "value_name": "x",
                               "expected": "1"}, "not valid"),
    ("file_not_world_writable", {"path": "/etc/%"}, "not valid"),
    ("package_installed", {"os": "linux", "package": "", "state": "installed"}, "required"),
    ("kernel_parameter", {"name": "net.ipv4.ip_forward", "op": "le", "value": "abc"}, "whole number"),
    ("no_such_template", {}, "unknown template"),
])
def test_template_parameters_are_validated(key, params, why):
    from api.domain import osquery_templates as T
    with pytest.raises(T.TemplateError, match=why):
        T.render(key, params)


# ── create ──────────────────────────────────────────────────────────────────────────────

def test_templates_route_and_validate_are_dry(bundled, app_client):
    o = bundled
    r = app_client.get("/api/control-tests/custom/templates", headers=o["h"])
    assert r.status_code == 200
    body = r.json()
    assert "at least one row" in body["pass_semantics"] and len(body["templates"]) == 7
    ok = app_client.post("/api/control-tests/custom/validate", headers=o["h"],
                         json={"template_key": "windows_lockout_threshold", "template_params": {"max_attempts": 3}})
    assert ok.json()["ok"] is True and ok.json()["platforms"] == ["windows"]
    bad = app_client.post("/api/control-tests/custom/validate", headers=o["h"],
                          json={"query": "SELECT * FROM curl"}).json()
    assert bad["ok"] is False and "curl" in bad["problems"][0]
    assert _scalar("SELECT count(*) FROM custom_host_checks WHERE tenant_id=:t", t=o["tid"]) == 0
    assert not _custom_policies(o["stack"])


def test_create_owns_a_control_test_with_links_interval_and_version(bundled, app_client):
    o = bundled
    cid = _control(o["tid"])
    chk = _create(app_client, o["h"], control_ids=[cid], interval_minutes=360, severity="HIGH")
    assert re.fullmatch(r"[a-z0-9_]{3,48}", chk["slug"]) and chk["slug"].startswith("linux_pam_faillock")
    assert chk["test_key"] == "custom_fleet." + chk["slug"] and chk["platforms"] == ["linux"]
    assert chk["fleet_status"] == "PENDING" and chk["fleet_policy_id"] is None
    row = _q("SELECT * FROM control_tests WHERE id=:i", i=chk["control_test_id"])[0]
    assert (row["test_key"], row["source_type"], row["interval_minutes"], row["enabled"]) == \
        (chk["test_key"], "fleet", 360, True)
    assert [r["control_id"] for r in _q("SELECT control_id FROM control_test_controls WHERE test_id=:i",
                                        i=row["id"])] == [cid]
    v = _q("SELECT * FROM custom_host_check_versions WHERE check_id=:i", i=chk["id"])
    assert len(v) == 1 and v[0]["query"] == chk["query"] and v[0]["platforms"] == ["linux"]
    # in the Control tests list like any other test, with its custom block on the detail
    listed = {t["test_key"]: t for t in app_client.get("/api/control-tests", headers=o["h"]).json()}
    assert listed[chk["test_key"]]["controls"][0]["id"] == cid
    detail = app_client.get(f"/api/control-tests/{row['id']}", headers=o["h"]).json()
    assert detail["custom"]["id"] == chk["id"] and detail["catalog"] is None
    # activity: the sha256 of the query, never its text
    act = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND action='custom_check.created'", t=o["tid"])
    d = json.loads(act[0]["detail"])
    assert d["query_sha256"] == chk["query_sha256"] and "augeas" not in act[0]["detail"]
    assert "augeas" in chk["query"]
    # identifiers are unique per organisation
    again = _create(app_client, o["h"])
    assert again["slug"] != chk["slug"] and again["slug"].startswith(chk["slug"][:40])
    _create(app_client, o["h"], slug=chk["slug"], expect=409)
    _create(app_client, o["h"], query="SELECT * FROM carves", template_key=None, platforms=["linux"],
            name="x", expect=400)
    _create(app_client, o["h"], query="SELECT 1 FROM users", template_key=None, platforms=[], name="x", expect=400)


def test_ensure_catalog_never_deletes_or_rewrites_custom_rows(bundled, app_client):
    from api.control_tests import engine as ct
    from api.core.database import engine, tenant_scope
    o = bundled
    chk = _create(app_client, o["h"], name="My own check")
    for _ in range(2):
        with tenant_scope(o["tid"]), engine.begin() as conn:
            ct.ensure_catalog(conn, o["tid"])
    row = _q("SELECT name, test_key FROM control_tests WHERE id=:i", i=chk["control_test_id"])
    assert row and row[0]["name"] == "My own check"
    from tests.test_37_control_tests import ALL_KEYS
    keys = {r["test_key"] for r in _q("SELECT test_key FROM control_tests WHERE tenant_id=:t", t=o["tid"])}
    assert keys == ALL_KEYS | {chk["test_key"]}


# ── the Fleet push ──────────────────────────────────────────────────────────────────────

def test_push_creates_the_custom_policy_and_pack_syncs_keep_it(bundled, app_client):
    o, s = bundled, bundled["stack"]
    packs_before = set(_pack_policies(s))
    chk = _create(app_client, o["h"])
    out = _push(app_client, o["h"], chk)
    pol = _custom_policies(s)[PREFIX + chk["slug"]]
    assert out["fleet_status"] == "SYNCED" and out["fleet_policy_id"] == pol["id"]
    assert pol["query"] == chk["query"] and pol["platform"] == "linux"
    # two full syncs: apply_packs runs each time and must not retire the custom policy
    for _ in range(2):
        assert _sync(app_client, o)["status"] in ("SUCCEEDED", "PARTIAL")
    assert _custom_policies(s)[PREFIX + chk["slug"]]["id"] == pol["id"]
    assert set(_pack_policies(s)) == packs_before
    assert s.calls["policy_create"] == len(packs_before) + 1        # nothing created twice
    act = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND action='custom_check.synced'", t=o["tid"])
    assert json.loads(act[0]["detail"])["query_sha256"] == chk["query_sha256"]


def test_the_two_reconciles_never_delete_each_others_policies(stack):
    from api.domain import custom_checks as cc
    from api.domain import fleet_packs as fp
    from api.integrations.connectors.fleet import apply_custom_checks, apply_packs
    http = _http(stack)
    stack.policies[1] = {"id": 1, "name": fp.NAME_PREFIX + "Retired pack policy", "query": "SELECT 1"}
    stack.policies[2] = {"id": 2, "name": PREFIX + "orphan_check", "query": "SELECT 1"}
    stack.policies[3] = {"id": 3, "name": "Customer's own", "query": "SELECT 1"}
    apply_packs(http)
    assert 1 not in stack.policies and 2 in stack.policies and 3 in stack.policies
    stack.policies[4] = {"id": 4, "name": fp.NAME_PREFIX + "Another retired one", "query": "SELECT 1"}
    packs = set(_pack_policies(stack))
    live = {"id": "c1", "slug": "live_one", "name": "Live", "description": None, "resolution": None,
            "query": "SELECT 1 FROM users", "platforms": ["linux"], "active": True}
    out = apply_custom_checks(http, [live, {**live, "id": "c2", "slug": "gone_one", "active": False}])
    assert set(_pack_policies(stack)) == packs and 4 in stack.policies and 3 in stack.policies
    assert 2 not in stack.policies                                  # the orphan custom one
    assert set(_custom_policies(stack)) == {cc.fleet_name("live_one")}
    assert out["created"] == 1 and out["removed"] == 1
    # idempotent, and a concurrent create (409) adopts the existing policy
    again = apply_custom_checks(http, [live])
    assert again["created"] == again["updated"] == again["removed"] == 0
    stack.fail_once[("GET", "/api/v1/fleet/global/policies")] = httpx.Response(
        200, json={"policies": []})
    raced = apply_custom_checks(http, [live])
    assert raced["policies"]["c1"] == out["policies"]["c1"] and not raced["errors"]


def test_results_map_to_custom_slug_and_show_under_custom(bundled, app_client):
    o, s = bundled, bundled["stack"]
    chk = _create(app_client, o["h"], severity="CRITICAL")
    _push(app_client, o["h"], chk)
    _hosts_with(s, chk, {1: "pass", 2: "fail", 3: ""})
    _sync(app_client, o)
    rows = {r["hostname"]: r for r in _q(
        "SELECT h.hostname, r.* FROM host_check_results r JOIN integration_hosts h ON h.id = r.host_id "
        "WHERE r.tenant_id=:t AND r.check_key LIKE 'custom.%'", t=o["tid"])}
    key = "custom." + chk["slug"]
    assert {k: (r["check_key"], r["result"], r["category"]) for k, r in rows.items()} == {
        "web-01": (key, "PASS", "OTHER"), "db-01": (key, "FAIL", "OTHER"), "win-01": (key, "UNKNOWN", "OTHER")}
    assert rows["db-01"]["detail"]["severity"] == "CRITICAL" and rows["db-01"]["detail"]["custom"] is True
    # no fleet.policy.<id> twin of the custom policy
    assert _scalar("SELECT count(*) FROM host_check_results WHERE tenant_id=:t AND check_key LIKE 'fleet.policy.%'",
                   t=o["tid"]) == 0
    hid = _scalar("SELECT id FROM integration_hosts WHERE tenant_id=:t AND hostname='db-01'", t=o["tid"])
    drawer = app_client.get(f"/api/servers/{hid}", headers=o["h"]).json()
    group = next(g for g in drawer["checks"] if g["category"] == "CUSTOM")
    assert group["label"] == "Custom"
    assert group["checks"][0]["severity"] == "CRITICAL" and group["checks"][0]["result"] == "FAIL"
    detail = app_client.get(f"/api/control-tests/custom/{chk['id']}", headers=o["h"]).json()
    assert {h["hostname"]: h["result"] for h in detail["hosts"]} == {"web-01": "PASS", "db-01": "FAIL"}


# ── evaluation, findings, evidence ──────────────────────────────────────────────────────

def test_evaluation_error_fail_pass_finding_and_evidence(bundled, app_client):
    o, s = bundled, bundled["stack"]
    cid = _control(o["tid"])
    chk = _create(app_client, o["h"], control_ids=[cid])
    tid_ = chk["control_test_id"]
    _sync(app_client, o)                                             # a fresh source
    # pushed by the sync; no host has answered yet
    r = _run(app_client, o["h"], tid_)["run"]
    assert r["result"] == "ERROR" and "No Linux host has reported" in r["summary"]

    _hosts_with(s, chk, {1: "pass", 2: "fail"})
    _sync(app_client, o)
    out = _run(app_client, o["h"], tid_)
    run = out["run"]
    assert run["result"] == "FAIL" and out["finding_created"] is True
    assert [ref["kind"] for ref in run["failing_refs"]] == ["host"]
    assert run["failing_refs"][0]["label"] == "db-01"
    assert run["details"]["hosts_failing"] == 1 and run["details"]["hosts_checked"] == 2
    f = _q("SELECT f.reference, f.control_id FROM control_test_findings l JOIN findings f ON f.id = l.finding_id "
           "WHERE l.test_id=:i", i=tid_)
    assert f[0]["reference"].startswith("CT-") and f[0]["control_id"] == cid
    assert _scalar("SELECT count(*) FROM control_test_evidence WHERE tenant_id=:t", t=o["tid"]) == 0

    _hosts_with(s, chk, {1: "pass", 2: "pass", 3: "fail"})          # the Windows host is not in scope
    _sync(app_client, o)
    first = _run(app_client, o["h"], tid_)
    assert first["run"]["result"] == "PASS" and first["finding_resolved"] is True
    ev = _q("SELECT e.*, l.run_id FROM control_test_evidence l JOIN evidence e ON e.id = l.evidence_id "
            "WHERE l.tenant_id=:t", t=o["tid"])
    assert len(ev) == 1 and ev[0]["run_id"] == first["run"]["id"]
    assert ev[0]["state"] == "FULFILLED" and ev[0]["medium"] == "FILE" and ev[0]["evidence_type"] == "Report"
    assert _q("SELECT control_id FROM evidence_controls WHERE evidence_id=:e", e=ev[0]["id"])[0]["control_id"] == cid
    from api.core import storage
    key = _scalar("SELECT storage_key FROM files WHERE id=:f", f=ev[0]["file_id"])
    csv_text = storage.path_for(key).read_text(encoding="utf-8-sig")
    assert csv_text.splitlines()[0].startswith("hostname,platform")
    assert "web-01" in csv_text and "db-01" in csv_text and "win-01" not in csv_text

    _run(app_client, o["h"], tid_)                                   # PASS again, same day: no new evidence
    assert _scalar("SELECT count(*) FROM control_test_evidence WHERE tenant_id=:t", t=o["tid"]) == 1
    _exec("ALTER TABLE control_test_evidence DISABLE TRIGGER USER")
    _exec("UPDATE control_test_evidence SET created_at = '2026-01-01T00:00:00Z' WHERE tenant_id=:t", t=o["tid"])
    _exec("ALTER TABLE control_test_evidence ENABLE TRIGGER USER")
    _run(app_client, o["h"], tid_)                                   # > 24 h after the last: a new one
    assert _scalar("SELECT count(*) FROM control_test_evidence WHERE tenant_id=:t", t=o["tid"]) == 2

    # stale bundled Fleet data (#97's window: 2 × 15 min, floor 1 h) is an ERROR, never a PASS
    _exec("UPDATE connectors SET last_success_at = '2026-01-01T00:00:00Z' WHERE id=:c", c=o["cid"])
    stale = _run(app_client, o["h"], tid_)["run"]
    assert stale["result"] == "ERROR" and "out of date" in stale["summary"]


def test_an_exception_suppresses_the_finding(bundled, app_client):
    o, s = bundled, bundled["stack"]
    chk = _create(app_client, o["h"])
    _push(app_client, o["h"], chk)
    _hosts_with(s, chk, {1: "fail"})
    _sync(app_client, o)
    from tests.test_37_control_tests import _day
    r = app_client.post(f"/api/control-tests/{chk['control_test_id']}/exceptions", headers=o["h"],
                        json={"reason": "Lockout rollout in January", "expires_at": _day(30)})
    assert r.status_code == 201, r.text
    out = _run(app_client, o["h"], chk["control_test_id"])
    assert out["run"]["result"] == "FAIL" and out["run"]["suppressed_by_exception_id"]
    assert out["finding_id"] is None and out["alerted"] is False
    assert _scalar("SELECT count(*) FROM control_test_findings WHERE test_id=:i", i=chk["control_test_id"]) == 0


def test_run_all_includes_custom_checks(bundled, app_client):
    o, s = bundled, bundled["stack"]
    chk = _create(app_client, o["h"])
    _push(app_client, o["h"], chk)
    _hosts_with(s, chk, {1: "pass"})
    _sync(app_client, o)
    r = app_client.post("/api/control-tests/run-all", headers=o["h"])
    assert r.status_code == 202, r.text
    runs = _q("SELECT result FROM control_test_runs WHERE test_id=:i AND triggered_by='MANUAL'",
              i=chk["control_test_id"])
    assert [x["result"] for x in runs] == ["PASS"]


def test_no_bundled_fleet_is_skip_and_push_is_409(app_client):
    o = _org(app_client)
    chk = _create(app_client, o["h"])
    assert _run(app_client, o["h"], chk["control_test_id"])["run"]["result"] == "SKIP"
    r = app_client.post(f"/api/control-tests/custom/{chk['id']}/sync", headers=o["h"])
    assert r.status_code == 409 and "bundled Fleet" in r.json()["detail"]


# ── disable, query change, delete ───────────────────────────────────────────────────────

def test_disable_removes_the_policy_and_prunes_results(bundled, app_client):
    o, s = bundled, bundled["stack"]
    chk = _create(app_client, o["h"])
    other = _create(app_client, o["h"], template_key="service_running",
                    template_params={"os": "linux", "service": "auditd"})
    _push(app_client, o["h"], chk)
    _hosts_with(s, chk, {1: "pass", 2: "fail"})
    _sync(app_client, o)
    packs = set(_pack_policies(s))
    assert _results(o, chk) == 2
    # the Control tests list toggle (generic PATCH) disables the custom check too
    r = app_client.patch(f"/api/control-tests/{chk['control_test_id']}", headers=o["h"], json={"enabled": False})
    assert r.status_code == 200, r.text
    assert _results(o, chk) == 0
    got = app_client.get(f"/api/control-tests/custom/{chk['id']}", headers=o["h"]).json()
    assert got["enabled"] is False and got["fleet_status"] == "REMOVAL_PENDING"
    _sync(app_client, o)                                             # the next sync removes it
    assert PREFIX + chk["slug"] not in _custom_policies(s)
    assert PREFIX + other["slug"] in _custom_policies(s)
    assert set(_pack_policies(s)) == packs
    assert _run(app_client, o["h"], chk["control_test_id"])["run"]["result"] == "SKIP"
    got = app_client.get(f"/api/control-tests/custom/{chk['id']}", headers=o["h"]).json()
    assert got["fleet_status"] == "OFF" and got["fleet_policy_id"] is None
    # re-enable: pending again, pushed by the next sync
    r = app_client.patch(f"/api/control-tests/custom/{chk['id']}", headers=o["h"], json={"enabled": True})
    assert r.json()["fleet_status"] == "PENDING"
    _sync(app_client, o)
    assert PREFIX + chk["slug"] in _custom_policies(s)


def test_query_change_versions_prunes_and_repushes(bundled, app_client):
    o, s = bundled, bundled["stack"]
    chk = _create(app_client, o["h"])
    _push(app_client, o["h"], chk)
    _hosts_with(s, chk, {1: "pass"})
    _sync(app_client, o)
    r = app_client.patch(f"/api/control-tests/custom/{chk['id']}", headers=o["h"],
                         json={"template_params": {"max_attempts": 5}})
    assert r.status_code == 200, r.text
    assert "BETWEEN 1 AND 5" in r.json()["query"] and r.json()["fleet_status"] == "PENDING"
    assert _results(o, chk) == 0
    _push(app_client, o["h"], chk)
    assert "BETWEEN 1 AND 5" in _custom_policies(s)[PREFIX + chk["slug"]]["query"]
    r = app_client.patch(f"/api/control-tests/custom/{chk['id']}", headers=o["h"],
                         json={"template_key": None, "query": "SELECT 1 FROM users WHERE uid = 0",
                               "platforms": ["linux", "darwin"]})
    assert r.status_code == 200, r.text
    vs = app_client.get(f"/api/control-tests/custom/{chk['id']}/versions", headers=o["h"]).json()
    assert [v["version"] for v in vs] == [1, 2, 3]
    assert vs[-1]["platforms"] == ["darwin", "linux"] and vs[-1]["template_key"] is None
    # the history is append-only
    with pytest.raises(Exception, match="append-only"):
        _exec("UPDATE custom_host_check_versions SET query = 'x' WHERE check_id=:i", i=chk["id"])
    bad = app_client.patch(f"/api/control-tests/custom/{chk['id']}", headers=o["h"],
                           json={"query": "SELECT * FROM curl"})
    assert bad.status_code == 400 and "curl" in bad.json()["detail"]
    act = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND action='custom_check.updated'", t=o["tid"])
    assert act and all("query_sha256" in json.loads(a["detail"]) for a in act)
    assert all("uid = 0" not in a["detail"] for a in act)


def test_delete_keeps_the_history_and_removes_policy_and_results(bundled, app_client):
    o, s = bundled, bundled["stack"]
    chk = _create(app_client, o["h"])
    _push(app_client, o["h"], chk)
    _hosts_with(s, chk, {1: "pass"})
    _sync(app_client, o)
    _run(app_client, o["h"], chk["control_test_id"])
    r = app_client.delete(f"/api/control-tests/custom/{chk['id']}", headers=o["h"])
    assert r.status_code == 200 and r.json()["removed_from_fleet"] is True
    assert PREFIX + chk["slug"] not in _custom_policies(s)
    assert _results(o, chk) == 0
    row = _q("SELECT enabled FROM control_tests WHERE id=:i", i=chk["control_test_id"])[0]
    assert row["enabled"] is False
    assert _scalar("SELECT count(*) FROM control_test_runs WHERE test_id=:i", i=chk["control_test_id"]) == 1
    assert _scalar("SELECT count(*) FROM control_test_evidence WHERE tenant_id=:t", t=o["tid"]) == 1
    assert _scalar("SELECT count(*) FROM custom_host_check_versions WHERE check_id=:i", i=chk["id"]) == 1
    listed = app_client.get("/api/control-tests/custom", headers=o["h"]).json()
    assert chk["id"] not in {c["id"] for c in listed}
    assert chk["id"] in {c["id"] for c in app_client.get("/api/control-tests/custom?include_deleted=true",
                                                          headers=o["h"]).json()}
    again = app_client.patch(f"/api/control-tests/{chk['control_test_id']}", headers=o["h"], json={"enabled": True})
    assert again.status_code == 409
    assert app_client.delete(f"/api/control-tests/custom/{chk['id']}", headers=o["h"]).status_code == 409
    assert _run(app_client, o["h"], chk["control_test_id"])["run"]["result"] == "SKIP"
    act = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND action='custom_check.deleted'", t=o["tid"])
    assert json.loads(act[0]["detail"])["query_sha256"] == chk["query_sha256"]


def test_an_external_fleet_stays_read_only():
    from api.integrations.base import SyncContext
    from api.integrations.connectors.fleet import Connector
    calls = []
    ctx = SyncContext(connector={"id": "x", "tenant_id": "t", "mode": "EXTERNAL", "config": {}},
                      credentials={}, http=type("H", (), {"get": lambda *a, **k: calls.append(a),
                                                          "request": lambda *a, **k: calls.append(a)})(),
                      log=None)
    assert Connector()._apply_custom(ctx) is None and calls == []


# ── RBAC ────────────────────────────────────────────────────────────────────────────────

def test_rbac_editor_cannot_author_admin_and_a_custom_role_with_add_can(bundled, app_client):
    from api.core.permissions import EDITOR_EXCLUDED, MODULES, SYSTEM_ROLES
    o = bundled
    assert MODULES["control_tests"] == ("view", "add", "edit", "delete", "approve")
    assert {("control_tests", "add"), ("control_tests", "delete")} <= EDITOR_EXCLUDED
    perms = {n: {a for m, a in spec["permissions"]() if m == "control_tests"} for n, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete", "approve"}, "Editor": {"view", "edit"},
                     "Viewer": {"view"}}
    editor, _ = _member_with_role(app_client, o["tid"], "Editor")
    viewer, _ = _member_with_role(app_client, o["tid"], "Viewer")
    admin, _ = _member_with_role(app_client, o["tid"], "Admin")
    rid = str(uuid.uuid4())
    _exec("INSERT INTO roles (id, tenant_id, name, is_system) VALUES (:r, :t, 'Auditor', 0)", r=rid, t=o["tid"])
    for a in ("view", "add", "edit"):
        _exec("INSERT INTO role_permissions (role_id, module, action) VALUES (:r, 'control_tests', :a)", r=rid, a=a)
    auditor, _ = _member_with_role(app_client, o["tid"], "Auditor")

    for h in (editor, viewer):
        _create(app_client, h, expect=403)
        assert app_client.post("/api/control-tests/custom/validate", headers=h,
                               json={"query": "SELECT 1 FROM users"}).status_code == 403
    assert app_client.get("/api/control-tests/custom", headers=viewer).status_code == 200
    mine = _create(app_client, admin)
    by_auditor = _create(app_client, auditor)
    assert by_auditor["id"]
    # an Editor may rename, toggle and push, but not change the SQL or the OS list, nor delete
    assert app_client.patch(f"/api/control-tests/custom/{mine['id']}", headers=editor,
                            json={"name": "Renamed by editor"}).status_code == 200
    assert app_client.patch(f"/api/control-tests/custom/{mine['id']}", headers=editor,
                            json={"query": "SELECT 1 FROM users"}).status_code == 403
    assert app_client.patch(f"/api/control-tests/custom/{mine['id']}", headers=editor,
                            json={"platforms": ["windows"]}).status_code == 403
    assert app_client.post(f"/api/control-tests/custom/{mine['id']}/sync", headers=editor).status_code == 200
    assert app_client.post(f"/api/control-tests/custom/{mine['id']}/sync", headers=viewer).status_code == 403
    assert app_client.delete(f"/api/control-tests/custom/{mine['id']}", headers=editor).status_code == 403
    assert app_client.delete(f"/api/control-tests/custom/{mine['id']}", headers=auditor).status_code == 403
    assert app_client.patch(f"/api/control-tests/custom/{mine['id']}", headers=auditor,
                            json={"query": "SELECT 1 FROM users"}).status_code == 200
    assert app_client.delete(f"/api/control-tests/custom/{mine['id']}", headers=admin).status_code == 200


# ── two organisations ───────────────────────────────────────────────────────────────────

def test_two_tenant_isolation_routes_and_rls(bundled, app_client):
    from api.core.database import engine, tenant_scope
    a = bundled
    b = _org(app_client)
    chk = _create(app_client, a["h"])
    _push(app_client, a["h"], chk)
    _hosts_with(a["stack"], chk, {1: "pass"})
    _sync(app_client, a)
    _run(app_client, a["h"], chk["control_test_id"])
    assert _scalar("SELECT count(*) FROM control_test_evidence WHERE tenant_id=:t", t=a["tid"]) == 1
    i = chk["id"]
    for method, path, body in (("GET", f"/custom/{i}", None), ("PATCH", f"/custom/{i}", {"name": "x"}),
                               ("DELETE", f"/custom/{i}", None), ("POST", f"/custom/{i}/sync", None),
                               ("GET", f"/custom/{i}/versions", None),
                               ("GET", f"/{chk['control_test_id']}", None)):
        r = app_client.request(method, f"/api/control-tests{path}", headers=b["h"], json=body)
        assert r.status_code == 404, (method, path, r.status_code)
    assert app_client.get("/api/control-tests/custom", headers=b["h"]).json() == []
    # RLS: tenant B sees none of A's rows in the three tables, and cannot write into A
    with tenant_scope(b["tid"]), engine.begin() as c:
        for tbl in TABLES:
            assert c.execute(sqltext(f"SELECT count(*) FROM {tbl}")).scalar() == 0, tbl
    with tenant_scope(a["tid"]), engine.begin() as c:
        for tbl in TABLES:
            assert c.execute(sqltext(f"SELECT count(*) FROM {tbl}")).scalar() >= 1, tbl
    with pytest.raises(Exception), tenant_scope(b["tid"]), engine.begin() as c:
        c.execute(sqltext("INSERT INTO custom_host_check_versions (tenant_id, check_id, query, query_sha256, "
                          "platforms) VALUES (:t, :c, 'SELECT 1', :h, '{linux}')"),
                  {"t": a["tid"], "c": i, "h": "0" * 64})
    # a composite FK refuses a cross-tenant link even for the owner
    run_a = _scalar("SELECT id FROM control_test_runs WHERE test_id=:i", i=chk["control_test_id"])
    ev_b = str(uuid.uuid4())
    with pytest.raises(Exception):
        _exec("INSERT INTO control_test_evidence (tenant_id, run_id, evidence_id) VALUES (:t, :r, :e)",
              t=b["tid"], r=run_a, e=ev_b)
    with pytest.raises(Exception):
        _exec("INSERT INTO custom_host_checks (tenant_id, slug, name, platforms, query, control_test_id) "
              "VALUES (:t, 'cross_tenant', 'x', '{linux}', 'SELECT 1', :c)", t=b["tid"], c=chk["control_test_id"])


# ── the hand migration ──────────────────────────────────────────────────────────────────

def _only(catalog: dict) -> dict:
    def keep(row):
        return bool(row) and str(row[0]).strip('"') in TABLES + ("custom_host_check_versions_seq_seq",)
    return {k: [r for r in rows if keep(r)] for k, rows in catalog.items()}


def test_migration_on_a_1_6_0_rc_database_twice_silent_matches_schema_and_backfills_admin_only(app_client):
    from tests.test_93_vapt_custom_scope import _scratch_db
    from tests.test_160_upgrade import MIGRATIONS, MIGRATIONS_160, SCHEMA, SCHEMA_150, _build, _catalog, _run
    admin, name, eng = _scratch_db("92_mig")
    fresh_admin, fresh_name, fresh = _scratch_db("92_fresh")
    try:
        _build(eng, SCHEMA_150.read_text())
        _build(fresh, SCHEMA.read_text())
        roles = {}
        with eng.begin() as c:
            for m in MIGRATIONS_160[:MIGRATIONS_160.index(MIG.name)]:
                _run(c, (MIGRATIONS / m).read_text())
            assert c.execute(sqltext("SELECT to_regclass('public.custom_host_checks')")).scalar() is None
            tid = str(uuid.uuid4())
            c.execute(sqltext("INSERT INTO tenants (id, name, slug, status) VALUES (:t, 'M92', :s, 'active')"),
                      {"t": tid, "s": f"m92-{tid[:8]}"})
            for role, system in (("Admin", 1), ("Editor", 1), ("Viewer", 1), ("Admin", 0)):
                rid = str(uuid.uuid4())
                nm = role if system else "Admin (copy)"
                c.execute(sqltext("INSERT INTO roles (id, tenant_id, name, is_system) VALUES (:r, :t, :n, :s)"),
                          {"r": rid, "t": tid, "n": nm, "s": system})
                c.execute(sqltext("INSERT INTO role_permissions (role_id, module, action) "
                                  "VALUES (:r, 'control_tests', 'view')"), {"r": rid})
                roles[nm] = rid
        with eng.begin() as c:
            _run(c, MIG.read_text())
        notices: list[str] = []
        with eng.begin() as c:
            first = _catalog(c)
            perms_first = sorted(tuple(r) for r in c.execute(sqltext(
                "SELECT role_id, module, action FROM role_permissions")).all())
            c.connection.driver_connection.add_notice_handler(lambda d: notices.append(d.message_primary))
            _run(c, MIG.read_text())
            assert _catalog(c) == first
            assert sorted(tuple(r) for r in c.execute(sqltext(
                "SELECT role_id, module, action FROM role_permissions")).all()) == perms_first
        assert notices == [], notices
        with eng.connect() as c:
            got = {}
            for r in c.execute(sqltext("SELECT role_id, action FROM role_permissions WHERE module = 'control_tests'")).all():
                got.setdefault(r[0], set()).add(r[1])
        assert got == {roles["Admin"]: {"view", "add", "delete"}, roles["Editor"]: {"view"},
                       roles["Viewer"]: {"view"}, roles["Admin (copy)"]: {"view"}}
        with fresh.connect() as c:
            expected = _catalog(c)
        mine = _only(first)
        assert mine == _only(expected)
        assert mine["columns"] and mine["constraints"] and mine["policies"] and mine["indexes"]
        for tbl in TABLES:
            assert (tbl, True, True) in first["rls"], tbl
        assert any(g[0] == "custom_host_check_versions_seq_seq" and g[1] == "app_rw" for g in first["grants"])
    finally:
        eng.dispose()
        fresh.dispose()
        for adm, n in ((admin, name), (fresh_admin, fresh_name)):
            with adm.connect() as c:
                c.execute(sqltext(f'DROP DATABASE IF EXISTS "{n}"'))
            adm.dispose()


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from _db import split_sql
    from api.core.database import engine
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_header_and_no_view_function_or_data_rewrite():
    body = MIG.read_text()
    assert "1.5.0 database" in body and "SCHEMA OWNER" in body
    assert "96 -> 91 -> 86 -> 85 -> 87 -> 93 -> 97 -> 95 -> 92" in body
    upper = "\n".join(line for line in body.upper().splitlines() if not line.lstrip().startswith("--"))
    for forbidden in ("CREATE VIEW", "CREATE OR REPLACE VIEW", "CREATE FUNCTION", "SECURITY DEFINER",
                      "DROP TABLE", "DROP COLUMN", "DELETE FROM", "UPDATE ", "ALTER TABLE CONTROL_TESTS",
                      "ALTER TABLE EVIDENCE"):
        assert forbidden not in upper.replace("BEFORE UPDATE", ""), forbidden
    assert upper.count("INSERT INTO ROLE_PERMISSIONS") == 1


def test_schema_sql_section_and_tables_have_force_rls_policy_and_grants(app_client):
    schema = (ROOT / "db" / "schema.sql").read_text()
    start = schema.index("-- ══ 1.6.0 #92 ══")
    assert schema.index("-- ══ 1.6.0 #95 ══") < start < schema.index("-- VIEWS — the dashboard")
    assert "(reserved)" not in schema[start:schema.index("\n", start)]
    section = schema[start:schema.index("-- VIEWS — the dashboard")]
    for tbl in TABLES:
        assert f"CREATE TABLE {tbl} (" in section
    with _owner().connect() as c:
        for tbl in TABLES:
            assert tuple(c.execute(sqltext("SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                           "WHERE relname = :t"), {"t": tbl}).one()) == (True, True)
            pol = c.execute(sqltext("SELECT qual FROM pg_policies WHERE tablename = :t "
                                    "AND policyname = 'tenant_isolation'"), {"t": tbl}).scalar()
            assert "current_tenant()" in pol
            for priv in ("SELECT", "INSERT", "UPDATE", "DELETE"):
                assert c.execute(sqltext(f"SELECT has_table_privilege('app_rw', '{tbl}', '{priv}')")).scalar()
        assert c.execute(sqltext("SELECT has_sequence_privilege('app_rw', "
                                 "'custom_host_check_versions_seq_seq', 'USAGE')")).scalar()


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    for key in (("custom_host_checks", "fleet_sync_error"), ("custom_host_check_versions", "query_sha256"),
                ("control_test_evidence", "evidence_id")):
        assert MIG.name in hints[key]
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE custom_host_checks RENAME COLUMN fleet_sync_error TO fleet_sync_error_x"))
    try:
        with pytest.raises(RuntimeError, match=MIG.name):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE custom_host_checks RENAME COLUMN fleet_sync_error_x TO fleet_sync_error"))
