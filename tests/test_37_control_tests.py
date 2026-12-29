"""#37 — automated control tests with drift alerts.

The catalogue (discovery, lazy per-organisation seeding, default control links), every pack's
evaluator against data written by a real sync of a scripted connector, the run semantics (SKIP
with no source; ERROR on a failed sync, stale data or a broken evaluator; drift PASS → FAIL and,
opted in, PASS → ERROR), exceptions (≤ 90 days, suppression recorded, a lapse re-alerts),
alerts (bell with the owner → test owner → Super Admin fallback, both webhooks, the outbox
staying silent with SMTP off), findings (opened once, resolved link on PASS, finding left
open), readiness (`stale_reason = failing_test`), the reports, the scheduler job, the
dashboard counts, RBAC, tenant isolation (API and RLS) and the hand migration.
"""

import csv
import dataclasses
import datetime as dt
import io
import json
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text as sqltext

from tests import fixtures_37_sources as src
from tests.fixtures_37_sources import scripted  # noqa: F401 — pytest fixture
from tests.test_rbac import _member_with_role, _signup

ROOT = Path(__file__).resolve().parent.parent
MIG = ROOT / "db" / "migrations" / "37-control-tests.sql"
TABLES = ("control_tests", "control_test_controls", "control_test_exceptions",
          "control_test_runs", "control_test_findings")
ALL_KEYS = {
    "github.org_requires_2fa", "github.no_members_without_2fa", "github.default_branches_protected",
    "fleet.disk_encryption", "fleet.cis_pass_rate_min", "fleet.no_unsupported_os",
    "fleet.no_critical_host_cves", "fleet.av_present", "fleet.failed_login_threshold",
    "fleet.agents_reporting", "vm.no_critical_high_past_sla", "vm.scan_recency",
    "wazuh.agent_coverage_min", "wazuh.no_unresolved_critical_alerts_24h",
    "zabbix.monitoring_coverage_min", "zabbix.no_disaster_problems",
    "nessus.no_critical_high_past_sla", "openvas.no_critical_high_past_sla",
}


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).mappings().all()


def _scalar(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).scalar()


def _exec(sql, **params):
    with _owner().begin() as c:
        c.execute(sqltext(sql), params)


def _day(offset: int) -> str:
    return (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=offset)).isoformat()


def _org(client):
    org, _ = _signup(client)
    h = {"Authorization": f"Bearer {org['access_token']}"}
    me = client.get("/api/auth/me", headers=h).json()
    return {"tid": org["tenant_id"], "h": h, "uid": me["user_id"]}


def _tests(client, h, query=""):
    r = client.get(f"/api/control-tests{query}", headers=h)
    assert r.status_code == 200, r.text
    return {x["test_key"]: x for x in r.json()}


def _test(client, h, key):
    return _tests(client, h)[key]


def _run(client, h, test_id, expect=202):
    r = client.post(f"/api/control-tests/{test_id}/run", headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def _bells(tid, test_id=None):
    sql = "SELECT * FROM notifications WHERE tenant_id=:t AND type='control_test_drift'"
    if test_id:
        sql += " AND entity_id=:e"
    return _q(sql + " ORDER BY created_at", t=tid, e=test_id)


def _control_id(tid, code):
    return _scalar("SELECT id FROM controls WHERE tenant_id=:t AND code=:c", t=tid, c=code)


@pytest.fixture
def hooks(monkeypatch):
    """Record webhook emissions (the real emit runs too, so a subscription would still fire)."""
    from api.core import webhooks
    seen, real = [], webhooks.emit

    def emit(conn, *, tenant_id, event_type, data):
        seen.append((tenant_id, event_type, data))
        return real(conn, tenant_id=tenant_id, event_type=event_type, data=data)
    monkeypatch.setattr(webhooks, "emit", emit)
    return seen


# ── the catalogue ───────────────────────────────────────────────────────────────────────

def test_catalogue_is_discovered_complete_and_well_formed():
    from api.control_tests import catalog
    from api.control_tests.sources import SOURCE_LABELS
    defs = catalog.all_tests()
    assert {d.key for d in defs} == ALL_KEYS
    for d in defs:
        assert d.source_type in SOURCE_LABELS, d.key
        assert d.default_interval_minutes >= 60, d.key
        assert d.default_control_codes, d.key
        for p in d.parameters:
            assert p.minimum <= p.default <= p.maximum, (d.key, p.name)
        # the stored-override clamp: garbage and out-of-range values fall back into range
        if d.parameters:
            p = d.parameters[0]
            assert d.params({p.name: "nonsense"})[p.name] == p.default
            assert d.params({p.name: p.maximum + 999})[p.name] == p.maximum


def test_list_seeds_the_catalogue_once_and_links_default_controls(app_client):
    o = _org(app_client)
    assert _scalar("SELECT count(*) FROM control_tests WHERE tenant_id=:t", t=o["tid"]) == 0
    tests = _tests(app_client, o["h"])
    assert set(tests) == ALL_KEYS
    assert _tests(app_client, o["h"]).keys() == tests.keys()
    assert _scalar("SELECT count(*) FROM control_tests WHERE tenant_id=:t", t=o["tid"]) == len(ALL_KEYS)
    assert [c["code"] for c in tests["github.org_requires_2fa"]["controls"]] == ["AM 3.a"]
    assert {c["code"] for c in tests["vm.no_critical_high_past_sla"]["controls"]} >= {"VP 1.a"}
    t2fa = tests["github.org_requires_2fa"]
    assert t2fa["enabled"] is True and t2fa["last_result"] is None and t2fa["next_run_at"]
    assert t2fa["source_label"] == "GitHub" and t2fa["interval_minutes"] == 1440
    assert tests["fleet.cis_pass_rate_min"]["effective_parameters"] == {"min_pct": 90}
    # a re-seed keeps an organisation's own links and settings
    from api.control_tests.engine import ensure_catalog
    from api.core.database import engine, tenant_scope
    app_client.patch(f"/api/control-tests/{t2fa['id']}", headers=o["h"],
                     json={"control_ids": [], "interval_minutes": 120})
    with tenant_scope(o["tid"]), engine.begin() as conn:
        assert ensure_catalog(conn, o["tid"]) == 0
    again = _test(app_client, o["h"], "github.org_requires_2fa")
    assert again["controls"] == [] and again["interval_minutes"] == 120


# ── run semantics ───────────────────────────────────────────────────────────────────────

def test_no_source_is_skip_with_no_alert_or_finding(app_client, hooks):
    o = _org(app_client)
    t2fa = _test(app_client, o["h"], "github.org_requires_2fa")
    out = _run(app_client, o["h"], t2fa["id"])
    assert out["run"]["result"] == "SKIP" and "No active GitHub connection" in out["run"]["summary"]
    assert out["alerted"] is False and out["finding_id"] is None
    vm = _test(app_client, o["h"], "vm.scan_recency")
    assert _run(app_client, o["h"], vm["id"])["run"]["result"] == "SKIP"
    assert _bells(o["tid"]) == [] and hooks == []
    assert _test(app_client, o["h"], "github.org_requires_2fa")["last_result"] == "SKIP"


def test_pass_to_fail_is_drift_with_bell_webhooks_and_one_finding(app_client, scripted, hooks):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    cid = src.connect(tid, "github", src.github(two_fa_required=True))
    src.sync(tid, cid)
    t2fa = _test(app_client, h, "github.org_requires_2fa")

    first = _run(app_client, h, t2fa["id"])
    assert first["run"]["result"] == "PASS" and first["run"]["is_drift"] is False
    assert first["run"]["source_connector_ids"] == [cid]
    assert _bells(tid) == [] and hooks == []

    src.sync(tid, cid, src.github(two_fa_required=False))
    second = _run(app_client, h, t2fa["id"])
    run = second["run"]
    assert (run["result"], run["previous_result"], run["is_drift"]) == ("FAIL", "PASS", True)
    assert run["failing_refs"][0]["kind"] == "evidence" and second["alerted"] is True
    bells = _bells(tid, t2fa["id"])
    assert len(bells) == 1 and bells[0]["user_id"] == o["uid"]          # no owners → Super Admin
    assert bells[0]["entity_type"] == "control_test" and "drift" in bells[0]["title"].lower()
    assert [e for _t, e, _d in hooks] == ["control_test.failed", "control_test.drifted"]
    assert hooks[1][2]["test_key"] == "github.org_requires_2fa" and hooks[1][2]["controls"] == ["AM 3.a"]
    # SMTP is off: the outbox stays empty
    assert _scalar("SELECT count(*) FROM email_deliveries WHERE tenant_id=:t AND "
                   "template='control_test_drift'", t=tid) == 0

    fid = second["finding_id"]
    assert second["finding_created"] is True
    f = app_client.get(f"/api/findings/{fid}", headers=h).json()
    assert f["reference"] == "CT-0001" and f["status"] == "open" and f["source"] == "control_test"
    assert f["title"] == "Automated test failing: GitHub organisation requires 2FA" or \
        f["title"].startswith("Automated test failing:")
    assert f["control_id"] == _control_id(tid, "AM 3.a") and f["due_at"][:10] == _day(30)
    assert [x["id"] for x in f["control_tests"]] == [t2fa["id"]]

    # still failing: no second alert, the same finding, its link follows the latest run
    third = _run(app_client, h, t2fa["id"])
    assert third["run"]["is_drift"] is False and third["alerted"] is False
    assert third["finding_id"] == fid and third["finding_created"] is False
    assert len(_bells(tid, t2fa["id"])) == 1 and len(hooks) == 2
    assert _scalar("SELECT last_failing_run_id FROM control_test_findings WHERE finding_id=:f",
                   f=fid) == third["run"]["id"]

    # fixed: the link resolves, the finding stays open for the CAPA close-out
    src.sync(tid, cid, src.github(two_fa_required=True))
    fixed = _run(app_client, h, t2fa["id"])
    assert fixed["run"]["result"] == "PASS" and fixed["finding_resolved"] is True
    assert app_client.get(f"/api/findings/{fid}", headers=h).json()["status"] == "open"
    assert _scalar("SELECT resolved_at FROM control_test_findings WHERE finding_id=:f", f=fid)

    # broken again: a new drift, a new finding (the old link is resolved)
    src.sync(tid, cid, src.github(two_fa_required=False))
    again = _run(app_client, h, t2fa["id"])
    assert again["run"]["is_drift"] is True and again["finding_created"] is True
    assert app_client.get(f"/api/findings/{again['finding_id']}", headers=h).json()["reference"] == "CT-0002"
    assert len(_bells(tid, t2fa["id"])) == 2

    detail = app_client.get(f"/api/control-tests/{t2fa['id']}", headers=h).json()
    assert detail["last_result"] == "FAIL" and detail["last_drift_at"] and detail["last_pass_at"]
    assert detail["open_finding"]["reference"] == "CT-0002"
    assert [x["reference"] for x in detail["findings"]] == ["CT-0002", "CT-0001"]
    runs = app_client.get(f"/api/control-tests/{t2fa['id']}/runs", headers=h).json()
    assert [r["result"] for r in runs] == ["FAIL", "PASS", "FAIL", "FAIL", "PASS"]
    # the findings register filters by the new source
    reg = app_client.get("/api/findings?source=control_test", headers=h).json()
    rows = reg["findings"] if isinstance(reg, dict) else reg
    assert {x["reference"] for x in rows} == {"CT-0001", "CT-0002"}
    man = app_client.get("/api/findings?source=manual", headers=h).json()
    assert not {x["reference"] for x in (man["findings"] if isinstance(man, dict) else man)} & {"CT-0001"}
    # one activity entry per manual run
    assert _scalar("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND action='control_test.run'",
                   t=tid) == 5


def test_a_first_ever_fail_alerts_but_is_not_drift(app_client, scripted, hooks):
    o = _org(app_client)
    cid = src.connect(o["tid"], "github", src.github(members={"alice": False, "mallory": True}))
    src.sync(o["tid"], cid)
    t = _test(app_client, o["h"], "github.no_members_without_2fa")
    out = _run(app_client, o["h"], t["id"])
    assert out["run"]["result"] == "FAIL" and out["run"]["is_drift"] is False
    assert out["alerted"] is True and [e for _t, e, _d in hooks] == ["control_test.failed"]
    assert [r["label"] for r in out["run"]["failing_refs"]] == ["mallory"]


def test_auto_create_finding_off_opens_none(app_client, scripted):
    o = _org(app_client)
    cid = src.connect(o["tid"], "github", src.github(repos={"api": False}))
    src.sync(o["tid"], cid)
    t = _test(app_client, o["h"], "github.default_branches_protected")
    app_client.patch(f"/api/control-tests/{t['id']}", headers=o["h"], json={"auto_create_finding": False})
    out = _run(app_client, o["h"], t["id"])
    assert out["run"]["result"] == "FAIL" and out["finding_id"] is None
    assert _scalar("SELECT count(*) FROM control_test_findings WHERE tenant_id=:t", t=o["tid"]) == 0


def test_failed_sync_and_stale_data_are_error_never_pass(app_client, scripted, hooks):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    cid = src.connect(tid, "github", src.github(), name="Acme GitHub", interval=60)
    t = _test(app_client, h, "github.org_requires_2fa")
    never = _run(app_client, h, t["id"])["run"]
    assert never["result"] == "ERROR" and "has not completed a sync" in never["summary"]
    src.sync(tid, cid)
    assert _run(app_client, h, t["id"])["run"]["result"] == "PASS"

    src.age_connector(cid, 3)                       # 3 h old, interval 1 h → older than 2×
    stale = _run(app_client, h, t["id"])
    assert stale["run"]["result"] == "ERROR" and "out of date" in stale["run"]["summary"]
    assert stale["run"]["is_drift"] is False and stale["alerted"] is False and stale["finding_id"] is None

    src.sync(tid, cid, src.github(fail=True))       # the last sync FAILED
    failed = _run(app_client, h, t["id"])["run"]
    assert failed["result"] == "ERROR" and "The last sync of Acme GitHub failed" in failed["summary"]
    assert hooks == []

    # opted in, PASS → ERROR is drift (and still opens no finding)
    src.sync(tid, cid, src.github())
    app_client.patch(f"/api/control-tests/{t['id']}", headers=h, json={"count_error_as_drift": True})
    assert _run(app_client, h, t["id"])["run"]["result"] == "PASS"
    src.sync(tid, cid, src.github(fail=True))
    err = _run(app_client, h, t["id"])
    assert (err["run"]["result"], err["run"]["is_drift"], err["alerted"]) == ("ERROR", True, True)
    assert err["finding_id"] is None
    assert [e for _t, e, _d in hooks] == ["control_test.drifted"]
    assert "can no longer be verified" in _bells(tid, t["id"])[-1]["title"]


def test_missing_data_and_a_broken_evaluator_are_error(app_client, scripted, monkeypatch):
    from api.control_tests import catalog
    o = _org(app_client)
    cid = src.connect(o["tid"], "github", src.github(two_fa_required=None))
    src.sync(o["tid"], cid)
    t = _test(app_client, o["h"], "github.org_requires_2fa")
    run = _run(app_client, o["h"], t["id"])["run"]
    assert run["result"] == "ERROR" and "2FA" in run["summary"]

    def boom(ctx):
        raise ZeroDivisionError("evaluator bug with a secret-looking string sk-123")
    d = catalog.get("github.default_branches_protected")
    monkeypatch.setitem(catalog._TESTS, d.key, dataclasses.replace(d, evaluate=boom))
    t2 = _test(app_client, o["h"], d.key)
    run = _run(app_client, o["h"], t2["id"])["run"]
    assert run["result"] == "ERROR" and "sk-123" not in run["summary"]
    assert "could not be evaluated" in run["summary"]


def test_runs_are_append_only(app_client, scripted):
    o = _org(app_client)
    t = _test(app_client, o["h"], "vm.scan_recency")
    rid = _run(app_client, o["h"], t["id"])["run"]["id"]
    with pytest.raises(Exception, match="append-only|not allowed|immutable|cannot"):
        _exec("UPDATE control_test_runs SET summary='x' WHERE id=:i", i=rid)
    # a test's runs still go when the test does (cascade), so a tenant can be purged
    with _owner().connect() as c:
        tx = c.begin()
        c.execute(sqltext("DELETE FROM control_tests WHERE id=:i"), {"i": t["id"]})
        assert c.execute(sqltext("SELECT count(*) FROM control_test_runs WHERE id=:i"),
                         {"i": rid}).scalar() == 0
        tx.rollback()


# ── exceptions ──────────────────────────────────────────────────────────────────────────

def test_an_exception_suppresses_then_its_end_re_alerts(app_client, scripted, hooks):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    cid = src.connect(tid, "github", src.github())
    src.sync(tid, cid)
    t = _test(app_client, h, "github.org_requires_2fa")
    assert _run(app_client, h, t["id"])["run"]["result"] == "PASS"

    r = app_client.post(f"/api/control-tests/{t['id']}/exceptions", headers=h,
                        json={"reason": "Migrating to the new IdP", "expires_at": _day(30)})
    assert r.status_code == 201, r.text
    eid = r.json()["id"]
    assert r.json()["expires_at"] == f"{_day(30)}T23:59:59Z"
    dup = app_client.post(f"/api/control-tests/{t['id']}/exceptions", headers=h,
                          json={"reason": "again", "expires_at": _day(10)})
    assert dup.status_code == 409

    src.sync(tid, cid, src.github(two_fa_required=False))
    quiet = _run(app_client, h, t["id"])
    assert quiet["run"]["result"] == "FAIL" and quiet["run"]["suppressed_by_exception_id"] == eid
    assert quiet["run"]["is_drift"] is False and quiet["alerted"] is False
    assert quiet["finding_id"] is None and hooks == [] and _bells(tid) == []
    lst = _test(app_client, h, "github.org_requires_2fa")
    assert lst["exception"]["id"] == eid and lst["latest_run"]["suppressed"] is True

    rv = app_client.delete(f"/api/control-tests/{t['id']}/exceptions/{eid}", headers=h)
    assert rv.status_code == 200
    assert app_client.delete(f"/api/control-tests/{t['id']}/exceptions/{eid}", headers=h).status_code == 409
    loud = _run(app_client, h, t["id"])
    # the baseline skips suppressed runs, so the drift that happened under the exception surfaces
    assert loud["run"]["is_drift"] is True and loud["alerted"] is True and loud["finding_created"]
    assert [e for _t, e, _d in hooks] == ["control_test.failed", "control_test.drifted"]
    ex = app_client.get(f"/api/control-tests/{t['id']}", headers=h).json()["exceptions"]
    assert ex[0]["revoked_at"] and ex[0]["active"] is False and ex[0]["revoked_by_name"]
    acts = {r["action"] for r in _q("SELECT action FROM activity_log WHERE tenant_id=:t", t=tid)}
    assert {"control_test.exception_granted", "control_test.exception_revoked"} <= acts


def test_a_lapsed_exception_on_a_still_failing_test_re_alerts(app_client, scripted, hooks):
    from api.control_tests import engine as ct
    o = _org(app_client)
    # weekly sync: the clock pinned a week ahead below must not make the data stale
    cid = src.connect(o["tid"], "github", src.github(two_fa_required=False), interval=10080)
    src.sync(o["tid"], cid)
    t = _test(app_client, o["h"], "github.org_requires_2fa")
    first = _run(app_client, o["h"], t["id"])
    assert first["alerted"] is True
    app_client.post(f"/api/control-tests/{t['id']}/exceptions", headers=o["h"],
                    json={"reason": "vendor fix due", "expires_at": _day(5)})
    hooks.clear()
    assert _run(app_client, o["h"], t["id"])["alerted"] is False
    later = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    eff = ct.run_test(o["tid"], t["id"], now=later)
    assert eff["run"]["suppressed_by_exception_id"] is None and eff["alerted"] is True
    assert eff["run"]["is_drift"] is False and [e for _t, e, _d in hooks] == ["control_test.failed"]
    # the finding from the first failure is still open, so no second one
    assert eff["finding_id"] == first["finding_id"] and eff["finding_created"] is False


def test_exception_validation_and_the_90_day_database_limit(app_client):
    o = _org(app_client)
    t = _test(app_client, o["h"], "vm.scan_recency")
    url = f"/api/control-tests/{t['id']}/exceptions"
    for body, code in (({"reason": "ok reason", "expires_at": _day(91)}, 400),
                       ({"reason": "ok reason", "expires_at": _day(0)}, 400),
                       ({"reason": "ok reason", "expires_at": "not-a-date"}, 400),
                       ({"reason": "  ", "expires_at": _day(5)}, 422),
                       ({"reason": "ok reason", "expires_at": _day(5), "extra": 1}, 422)):
        assert app_client.post(url, headers=o["h"], json=body).status_code == code, body
    assert app_client.post(url, headers=o["h"], json={"reason": "ninety", "expires_at": _day(90)}
                           ).status_code == 201
    with pytest.raises(Exception, match="cte_at_most_90_days"):
        _exec("INSERT INTO control_test_exceptions (id,tenant_id,test_id,reason,expires_at,"
              "created_by_user_id) VALUES (:i,:t,:x,'r',:e,:u)", i=str(uuid.uuid4()), t=o["tid"],
              x=t["id"], e=f"{_day(120)}T00:00:00Z", u=o["uid"])
    with pytest.raises(Exception, match="cte_reason_check|reason"):
        _exec("INSERT INTO control_test_exceptions (id,tenant_id,test_id,reason,expires_at,"
              "created_by_user_id) VALUES (:i,:t,:x,'  ',:e,:u)", i=str(uuid.uuid4()), t=o["tid"],
              x=t["id"], e=f"{_day(10)}T00:00:00Z", u=o["uid"])


# ── settings ────────────────────────────────────────────────────────────────────────────

def test_patch_validates_and_changes_settings_links_and_parameters(app_client, scripted):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    t = _test(app_client, h, "fleet.cis_pass_rate_min")
    url = f"/api/control-tests/{t['id']}"
    for body, code in (({"interval_minutes": 30}, 422), ({"finding_due_days": 0}, 422),
                       ({"parameters": {"nope": 1}}, 400), ({"parameters": {"min_pct": 101}}, 400),
                       ({"control_ids": ["not-a-control"]}, 400), ({"owner_person_id": "nobody"}, 400),
                       ({"enabled": None}, 400), ({"test_key": "x.y"}, 422)):
        assert app_client.patch(url, headers=h, json=body).status_code == code, body
    pid = str(uuid.uuid4())
    _exec("INSERT INTO people (id,tenant_id,full_name,email) VALUES (:i,:t,'Tess Owner',:e)",
          i=pid, t=tid, e=f"tess-{pid[:6]}@example.com")
    ni, lm = _control_id(tid, "NI 5.a"), _control_id(tid, "LM 3.a")
    r = app_client.patch(url, headers=h, json={
        "interval_minutes": 360, "owner_person_id": pid, "finding_due_days": 14,
        "parameters": {"min_pct": 50}, "control_ids": [ni, lm, ni], "enabled": False})
    assert r.status_code == 200, r.text
    out = r.json()
    assert (out["interval_minutes"], out["owner_name"], out["finding_due_days"]) == (360, "Tess Owner", 14)
    assert out["effective_parameters"] == {"min_pct": 50} and out["enabled"] is False
    assert sorted(c["code"] for c in out["controls"]) == ["LM 3.a", "NI 5.a"]
    # disabled tests are not due; re-enabling makes it due on the next tick
    _exec("UPDATE control_tests SET next_run_at='2099-01-01T00:00:00Z' WHERE id=:i", i=t["id"])
    r = app_client.patch(url, headers=h, json={"enabled": True})
    assert r.json()["next_run_at"] < "2099"
    assert _tests(app_client, h, "?enabled=true").get("fleet.cis_pass_rate_min")
    changed = [r["detail"] for r in _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND "
                                       "action='control_test.updated'", t=tid)]
    assert any("interval_minutes" in d and "control_ids" in d for d in changed)

    # the threshold drives the result
    host = src.fleet_host("h1", "web-01", checks={f"cis.{i}": ("CIS", "PASS" if i < 6 else "FAIL")
                                                  for i in range(10)})
    cid = src.connect(tid, "fleet", src.fleet([host]))
    src.sync(tid, cid)
    assert _run(app_client, h, t["id"])["run"]["result"] == "PASS"          # 60% ≥ 50%
    app_client.patch(url, headers=h, json={"parameters": {}})
    run = _run(app_client, h, t["id"])["run"]
    assert run["result"] == "FAIL" and run["details"]["parameters"] == {"min_pct": 90}


def test_list_filters(app_client, scripted):
    o = _org(app_client)
    cid = src.connect(o["tid"], "github", src.github(two_fa_required=False))
    src.sync(o["tid"], cid)
    t = _test(app_client, o["h"], "github.org_requires_2fa")
    _run(app_client, o["h"], t["id"])
    assert set(_tests(app_client, o["h"], "?result=FAIL")) == {"github.org_requires_2fa"}
    assert set(_tests(app_client, o["h"], "?source_type=github")) == {
        k for k in ALL_KEYS if k.startswith("github.")}
    am = _control_id(o["tid"], "AM 3.a")
    assert "github.org_requires_2fa" in _tests(app_client, o["h"], f"?control_id={am}")
    assert "fleet.av_present" not in _tests(app_client, o["h"], f"?control_id={am}")
    assert len(_tests(app_client, o["h"], "?result=NONE")) == len(ALL_KEYS) - 1
    assert app_client.get("/api/control-tests?result=BAD", headers=o["h"]).status_code == 422
    assert app_client.get("/api/control-tests?drifted_since=junk", headers=o["h"]).status_code == 400


# ── the packs, over data from a real (scripted) sync ────────────────────────────────────

def _results(client, h, keys):
    out = {}
    for k in keys:
        out[k] = _run(client, h, _test(client, h, k)["id"])["run"]
    return out


def test_github_pack(app_client, scripted):
    o = _org(app_client)
    cid = src.connect(o["tid"], "github", src.github(
        two_fa_required=True, members={"a": False, "b": True, "c": None},
        repos={"api": True, "web": False}))
    src.sync(o["tid"], cid)
    r = _results(app_client, o["h"], ("github.org_requires_2fa", "github.no_members_without_2fa",
                                      "github.default_branches_protected"))
    assert r["github.org_requires_2fa"]["result"] == "PASS"
    assert r["github.no_members_without_2fa"]["result"] == "FAIL"
    assert [x["label"] for x in r["github.no_members_without_2fa"]["failing_refs"]] == ["b"]
    assert r["github.default_branches_protected"]["result"] == "FAIL"
    assert [x["label"] for x in r["github.default_branches_protected"]["failing_refs"]] == ["acme/web"]


def test_fleet_pack(app_client, scripted):
    o = _org(app_client)
    old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=72)).strftime("%Y-%m-%dT%H:%M:%SZ")
    hosts = [
        src.fleet_host("1", "web-01", checks={"cis.windows.bitlocker": ("CIS", "PASS"),
                                              "cis.a": ("CIS", "PASS"), "av.defender": ("AV", "PASS")},
                       os_name="Windows Server 2022", os_version="10.0.20348", platform="windows",
                       failed_logins=3),
        src.fleet_host("2", "db-01", checks={"cis.darwin.filevault": ("CIS", "FAIL"),
                                             "cis.b": ("CIS", "FAIL"), "av.xprotect": ("AV", "FAIL")},
                       os_name="Ubuntu", os_version="20.04", cves=[("CVE-2024-0001", 9.8),
                                                                   ("CVE-2024-0002", 5.0)],
                       failed_logins=25, last_seen_at=old),
    ]
    cid = src.connect(o["tid"], "fleet", src.fleet(hosts))
    src.sync(o["tid"], cid)
    keys = ("fleet.disk_encryption", "fleet.cis_pass_rate_min", "fleet.no_unsupported_os",
            "fleet.no_critical_host_cves", "fleet.av_present", "fleet.failed_login_threshold",
            "fleet.agents_reporting")
    r = _results(app_client, o["h"], keys)
    assert {k: v["result"] for k, v in r.items()} == {k: "FAIL" for k in keys}
    for k in keys:
        assert [x["label"] for x in r[k]["failing_refs"]] == ["db-01"], (k, r[k]["failing_refs"])
    assert r["fleet.no_unsupported_os"]["failing_refs"][0]["reason"] == "Ubuntu older than 22.04"
    assert r["fleet.no_critical_host_cves"]["failing_refs"][0]["cves"] == ["CVE-2024-0001"]
    assert r["fleet.failed_login_threshold"]["details"]["failed_logins"] == 28

    healthy = [src.fleet_host("1", "web-01", checks={"cis.windows.bitlocker": ("CIS", "PASS"),
                                                     "av.defender": ("AV", "PASS")},
                              os_name="Windows Server 2022", platform="windows", failed_logins=1)]
    src.sync(o["tid"], cid, src.fleet(healthy))
    _exec("UPDATE integration_hosts SET status='REMOVED' WHERE connector_id=:c AND external_id='2'", c=cid)
    r = _results(app_client, o["h"], keys)
    assert {k: v["result"] for k, v in r.items()} == {k: "PASS" for k in keys}
    assert r["fleet.disk_encryption"]["is_drift"] is False      # FAIL → PASS is recovery


def test_fleet_pack_not_applicable_is_skip(app_client, scripted):
    o = _org(app_client)
    cid = src.connect(o["tid"], "fleet", src.fleet([src.fleet_host("1", "lnx-01")]))
    src.sync(o["tid"], cid)
    r = _results(app_client, o["h"], ("fleet.disk_encryption", "fleet.av_present",
                                      "fleet.no_unsupported_os"))
    assert r["fleet.disk_encryption"]["result"] == "SKIP"
    assert "Linux hosts are not checked" in r["fleet.disk_encryption"]["summary"]
    assert r["fleet.av_present"]["result"] == "SKIP"
    assert r["fleet.no_unsupported_os"]["result"] == "PASS"


@pytest.mark.parametrize("os_name,version,platform,why", [
    ("Windows Server 2012 R2", "6.3", "windows", "Windows Server 2012 R2 and older"),
    ("Windows Server 2019", "10.0.17763", "windows", None),
    ("Windows 10 Pro", "22H2", "windows", "Windows 10 (non-LTSC)"),
    ("Windows 10 Enterprise LTSC", "21H2", "windows", None),
    ("Windows 11 Pro", "23H2", "windows", None),
    ("CentOS Linux", "7.9.2009", "centos", "CentOS Linux / Stream 8"),
    ("Ubuntu", "22.04.4 LTS", "ubuntu", None),
    ("Ubuntu", "18.04", "ubuntu", "Ubuntu older than 22.04"),
    ("Debian GNU/Linux", "11", "debian", "Debian older than 12"),
    ("Red Hat Enterprise Linux", "9.3", "rhel", None),
    ("Red Hat Enterprise Linux", "7.9", "rhel", "RHEL older than 8"),
    ("macOS", "14.5", "darwin", "macOS older than 15"),
    ("macOS", "15.1", "darwin", None),
    ("FreeBSD", "14.0", "freebsd", None),
    (None, None, None, None),
])
def test_unsupported_os_table(os_name, version, platform, why):
    from api.control_tests.catalog.fleet import unsupported_reason
    assert unsupported_reason(os_name, version, platform) == why


def test_wazuh_and_zabbix_packs_measure_against_every_known_server(app_client, scripted):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    # Fleet knows four servers; Wazuh runs on three (one offline), Zabbix reaches all four.
    fleet_hosts = [src.fleet_host(str(i), n) for i, n in enumerate(
        ("web-01.acme.local", "db-01", "app-01", "mail-01"))]
    fid = src.connect(tid, "fleet", src.fleet(fleet_hosts))
    src.sync(tid, fid)
    wid = src.connect(tid, "wazuh", src.wazuh({"WEB-01": "ONLINE", "db-01": "ONLINE",
                                               "app-01": "OFFLINE"}, critical_24h=2))
    src.sync(tid, wid)
    zid = src.connect(tid, "zabbix", src.zabbix({"web-01": ("ONLINE", 0), "db-01": ("ONLINE", 1),
                                                 "app-01": ("ONLINE", 0), "mail-01": ("ONLINE", 0)}))
    src.sync(tid, zid)
    r = _results(app_client, h, ("wazuh.agent_coverage_min", "wazuh.no_unresolved_critical_alerts_24h",
                                 "zabbix.monitoring_coverage_min", "zabbix.no_disaster_problems"))
    cov = r["wazuh.agent_coverage_min"]
    assert cov["result"] == "FAIL" and cov["details"]["servers"] == 4
    assert cov["details"]["covered"] == 2 and cov["details"]["coverage_pct"] == 50.0
    assert sorted(x["label"] for x in cov["failing_refs"]) == ["app-01", "mail-01"]
    assert r["wazuh.no_unresolved_critical_alerts_24h"]["result"] == "FAIL"
    assert r["wazuh.no_unresolved_critical_alerts_24h"]["details"]["critical_24h"] == 2
    assert r["zabbix.monitoring_coverage_min"]["result"] == "PASS"
    dis = r["zabbix.no_disaster_problems"]
    assert dis["result"] == "FAIL" and [x["label"] for x in dis["failing_refs"]] == ["db-01"]

    t = _test(app_client, h, "wazuh.agent_coverage_min")
    app_client.patch(f"/api/control-tests/{t['id']}", headers=h, json={"parameters": {"min_pct": 50}})
    assert _run(app_client, h, t["id"])["run"]["result"] == "PASS"
    # the indexer is unreachable → the next sync refreshes no alert summary → ERROR, not a
    # verdict on yesterday's count (the earlier sync's rows are aged: syncs are ≥ 15 min apart)
    _exec("UPDATE connector_objects SET last_seen_at='2000-01-01T00:00:00Z' WHERE connector_id=:c", c=wid)
    _exec("UPDATE connector_syncs SET started_at='2000-01-01T00:00:00.000Z' WHERE connector_id=:c", c=wid)
    src.sync(tid, wid, src.wazuh({"web-01": "ONLINE"}, critical_24h=None))
    t = _test(app_client, h, "wazuh.no_unresolved_critical_alerts_24h")
    assert _run(app_client, h, t["id"])["run"]["result"] == "ERROR"


def test_vulnerability_packs_over_the_register(app_client, scripted):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    nid = src.connect(tid, "nessus", src.scanner("NESSUS_API", "nessus", [
        ("OpenSSL RCE", "CRITICAL", "web-01"), ("Weak TLS", "HIGH", "web-02"),
        ("Info leak", "LOW", "web-03")], scan_date=f"{_day(-40)}T00:00:00Z"))
    src.sync(tid, nid)
    vid = src.connect(tid, "openvas", src.scanner("OPENVAS_API", "openvas", [
        ("Fresh high", "HIGH", "db-01")], scan_date=f"{_day(-2)}T00:00:00Z"))
    src.sync(tid, vid)
    assert _scalar("SELECT count(*) FROM vulnerabilities WHERE tenant_id=:t", t=tid) == 4
    r = _results(app_client, h, ("vm.no_critical_high_past_sla", "nessus.no_critical_high_past_sla",
                                 "openvas.no_critical_high_past_sla", "vm.scan_recency"))
    vm = r["vm.no_critical_high_past_sla"]
    assert vm["result"] == "FAIL" and vm["details"]["critical_past_sla"] == 1
    assert vm["details"]["high_past_sla"] == 1 and vm["details"]["open_critical_high"] == 3
    assert r["nessus.no_critical_high_past_sla"]["result"] == "FAIL"
    assert r["nessus.no_critical_high_past_sla"]["details"]["rule_source"] == "nessus"
    assert r["openvas.no_critical_high_past_sla"]["result"] == "PASS"
    assert r["vm.scan_recency"]["result"] == "PASS"
    t = _test(app_client, h, "vm.scan_recency")
    app_client.patch(f"/api/control-tests/{t['id']}", headers=h, json={"parameters": {"max_days": 1}})
    assert _run(app_client, h, t["id"])["run"]["result"] == "FAIL"


def test_scanner_tests_run_on_imports_without_a_connection(app_client):
    o = _org(app_client)
    t = _test(app_client, o["h"], "nessus.no_critical_high_past_sla")
    assert _run(app_client, o["h"], t["id"])["run"]["result"] == "SKIP"
    from tests.test_69_vulnerabilities import _import
    _import(app_client, o["h"])                                  # a .nessus report import
    assert _run(app_client, o["h"], t["id"])["run"]["result"] in ("PASS", "FAIL")
    o2 = _test(app_client, o["h"], "openvas.no_critical_high_past_sla")
    assert _run(app_client, o["h"], o2["id"])["run"]["result"] == "SKIP"


# ── alerts: who gets the bell ───────────────────────────────────────────────────────────

def test_bell_goes_to_control_owners_then_test_owner_then_super_admin(app_client, scripted):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    _hdr, owner_uid = _member_with_role(app_client, tid, "Editor")
    _hdr2, tester_uid = _member_with_role(app_client, tid, "Viewer")
    p_owner, p_tester, p_nologin = (str(uuid.uuid4()) for _ in range(3))
    for pid, uid, name in ((p_owner, owner_uid, "Ctl Owner"), (p_tester, tester_uid, "Test Owner"),
                           (p_nologin, None, "No Login")):
        _exec("INSERT INTO people (id,tenant_id,user_id,full_name,email) VALUES (:i,:t,:u,:n,:e)",
              i=pid, t=tid, u=uid, n=name, e=f"{pid[:8]}@example.com")
    cid = src.connect(tid, "github", src.github(two_fa_required=False))
    src.sync(tid, cid)
    t = _test(app_client, h, "github.org_requires_2fa")
    am = _control_id(tid, "AM 3.a")
    app_client.patch(f"/api/control-tests/{t['id']}", headers=h, json={"owner_person_id": p_tester})

    def fresh_fail():
        _exec("DELETE FROM control_test_runs WHERE test_id=:i", i=t["id"])
        _exec("DELETE FROM notifications WHERE tenant_id=:t", t=tid)
        _run(app_client, h, t["id"])
        return [b["user_id"] for b in _bells(tid)]

    _exec("UPDATE controls SET owner_person_id=:p WHERE id=:c", p=p_owner, c=am)
    assert fresh_fail() == [owner_uid]
    _exec("UPDATE controls SET owner_person_id=:p WHERE id=:c", p=p_nologin, c=am)
    assert fresh_fail() == [tester_uid]                       # owner without a login → test owner
    app_client.patch(f"/api/control-tests/{t['id']}", headers=h, json={"owner_person_id": None})
    assert fresh_fail() == [o["uid"]]                         # → Super Admin
    # the bell links to the test (notification routing)
    assert _bells(tid)[0]["entity_id"] == t["id"]


# ── readiness ───────────────────────────────────────────────────────────────────────────

def _readiness_clause(client, h, fid, ref):
    r = client.get(f"/api/frameworks/{fid}/readiness", headers=h)
    assert r.status_code == 200, r.text
    return next(c for c in r.json()["clauses"] if c["ref"] == ref)


def test_readiness_goes_stale_when_every_mapped_control_is_failing_its_tests(app_client, scripted):
    from tests.test_readiness_soa import _clause, _evidence, _fws, _map
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    iso = _fws(app_client, h)["ISO27001-2022"]
    am, lm = _control_id(tid, "AM 3.a"), _control_id(tid, "LM 3.a")
    c1 = _clause(app_client, h, iso["id"], "A.8.5")["id"]
    c2 = _clause(app_client, h, iso["id"], "A.8.15")["id"]
    _map(app_client, h, am, c1)
    _map(app_client, h, am, c2)
    _map(app_client, h, lm, c2)                    # LM 3.a: has tests, none run yet
    _evidence(app_client, h, am, "2099-12-31")
    assert _readiness_clause(app_client, h, iso["id"], "A.8.5")["state"] == "covered"

    cid = src.connect(tid, "github", src.github(two_fa_required=False, members={"x": True}))
    src.sync(tid, cid)
    tests = _tests(app_client, h, f"?control_id={am}")
    assert set(tests) == {"github.org_requires_2fa", "github.no_members_without_2fa"}
    _run(app_client, h, tests["github.org_requires_2fa"]["id"])
    # one of AM 3.a's two tests failing is not enough
    cl = _readiness_clause(app_client, h, iso["id"], "A.8.5")
    assert cl["state"] == "covered" and cl["stale_reason"] is None
    _run(app_client, h, tests["github.no_members_without_2fa"]["id"])
    cl = _readiness_clause(app_client, h, iso["id"], "A.8.5")
    assert (cl["state"], cl["stale_reason"]) == ("stale", "failing_test")
    assert cl["failing_tests"] == ["GitHub members have 2FA", "GitHub organisation requires 2FA"] \
        or len(cl["failing_tests"]) == 2
    # A.8.15 also maps LM 3.a, whose tests have not failed → the evidence rule (covered)
    assert _readiness_clause(app_client, h, iso["id"], "A.8.15")["state"] == "covered"

    # an exception on one failing test takes the clause back to the evidence rule
    app_client.post(f"/api/control-tests/{tests['github.org_requires_2fa']['id']}/exceptions",
                    headers=h, json={"reason": "migration", "expires_at": _day(10)})
    assert _readiness_clause(app_client, h, iso["id"], "A.8.5")["state"] == "covered"
    # …and so does disabling it
    app_client.delete(f"/api/control-tests/{tests['github.org_requires_2fa']['id']}/exceptions/"
                      + app_client.get(f"/api/control-tests/{tests['github.org_requires_2fa']['id']}",
                                       headers=h).json()["exceptions"][0]["id"], headers=h)
    assert _readiness_clause(app_client, h, iso["id"], "A.8.5")["stale_reason"] == "failing_test"
    app_client.patch(f"/api/control-tests/{tests['github.org_requires_2fa']['id']}", headers=h,
                     json={"enabled": False})
    assert _readiness_clause(app_client, h, iso["id"], "A.8.5")["stale_reason"] == "failing_test"
    # (the remaining enabled test still fails; with both disabled the control has no tests)
    app_client.patch(f"/api/control-tests/{tests['github.no_members_without_2fa']['id']}", headers=h,
                     json={"enabled": False})
    assert _readiness_clause(app_client, h, iso["id"], "A.8.5")["state"] == "covered"
    # unmapped clauses stay uncovered; evidence-stale clauses say why
    any_uncovered = [c for c in app_client.get(f"/api/frameworks/{iso['id']}/readiness",
                                               headers=h).json()["clauses"] if c["state"] == "uncovered"]
    assert any_uncovered and all(c["stale_reason"] is None for c in any_uncovered)


def test_readiness_pdf_has_a_reason_column(app_client, scripted):
    from tests.test_readiness_soa import _clause, _fws, _map, _pdf_text
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    iso = _fws(app_client, h)["ISO27001-2022"]
    am, am1 = _control_id(tid, "AM 3.a"), _control_id(tid, "AM 1.a")
    _map(app_client, h, am, _clause(app_client, h, iso["id"], "A.8.5")["id"])
    _map(app_client, h, am1, _clause(app_client, h, iso["id"], "A.5.15")["id"])
    cid = src.connect(tid, "github", src.github(two_fa_required=False, members={"x": True}))
    src.sync(tid, cid)
    for t in _tests(app_client, h, f"?control_id={am}").values():
        _run(app_client, h, t["id"])
    r = app_client.get(f"/api/frameworks/{iso['id']}/readiness.pdf", headers=h)
    assert r.status_code == 200, r.text
    text = _pdf_text(r.content)
    assert "Reason" in text and "Automated test failing" in text
    assert "Evidence missing or expired" in text


# ── reports, drift feed, dashboard ──────────────────────────────────────────────────────

def test_drift_feed_pdf_report_and_runs_csv(app_client, scripted):
    from tests.test_readiness_soa import _pdf_text
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    cid = src.connect(tid, "github", src.github(repos={"=HYPERLINK(1)": False, "web": True}))
    src.sync(tid, cid)
    t = _test(app_client, h, "github.org_requires_2fa")
    _run(app_client, h, t["id"])
    src.sync(tid, cid, src.github(two_fa_required=False))
    _run(app_client, h, t["id"])
    _run(app_client, h, _test(app_client, h, "github.default_branches_protected")["id"])

    feed = app_client.get("/api/control-tests/drift", headers=h).json()
    assert [d["test_key"] for d in feed] == ["github.org_requires_2fa"]
    assert app_client.get(f"/api/control-tests/drift?since={_day(1)}", headers=h).json() == []
    assert app_client.get("/api/control-tests/drift?since=bad", headers=h).status_code == 400

    pdf = app_client.get("/api/control-tests/report.pdf", headers=h)
    assert pdf.status_code == 200 and pdf.headers["content-type"] == "application/pdf"
    assert "control-tests-" in pdf.headers["content-disposition"]
    text = _pdf_text(pdf.content)
    assert "Automated control tests report" in text and "Drift in the last 30 days" in text
    assert "GitHub" in text and "CT-0001" in text

    r = app_client.get("/api/control-tests/runs.csv", headers=h)
    assert r.status_code == 200 and r.content[:3] == b"\xef\xbb\xbf"
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    assert rows[0][:4] == ["started_at", "test_key", "test", "result"]
    assert len(rows) == 4 and {x[5] for x in rows[1:]} == {"yes", "no"}
    one = app_client.get(f"/api/control-tests/runs.csv?test_id={t['id']}", headers=h)
    assert len(list(csv.reader(io.StringIO(one.content.decode("utf-8-sig"))))) == 3
    assert app_client.get("/api/control-tests/runs.csv?test_id=nope", headers=h).status_code == 404
    # a summary starting with a formula character is exported as text
    _exec("INSERT INTO control_test_runs (id,tenant_id,test_id,triggered_by,started_at,finished_at,"
          "result,summary) VALUES (:i,:t,:x,'MANUAL',:s,:s,'FAIL','=cmd|calc')",
          i=str(uuid.uuid4()), t=tid, x=t["id"], s="2000-01-01T00:00:00Z")
    body = app_client.get("/api/control-tests/runs.csv", headers=h).content.decode("utf-8-sig")
    assert "'=cmd|calc" in body
    acts = _q("SELECT detail FROM activity_log WHERE tenant_id=:t AND action='control_test.report_exported'",
              t=tid)
    assert {json.loads(a["detail"])["format"] for a in acts} == {"pdf", "csv"}


def test_dashboard_assurance_counts_respect_permissions(app_client, scripted):
    o = _org(app_client)
    tid, h = o["tid"], o["h"]
    cid = src.connect(tid, "github", src.github(two_fa_required=False))
    src.sync(tid, cid)
    _run(app_client, h, _test(app_client, h, "github.org_requires_2fa")["id"])
    nid = src.connect(tid, "nessus", src.scanner("NESSUS_API", "nessus", [
        ("RCE", "CRITICAL", "a"), ("TLS", "HIGH", "b"), ("x", "MEDIUM", "c")],
        scan_date=f"{_day(-40)}T00:00:00Z"))
    src.sync(tid, nid)
    d = app_client.get("/api/dashboard", headers=h).json()
    a = d["assurance"]
    assert a["failing_control_tests"] == 1 and a["drifted_control_tests_7d"] == 0
    assert a["vulns_past_sla"] == {"total": 2, "critical": 1, "high": 1}
    assert a["certificates_expiring_30d"] == 0 and a["overdue_risk_treatments"] == 0
    r = app_client.post("/api/roles", headers=h, json={"name": "Dash only",
                                                      "permissions": ["dashboard.view"]})
    assert r.status_code in (200, 201), r.text
    dash, _ = _member_with_role(app_client, tid, "Dash only")
    limited = app_client.get("/api/dashboard", headers=dash).json()["assurance"]
    assert set(limited.values()) == {None}


# ── the scheduler ───────────────────────────────────────────────────────────────────────

def test_scheduled_job_runs_due_tests_per_tenant(app_client, scripted, hooks):
    from api.jobs import control_tests as job
    a, b = _org(app_client), _org(app_client)
    cid = src.connect(a["tid"], "github", src.github(two_fa_required=False))
    src.sync(a["tid"], cid)
    # org B has never opened the screen: the job seeds its catalogue itself
    assert _scalar("SELECT count(*) FROM control_tests WHERE tenant_id=:t", t=b["tid"]) == 0
    _tests(app_client, a["h"])
    t = _test(app_client, a["h"], "fleet.av_present")
    app_client.patch(f"/api/control-tests/{t['id']}", headers=a["h"], json={"enabled": False})
    out = job.run_due_tests()
    assert out["tenants"] >= 2 and out["ran"] >= 2 * len(ALL_KEYS) - 1
    for o, n in ((a, len(ALL_KEYS) - 1), (b, len(ALL_KEYS))):
        assert _scalar("SELECT count(*) FROM control_test_runs WHERE tenant_id=:t "
                       "AND triggered_by='SCHEDULED'", t=o["tid"]) == n
        assert _scalar("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND "
                       "action='control_test.scheduled_run'", t=o["tid"]) == 1
    assert _scalar("SELECT count(*) FROM control_test_runs WHERE test_id=:i", i=t["id"]) == 0
    row = _test(app_client, a["h"], "github.org_requires_2fa")
    assert row["last_result"] == "FAIL" and row["next_run_at"] > row["last_run_at"]
    # nothing is due now: a second pass runs nothing
    before = _scalar("SELECT count(*) FROM control_test_runs WHERE tenant_id=:t", t=a["tid"])
    job.run_due_tests()
    assert _scalar("SELECT count(*) FROM control_test_runs WHERE tenant_id=:t", t=a["tid"]) == before


def test_one_broken_test_does_not_stop_the_pass(app_client, monkeypatch):
    from api.control_tests import engine as ct
    o = _org(app_client)
    _tests(app_client, o["h"])
    real = ct.run_test_in

    def flaky(conn, tenant_id, row, **kw):
        if row["test_key"] == "vm.scan_recency":
            raise RuntimeError("db hiccup")
        return real(conn, tenant_id, row, **kw)
    monkeypatch.setattr(ct, "run_test_in", flaky)
    out = ct.run_due_for(o["tid"])
    assert out["ran"] == len(ALL_KEYS) - 1


def test_webhook_events_job_and_notification_type_are_registered():
    from api.core.webhooks import EVENT_TYPES
    assert {"control_test.failed", "control_test.drifted"} <= set(EVENT_TYPES)
    from api.jobs import control_tests as job
    assert [(f.__name__, kw["minutes"], kw["trigger"]) for f, kw in job.JOBS] == \
        [("run_due_tests", 15, "interval")]


# ── RBAC and isolation ──────────────────────────────────────────────────────────────────

def test_rbac_matrix(app_client):
    o = _org(app_client)
    tid = o["tid"]
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    app_client.post("/api/roles", headers=o["h"], json={"name": "Assets only",
                                                        "permissions": ["assets.view"]})
    nobody, _ = _member_with_role(app_client, tid, "Assets only")
    tests = _tests(app_client, o["h"])
    ids = [x["id"] for x in tests.values()]

    def can_do(h, tid_):
        exc = app_client.post(f"/api/control-tests/{tid_}/exceptions", headers=h,
                              json={"reason": "rbac check", "expires_at": _day(5)})
        out = {
            "list": app_client.get("/api/control-tests", headers=h).status_code,
            "detail": app_client.get(f"/api/control-tests/{tid_}", headers=h).status_code,
            "runs": app_client.get(f"/api/control-tests/{tid_}/runs", headers=h).status_code,
            "drift": app_client.get("/api/control-tests/drift", headers=h).status_code,
            "csv": app_client.get("/api/control-tests/runs.csv", headers=h).status_code,
            "edit": app_client.patch(f"/api/control-tests/{tid_}", headers=h,
                                     json={"interval_minutes": 120}).status_code,
            "run": app_client.post(f"/api/control-tests/{tid_}/run", headers=h).status_code,
            "exception": exc.status_code,
        }
        eid = exc.json()["id"] if exc.status_code == 201 else str(uuid.uuid4())
        out["revoke"] = app_client.delete(f"/api/control-tests/{tid_}/exceptions/{eid}",
                                          headers=h).status_code
        return out

    ro = {"list": 200, "detail": 200, "runs": 200, "drift": 200, "csv": 200}
    full = {**ro, "edit": 200, "run": 202, "exception": 201, "revoke": 200}
    assert can_do(o["h"], ids[0]) == full
    assert can_do(admin, ids[1]) == full
    assert can_do(editor, ids[2]) == {**ro, "edit": 200, "run": 202, "exception": 403, "revoke": 403}
    assert can_do(viewer, ids[3]) == {**ro, "edit": 403, "run": 403, "exception": 403, "revoke": 403}
    assert set(can_do(nobody, ids[4]).values()) == {403}


def test_system_roles_hold_the_module():
    from api.core.permissions import EDITOR_EXCLUDED, MODULE_LABELS, MODULES, SYSTEM_ROLES
    assert MODULES["control_tests"] == ("view", "add", "edit", "delete", "approve")  # add/delete: #92
    assert MODULE_LABELS["control_tests"] == "Control tests"
    assert ("control_tests", "approve") in EDITOR_EXCLUDED
    perms = {name: {a for m, a in spec["permissions"]() if m == "control_tests"}
             for name, spec in SYSTEM_ROLES.items()}
    assert perms == {"Admin": {"view", "add", "edit", "delete", "approve"}, "Editor": {"view", "edit"},
                     "Viewer": {"view"}}


def test_api_token_and_guest_access(app_client):
    o = _org(app_client)
    h = o["h"]
    t = _test(app_client, h, "vm.scan_recency")

    def tok(perms):
        body = {"name": "siem", "permissions": perms}
        if any(not p.endswith(".view") for p in perms):
            body["actor_user_id"] = o["uid"]
        r = app_client.post("/api/api-tokens", headers=h, json=body)
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    reader = tok(["control_tests.view"])
    assert app_client.get("/api/control-tests", headers=reader).status_code == 200
    assert app_client.post(f"/api/control-tests/{t['id']}/run", headers=reader).status_code == 403
    runner = tok(["control_tests.view", "control_tests.edit"])
    assert app_client.post(f"/api/control-tests/{t['id']}/run", headers=runner).status_code == 202
    assert app_client.get("/api/control-tests", headers=tok(["assets.view"])).status_code == 403


def test_another_organisation_sees_and_touches_nothing(app_client, scripted):
    a, b = _org(app_client), _org(app_client)
    cid = src.connect(a["tid"], "github", src.github(two_fa_required=False))
    src.sync(a["tid"], cid)
    t = _test(app_client, a["h"], "github.org_requires_2fa")
    run = _run(app_client, a["h"], t["id"])
    eid = app_client.post(f"/api/control-tests/{t['id']}/exceptions", headers=a["h"],
                          json={"reason": "a's own", "expires_at": _day(5)}).json()["id"]
    bh = b["h"]
    assert app_client.get(f"/api/control-tests/{t['id']}", headers=bh).status_code == 404
    assert app_client.get(f"/api/control-tests/{t['id']}/runs", headers=bh).status_code == 404
    assert app_client.patch(f"/api/control-tests/{t['id']}", headers=bh,
                            json={"enabled": False}).status_code == 404
    assert app_client.post(f"/api/control-tests/{t['id']}/run", headers=bh).status_code == 404
    assert app_client.post(f"/api/control-tests/{t['id']}/exceptions", headers=bh,
                           json={"reason": "nope", "expires_at": _day(5)}).status_code == 404
    assert app_client.delete(f"/api/control-tests/{t['id']}/exceptions/{eid}",
                             headers=bh).status_code == 404
    assert app_client.get(f"/api/control-tests/runs.csv?test_id={t['id']}", headers=bh).status_code == 404
    # B's own test cannot revoke A's exception or link A's controls
    bt = _test(app_client, bh, "github.org_requires_2fa")
    assert app_client.delete(f"/api/control-tests/{bt['id']}/exceptions/{eid}",
                             headers=bh).status_code == 404
    assert app_client.patch(f"/api/control-tests/{bt['id']}", headers=bh, json={
        "control_ids": [_control_id(a["tid"], "AM 3.a")]}).status_code == 400
    # B's GitHub test has no source of its own: A's connection is not B's
    assert _run(app_client, bh, bt["id"])["run"]["result"] == "SKIP"
    assert app_client.get("/api/control-tests/drift", headers=bh).json() == []
    assert run["finding_id"] not in {f["id"] for f in _q(
        "SELECT id FROM findings WHERE tenant_id=:t", t=b["tid"])}
    assert app_client.get("/api/dashboard", headers=bh).json()["assurance"]["failing_control_tests"] == 0


def test_rls_hides_other_tenants_rows_from_the_app_role(app_client, scripted):
    from api.core.database import engine, tenant_scope
    a, b = _org(app_client), _org(app_client)
    cid = src.connect(a["tid"], "github", src.github(two_fa_required=False))
    src.sync(a["tid"], cid)
    t = _test(app_client, a["h"], "github.org_requires_2fa")
    _run(app_client, a["h"], t["id"])
    app_client.post(f"/api/control-tests/{t['id']}/exceptions", headers=a["h"],
                    json={"reason": "rls", "expires_at": _day(5)})
    for scope, want_rows in ((a["tid"], True), (b["tid"], False)):
        with tenant_scope(scope), engine.connect() as c:
            for table in TABLES:
                n = c.execute(sqltext(f"SELECT count(*) FROM {table} WHERE tenant_id = :t"),
                              {"t": a["tid"]}).scalar()
                assert (n > 0) is want_rows, (table, scope, n)
    with tenant_scope(b["tid"]):
        with pytest.raises(Exception):
            with engine.begin() as c:
                c.execute(sqltext("INSERT INTO control_test_controls (tenant_id, test_id, control_id) "
                                  "VALUES (:t, :x, :c)"),
                          {"t": a["tid"], "x": t["id"], "c": _control_id(a["tid"], "AM 1.a")})
    rls = {r["relname"]: (r["relrowsecurity"], r["relforcerowsecurity"]) for r in _q(
        "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = ANY(:t)",
        t=list(TABLES))}
    assert rls == {t_: (True, True) for t_ in TABLES}


def test_composite_keys_pin_links_to_one_tenant(app_client):
    a, b = _org(app_client), _org(app_client)
    t = _test(app_client, a["h"], "vm.scan_recency")
    with pytest.raises(Exception):
        _exec("INSERT INTO control_test_controls (tenant_id, test_id, control_id) VALUES (:t,:x,:c)",
              t=a["tid"], x=t["id"], c=_control_id(b["tid"], "AM 3.a"))


def test_static_routes_are_not_captured_as_ids_and_no_route_is_duplicated(app_client):
    h = _org(app_client)["h"]
    for path in ("/api/control-tests/drift", "/api/control-tests/report.pdf",
                 "/api/control-tests/runs.csv"):
        assert app_client.get(path, headers=h).status_code == 200, path
    assert app_client.get("/api/control-tests/not-a-test", headers=h).status_code == 404
    from api.main import app
    seen = {}
    for r in app.routes:
        for m in getattr(r, "methods", None) or ():
            seen[(m, r.path)] = seen.get((m, r.path), 0) + 1
    assert [k for k, n in seen.items() if n > 1] == []


# ── the hand migration and the boot guard ───────────────────────────────────────────────

def _apply_migration(conn):
    from _db import split_sql
    for stmt in split_sql(MIG.read_text()):
        conn.execute(sqltext(stmt))


def _drop_37(c):
    # [1.6.0 #92] its tables reference control_tests / control_test_runs, and a pre-37 database has none
    for tbl in ("control_test_evidence", "custom_host_check_versions", "custom_host_checks"):
        c.execute(sqltext(f"DROP TABLE IF EXISTS {tbl}"))
    for tbl in ("control_test_findings", "control_test_runs", "control_test_exceptions",
                "control_test_controls", "control_tests"):
        c.execute(sqltext(f"DROP TABLE {tbl}"))


def test_migration_creates_everything_on_a_pre_37_database_twice(app_client):
    with _owner().connect() as c:
        tx = c.begin()
        try:
            _drop_37(c)
            _apply_migration(c)
            _apply_migration(c)
            have = set(c.execute(sqltext(
                "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename = ANY(:t)"),
                {"t": list(TABLES)}).scalars())
            assert have == set(TABLES)
            pols = c.execute(sqltext(
                "SELECT count(*) FROM pg_policies WHERE policyname='tenant_isolation' "
                "AND tablename = ANY(:t)"), {"t": list(TABLES)}).scalar()
            assert pols == len(TABLES)
            assert c.execute(sqltext(
                "SELECT bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class "
                "WHERE relname = ANY(:t)"), {"t": list(TABLES)}).scalar()
            for tbl in TABLES:
                assert c.execute(sqltext(f"SELECT has_table_privilege('app_rw','{tbl}','INSERT')")).scalar()
            assert c.execute(sqltext(
                "SELECT has_sequence_privilege('app_rw','control_test_runs_seq_seq','USAGE')")).scalar()
            trg = set(c.execute(sqltext(
                "SELECT tgname FROM pg_trigger WHERE NOT tgisinternal AND tgrelid::regclass::text = ANY(:t)"),
                {"t": list(TABLES)}).scalars())
            assert trg == {"trg_control_tests_updated", "trg_control_test_runs_immutable"}
            idx = set(c.execute(sqltext(
                "SELECT indexname FROM pg_indexes WHERE tablename = ANY(:t)"), {"t": list(TABLES)}).scalars())
            assert {"ix_control_tests_due", "ix_ctc_control", "ix_cte_test", "ix_ctr_test",
                    "ix_ctr_drift", "uq_ctf_open", "ix_ctf_finding"} <= idx
        finally:
            tx.rollback()


def test_migration_matches_schema_sql(app_client):
    def shape(c):
        return sorted(tuple(r) for r in c.execute(sqltext(
            "SELECT table_name, column_name, data_type, is_nullable, coalesce(column_default,'') "
            "FROM information_schema.columns WHERE table_name = ANY(:t)"), {"t": list(TABLES)}))

    def constraints(c):
        return sorted(tuple(r) for r in c.execute(sqltext(
            "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) FROM pg_constraint "
            "WHERE conrelid::regclass::text = ANY(:t)"), {"t": list(TABLES)}))

    def indexes(c):
        return sorted(tuple(r) for r in c.execute(sqltext(
            "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = ANY(:t)"),
            {"t": list(TABLES)}))
    with _owner().connect() as c:
        tx = c.begin()
        try:
            fresh = (shape(c), constraints(c), indexes(c))
            _drop_37(c)
            _apply_migration(c)
            assert (shape(c), constraints(c), indexes(c)) == fresh
        finally:
            tx.rollback()


def test_migration_backfills_system_roles_only_and_is_idempotent(app_client):
    org, _ = _signup(app_client)
    tid = org["tenant_id"]
    with _owner().begin() as c:
        c.execute(sqltext("INSERT INTO roles (id,tenant_id,name) VALUES (:i,:t,'Custom 37')"),
                  {"i": str(uuid.uuid4()), "t": tid})
        c.execute(sqltext("DELETE FROM role_permissions WHERE module='control_tests' AND role_id "
                          "IN (SELECT id FROM roles WHERE tenant_id=:t)"), {"t": tid})

    def granted():
        return {(r["name"], r["action"]) for r in _q(
            "SELECT r.name, rp.action FROM roles r JOIN role_permissions rp ON rp.role_id=r.id "
            "WHERE r.tenant_id=:t AND rp.module='control_tests'", t=tid)}

    assert granted() == set()
    for _ in range(2):
        with _owner().begin() as c:
            _apply_migration(c)
        assert granted() == {("Admin", "view"), ("Admin", "edit"), ("Admin", "approve"),
                             ("Editor", "view"), ("Editor", "edit"), ("Viewer", "view")}


def test_migration_refuses_to_run_as_the_app_role(app_client):
    from api.core.database import engine
    from _db import split_sql
    guard = split_sql(MIG.read_text())[0]
    with engine.connect() as c, pytest.raises(Exception, match="schema owner"):
        c.execute(sqltext(guard))


def test_migration_creates_no_view_and_old_migrations_are_untouched():
    body = MIG.read_text().upper()
    assert "CREATE VIEW" not in body and "CREATE OR REPLACE VIEW" not in body
    import subprocess
    changed = subprocess.run(["git", "status", "--porcelain", "db/migrations"], cwd=ROOT,
                             capture_output=True, text=True).stdout.split("\n")
    edited = [ln for ln in changed if ln.strip() and not ln.startswith("??")]
    assert edited == [], edited


def test_boot_guard_names_the_migration(app_client):
    from api.main import _REQUIRED_COLUMNS, _check_schema_drift
    hints = {(tb, col): h for tb, col, h in _REQUIRED_COLUMNS}
    assert {tb for tb, _c in hints if tb in TABLES} == set(TABLES)
    assert all("37-control-tests.sql" in h for (tb, _c), h in hints.items() if tb in TABLES)
    with _owner().begin() as c:
        c.execute(sqltext("ALTER TABLE control_test_findings RENAME COLUMN last_failing_run_id TO lfr_x"))
    try:
        with pytest.raises(RuntimeError, match="37-control-tests.sql"):
            _check_schema_drift()
    finally:
        with _owner().begin() as c:
            c.execute(sqltext("ALTER TABLE control_test_findings RENAME COLUMN lfr_x TO last_failing_run_id"))
