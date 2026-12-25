"""#36 — the integrations framework, driven end to end through the API with the `_e2e_demo`
connector (registered here by monkeypatch; in a real deployment it loads only under
E2E_TEST_HOOKS=1).

Covers: collected evidence, snapshots, objects and hosts; re-sync dedupe; failure isolation;
the lease; scheduler due selection and backoff; disconnect; the evidence immutability guard;
the SSRF guard; bundled + external coexistence; RBAC; tenant isolation.
"""

import datetime as dt
import uuid

import pytest
from sqlalchemy import text as sqltext

from tests.test_rbac import _member_with_role, _signup

DEMO_KEY = "demo-api-key-0123456789abcdef"


def _owner():
    from api.core.database import owner_engine
    return owner_engine


def _q(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).mappings().all()


def _scalar(sql, **params):
    with _owner().connect() as c:
        return c.execute(sqltext(sql), params).scalar()


@pytest.fixture
def demo():
    """Register the test-only connector type for one test."""
    from api.integrations import registry
    from api.integrations.connectors import _e2e_demo
    registry.register(_e2e_demo.TYPE, _e2e_demo.Connector)
    yield _e2e_demo
    registry.unregister(_e2e_demo.TYPE.key)


def org(client):
    """A fresh organisation and its Super Admin's headers."""
    body, _email = _signup(client)
    return body["tenant_id"], {"Authorization": f"Bearer {body['access_token']}"}


def connect(client, h, *, name="Demo", mode="EXTERNAL", variant="a", fail="", **extra):
    payload = {"connector_type": "_e2e_demo", "name": name, "mode": mode,
               "config": {"variant": variant, "fail": fail},
               "credentials": {"api_key": DEMO_KEY}}
    payload.update(extra)
    r = client.post("/api/connectors", headers=h, json=payload)
    assert r.status_code == 201, r.text
    return r.json()


def sync(client, h, cid, expect=202):
    r = client.post(f"/api/connectors/{cid}/sync", headers=h)
    assert r.status_code == expect, r.text
    return r.json()


def _counts(cid):
    return {tbl: _scalar(f"SELECT count(*) FROM {tbl} WHERE {col} = :c", c=cid)
            for tbl, col in (("evidence_sources", "connector_id"),
                             ("connector_evidence_snapshots", "connector_id"),
                             ("connector_objects", "connector_id"),
                             ("integration_hosts", "connector_id"))}


def _evidence_id(cid, key="demo.settings"):
    return _scalar("SELECT evidence_id FROM evidence_sources WHERE connector_id=:c AND "
                   "evidence_key=:k", c=cid, k=key)


# ── collection ──────────────────────────────────────────────────────────────────────────

def test_sync_collects_evidence_snapshot_objects_and_hosts_in_its_tenant(app_client, demo):
    tid, h = org(app_client)
    c = connect(app_client, h)
    assert c["status"] == "DRAFT" and c["credentials_set"] is True
    out = sync(app_client, h, c["id"])
    s = app_client.get(f"/api/connectors/{c['id']}/syncs/{out['sync_id']}", headers=h).json()
    assert s["status"] == "SUCCEEDED", s
    assert (s["evidence_created"], s["objects_seen"], s["hosts_upserted"]) == (1, 3, 2)
    assert _counts(c["id"]) == {"evidence_sources": 1, "connector_evidence_snapshots": 1,
                                "connector_objects": 3, "integration_hosts": 2}
    for tbl in ("connectors", "connector_syncs", "connector_objects", "evidence_sources",
                "connector_evidence_snapshots", "integration_hosts", "host_check_results"):
        assert {r["tenant_id"] for r in _q(f"SELECT DISTINCT tenant_id FROM {tbl} WHERE "
                                           f"tenant_id=:t", t=tid)} == {tid}
    eid = _evidence_id(c["id"])
    ev = app_client.get(f"/api/evidence/{eid}", headers=h).json()
    assert ev["locked"] is True and ev["source"]["label"] == "Demo"
    assert ev["source"]["type"] == "CONNECTOR" and ev["evidence_type"] == "Report"
    assert ev["created_by_member_id"] is None and ev["medium"] == "FILE"
    assert ev["status"] == "valid" and ev["valid_until"] > ev["issued_at"]
    # the vault file is the canonical JSON payload
    body = app_client.get(f"/api/evidence/{eid}/file", headers=h)
    assert body.status_code == 200 and b'"variant": "a"' in body.content
    conn = app_client.get(f"/api/connectors/{c['id']}", headers=h).json()
    assert conn["status"] == "ACTIVE" and conn["last_success_at"] and conn["next_sync_at"]
    assert conn["evidence_count"] == 1
    hosts = app_client.get(f"/api/connectors/{c['id']}/hosts", headers=h).json()
    assert sorted(x["hostname"] for x in hosts) == ["demo-0.local", "demo-1.local"]
    assert {x["hostname"]: x["checks"] for x in hosts}["demo-1.local"] == {"FAIL": 1}
    failed = _q("SELECT first_failed_at FROM host_check_results hc JOIN integration_hosts ih "
                "ON ih.id = hc.host_id WHERE ih.connector_id=:c AND hc.result='FAIL'", c=c["id"])
    assert failed and failed[0]["first_failed_at"]
    objs = app_client.get(f"/api/connectors/{c['id']}/objects?type=demo.item&q=item 1",
                          headers=h).json()
    assert [o["external_id"] for o in objs["objects"]] == ["item-1"]
    assert objs["counts"] == {"demo.item": 3}
    # one activity entry for the sync, not one per object
    assert _scalar("SELECT count(*) FROM activity_log WHERE tenant_id=:t AND "
                   "action='connector.synced'", t=tid) == 1


def test_identical_resync_adds_nothing_and_a_change_adds_one_snapshot(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    sync(app_client, h, c["id"])
    sync(app_client, h, c["id"])
    assert _counts(c["id"])["evidence_sources"] == 1
    assert _counts(c["id"])["connector_evidence_snapshots"] == 1
    eid = _evidence_id(c["id"])
    first_file = _scalar("SELECT file_id FROM evidence WHERE id=:e", e=eid)
    syncs = app_client.get(f"/api/connectors/{c['id']}/syncs", headers=h).json()
    assert syncs[0]["evidence_created"] == 0 and syncs[0]["evidence_updated"] == 0
    assert syncs[0]["objects_changed"] == 0

    r = app_client.patch(f"/api/connectors/{c['id']}", headers=h, json={"config": {"variant": "b"}})
    assert r.status_code == 200, r.text
    sync(app_client, h, c["id"])
    assert _scalar("SELECT count(*) FROM evidence_sources WHERE connector_id=:c", c=c["id"]) == 1
    assert _scalar("SELECT count(*) FROM connector_evidence_snapshots WHERE evidence_id=:e",
                   e=eid) == 2
    assert _scalar("SELECT file_id FROM evidence WHERE id=:e", e=eid) != first_file
    snaps = app_client.get(f"/api/connectors/evidence/{eid}/snapshots", headers=h).json()
    assert [s["is_current"] for s in snaps["snapshots"]] == [True, False]
    old = snaps["snapshots"][1]
    f = app_client.get(f"/api/connectors/evidence/{eid}/snapshots/{old['id']}/file", headers=h)
    assert f.status_code == 200 and b'"variant": "a"' in f.content
    latest = app_client.get(f"/api/connectors/{c['id']}/syncs", headers=h).json()[0]
    assert latest["evidence_updated"] == 1 and latest["objects_changed"] == 3
    # snapshots are append-only at the database level
    with pytest.raises(Exception, match="append-only"):
        with _owner().begin() as conn:
            conn.execute(sqltext("UPDATE connector_evidence_snapshots SET summary=NULL "
                                 "WHERE evidence_id=:e"), {"e": eid})


def test_objects_missing_from_a_sync_are_marked_gone(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    sync(app_client, h, c["id"])
    with _owner().begin() as conn:
        conn.execute(sqltext("INSERT INTO connector_objects (tenant_id, connector_id, object_type,"
                             " external_id, payload, content_sha256) SELECT tenant_id, id, "
                             "'demo.item', 'item-old', '{}', 'x' FROM connectors WHERE id=:c"),
                     {"c": c["id"]})
    sync(app_client, h, c["id"])
    assert _scalar("SELECT gone_at IS NOT NULL FROM connector_objects WHERE connector_id=:c "
                   "AND external_id='item-old'", c=c["id"]) is True
    listed = app_client.get(f"/api/connectors/{c['id']}/objects", headers=h).json()
    assert "item-old" not in {o["external_id"] for o in listed["objects"]}


# ── failure isolation ───────────────────────────────────────────────────────────────────

def test_a_failing_sync_records_failed_and_leaves_evidence_alone(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    sync(app_client, h, c["id"])
    eid = _evidence_id(c["id"])
    before = _q("SELECT file_id, issued_at, valid_until FROM evidence WHERE id=:e", e=eid)[0]
    app_client.patch(f"/api/connectors/{c['id']}", headers=h, json={"config": {"fail": "network"}})
    out = sync(app_client, h, c["id"])
    s = app_client.get(f"/api/connectors/{c['id']}/syncs/{out['sync_id']}", headers=h).json()
    assert s["status"] == "FAILED" and s["errors"][0]["kind"] == "NETWORK"
    errs = app_client.get(f"/api/connectors/{c['id']}/errors", headers=h).json()
    assert errs[0]["kind"] == "NETWORK" and errs[0]["sync_id"] == out["sync_id"]
    assert _q("SELECT file_id, issued_at, valid_until FROM evidence WHERE id=:e", e=eid)[0] == before
    conn = app_client.get(f"/api/connectors/{c['id']}", headers=h).json()
    assert conn["consecutive_failures"] == 1 and conn["status"] == "ACTIVE"
    assert "demo.invalid" in conn["last_error"]
    assert app_client.get("/api/connectors", headers=h).status_code == 200


def test_a_crashing_connector_does_not_escape_and_its_secret_is_redacted(app_client, demo):
    from loguru import logger
    _tid, h = org(app_client)
    c = connect(app_client, h, fail="crash")
    lines: list[str] = []
    sink = logger.add(lambda m: lines.append(str(m)), level="DEBUG")
    try:
        out = sync(app_client, h, c["id"])
    finally:
        logger.remove(sink)
    s = app_client.get(f"/api/connectors/{c['id']}/syncs/{out['sync_id']}", headers=h)
    assert s.status_code == 200 and s.json()["status"] == "FAILED"
    assert s.json()["errors"][0]["kind"] == "INTERNAL"
    assert any("crashed" in line for line in lines)
    assert not any(DEMO_KEY in line for line in lines)
    assert DEMO_KEY not in s.text
    assert app_client.get(f"/api/connectors/{c['id']}", headers=h).status_code == 200


def test_partial_sync_keeps_its_data_and_logs_the_error(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h, fail="partial")
    out = sync(app_client, h, c["id"])
    s = app_client.get(f"/api/connectors/{c['id']}/syncs/{out['sync_id']}", headers=h).json()
    assert s["status"] == "PARTIAL" and s["error_count"] == 1 and s["evidence_created"] == 1
    assert s["errors"][0]["http_status"] == 500 and s["errors"][0]["endpoint"] == "/demo/extra"


def test_test_endpoint_reports_and_activates(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    r = app_client.post(f"/api/connectors/{c['id']}/test", headers=h)
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert app_client.get(f"/api/connectors/{c['id']}", headers=h).json()["status"] == "ACTIVE"
    assert _scalar("SELECT trigger FROM connector_syncs WHERE id=:s", s=r.json()["sync_id"]) == "TEST"
    bad = connect(app_client, h, name="Bad", fail="auth")
    r = app_client.post(f"/api/connectors/{bad['id']}/test", headers=h)
    assert r.status_code == 200 and r.json()["ok"] is False
    assert r.json()["error_kind"] == "AUTH" and "401" in r.json()["message"]
    assert app_client.get(f"/api/connectors/{bad['id']}", headers=h).json()["status"] == "DRAFT"


# ── the lease ───────────────────────────────────────────────────────────────────────────

def _running(cid, lease_minutes=30):
    lease = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=lease_minutes)
             ).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _owner().begin() as conn:
        conn.execute(sqltext("INSERT INTO connector_syncs (tenant_id, connector_id, trigger, "
                             "status, lease_until) SELECT tenant_id, id, 'SCHEDULED', 'RUNNING', "
                             ":l FROM connectors WHERE id=:c"), {"c": cid, "l": lease})


def test_the_lease_blocks_a_concurrent_run(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    _running(c["id"])
    sync(app_client, h, c["id"], expect=409)
    assert app_client.post(f"/api/connectors/{c['id']}/test", headers=h).status_code == 409
    assert app_client.delete(f"/api/connectors/{c['id']}", headers=h).status_code == 409
    from api.integrations import engine
    assert engine.run_sync(c["id"], _tid, "SCHEDULED") is None       # never raises
    assert app_client.get(f"/api/connectors/{c['id']}", headers=h).json()["running"] is True


def test_a_stale_lease_is_released(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    _running(c["id"], lease_minutes=-5)
    out = sync(app_client, h, c["id"])
    statuses = [s["status"] for s in app_client.get(f"/api/connectors/{c['id']}/syncs",
                                                    headers=h).json()]
    assert "RUNNING" not in statuses and statuses.count("FAILED") == 1
    assert _scalar("SELECT status FROM connector_syncs WHERE id=:s", s=out["sync_id"]) == "SUCCEEDED"


# ── scheduler ───────────────────────────────────────────────────────────────────────────

def _past(minutes=5):
    return (dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=minutes)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_scheduler_runs_only_due_active_auto_sync_connectors(app_client, demo):
    from api.core.database import engine as app_engine, tenant_scope
    from api.integrations import engine
    tid, h = org(app_client)
    due = connect(app_client, h, name="Due")
    later = connect(app_client, h, name="Later")
    manual = connect(app_client, h, name="Manual", auto_sync=False)
    draft = connect(app_client, h, name="Draft")
    with _owner().begin() as conn:
        conn.execute(sqltext("UPDATE connectors SET status='ACTIVE', next_sync_at=:p "
                             "WHERE id IN (:a, :m)"), {"p": _past(), "a": due["id"], "m": manual["id"]})
        conn.execute(sqltext("UPDATE connectors SET status='ACTIVE', next_sync_at='2999-01-01' "
                             "WHERE id=:b"), {"b": later["id"]})
        conn.execute(sqltext("UPDATE connectors SET next_sync_at=:p WHERE id=:d"),
                     {"p": _past(), "d": draft["id"]})
    with tenant_scope(tid), app_engine.connect() as conn:
        assert engine.due_connector_ids(conn, tid) == [due["id"]]
    from api.jobs.integrations import run_due_syncs
    run_due_syncs()
    n = {r["connector_id"]: r["n"] for r in _q(
        "SELECT connector_id, count(*) n FROM connector_syncs WHERE tenant_id=:t "
        "GROUP BY connector_id", t=tid)}
    assert n == {due["id"]: 1}
    assert _scalar("SELECT next_sync_at > :now FROM connectors WHERE id=:c",
                   c=due["id"], now=_past(0)) is True


def test_scheduler_backs_off_after_five_failures(app_client, demo):
    from api.integrations import engine
    tid, h = org(app_client)
    c = connect(app_client, h, fail="network", sync_interval_minutes=60)
    for i in range(5):
        with _owner().begin() as conn:
            conn.execute(sqltext("UPDATE connectors SET status=CASE WHEN status='DRAFT' THEN "
                                 "'ACTIVE' ELSE status END, next_sync_at=:p WHERE id=:c"),
                         {"p": _past(), "c": c["id"]})
        engine.run_due()
    row = app_client.get(f"/api/connectors/{c['id']}", headers=h).json()
    assert row["consecutive_failures"] == 5 and row["status"] == "ERROR"
    gap = (dt.datetime.fromisoformat(row["next_sync_at"].replace("Z", "+00:00"))
           - dt.datetime.now(dt.timezone.utc))
    assert dt.timedelta(minutes=110) < gap <= dt.timedelta(minutes=121)    # 2 × 60 minutes
    assert engine._backoff_minutes(60, 6) == 240
    assert engine._backoff_minutes(60, 40) == engine.MAX_BACKOFF_MINUTES
    # an ERROR connection still retries, and one success brings it back
    app_client.patch(f"/api/connectors/{c['id']}", headers=h, json={"config": {"fail": ""}})
    with _owner().begin() as conn:
        conn.execute(sqltext("UPDATE connectors SET next_sync_at=:p WHERE id=:c"),
                     {"p": _past(), "c": c["id"]})
    engine.run_due()
    row = app_client.get(f"/api/connectors/{c['id']}", headers=h).json()
    assert row["status"] == "ACTIVE" and row["consecutive_failures"] == 0


def test_disabled_connector_cannot_sync_until_enabled(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    r = app_client.patch(f"/api/connectors/{c['id']}", headers=h, json={"enabled": False})
    assert r.json()["status"] == "DISABLED"
    sync(app_client, h, c["id"], expect=409)
    r = app_client.patch(f"/api/connectors/{c['id']}", headers=h, json={"enabled": True})
    assert r.json()["status"] == "ACTIVE"
    sync(app_client, h, c["id"])


# ── disconnect ──────────────────────────────────────────────────────────────────────────

def test_disconnect_wipes_credentials_and_keeps_evidence(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    sync(app_client, h, c["id"])
    eid = _evidence_id(c["id"])
    assert app_client.delete(f"/api/connectors/{c['id']}?hard=true", headers=h).status_code == 409
    r = app_client.delete(f"/api/connectors/{c['id']}", headers=h)
    assert r.status_code == 200 and r.json()["deleted"] is False
    row = _q("SELECT status, credentials_ciphertext, credentials_key_id, disconnected_at "
             "FROM connectors WHERE id=:c", c=c["id"])[0]
    assert row["status"] == "DISCONNECTED" and row["credentials_ciphertext"] is None
    assert row["credentials_key_id"] is None and row["disconnected_at"]
    assert app_client.get(f"/api/evidence/{eid}", headers=h).status_code == 200
    assert len(app_client.get(f"/api/connectors/{c['id']}/syncs", headers=h).json()) == 1
    sync(app_client, h, c["id"], expect=409)
    # reconnecting needs the credentials again
    assert app_client.patch(f"/api/connectors/{c['id']}", headers=h,
                            json={"name": "Renamed"}).status_code == 409
    r = app_client.patch(f"/api/connectors/{c['id']}", headers=h,
                         json={"credentials": {"api_key": "a-new-demo-key-000000"}})
    assert r.status_code == 200 and r.json()["status"] == "DRAFT" and r.json()["credentials_set"]


def test_hard_delete_only_without_evidence(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    r = app_client.delete(f"/api/connectors/{c['id']}?hard=true", headers=h)
    assert r.status_code == 200 and r.json()["deleted"] is True
    assert app_client.get(f"/api/connectors/{c['id']}", headers=h).status_code == 404


# ── evidence immutability and the source filter ─────────────────────────────────────────

def _manual_evidence(client, h, title="Manual pen test"):
    r = client.post("/api/evidence", headers=h, data={"title": title, "evidence_type": "Report"},
                    files={"file": ("report.pdf", b"%PDF-1.4 manual", "application/pdf")})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_collected_evidence_is_read_only_but_mappable(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    sync(app_client, h, c["id"])
    eid = _evidence_id(c["id"])
    r = app_client.patch(f"/api/evidence/{eid}", headers=h, json={"title": "renamed"})
    assert r.status_code == 409 and "collected by integration Demo" in r.json()["detail"]
    assert app_client.patch(f"/api/evidence/{eid}", headers=h, json={}).status_code == 409
    assert app_client.delete(f"/api/evidence/{eid}", headers=h).status_code == 409
    control = _q("SELECT id FROM controls WHERE tenant_id=:t AND code='AM 3.a'", t=_tid)[0]["id"]
    r = app_client.post(f"/api/evidence/{eid}/controls", headers=h, json={"control_id": control})
    assert r.status_code == 201, r.text
    listed = app_client.get(f"/api/connectors/{c['id']}/evidence", headers=h).json()[0]
    chips = {s["code"]: s for s in listed["suggested_controls"]}
    assert chips["AM 3.a"]["linked"] is True and chips["AM 3.a"]["control_id"] == control
    assert chips["AM 5.a"]["linked"] is False and chips["AM 5.a"]["control_id"]
    assert listed["summary"] == {"mfa_required": True, "variant": "a"}
    assert app_client.delete(f"/api/evidence/{eid}/controls/{control}", headers=h).status_code == 200
    # a manual artifact is unaffected
    mid = _manual_evidence(app_client, h)
    assert app_client.patch(f"/api/evidence/{mid}", headers=h,
                            json={"title": "Renamed manual"}).status_code == 200
    assert app_client.get(f"/api/evidence/{mid}", headers=h).json()["locked"] is False
    assert app_client.delete(f"/api/evidence/{mid}", headers=h).status_code == 204


def test_evidence_list_filters_by_source(app_client, demo):
    _tid, h = org(app_client)
    c = connect(app_client, h)
    sync(app_client, h, c["id"])
    mid = _manual_evidence(app_client, h)
    eid = _evidence_id(c["id"])
    ids = lambda q: {e["id"] for e in app_client.get(f"/api/evidence{q}", headers=h).json()}  # noqa: E731
    assert ids("") >= {mid, eid}
    assert ids("?source=manual") == {mid}
    assert ids("?source=connector") == {eid}
    assert ids("?source=import") == set()
    assert app_client.get("/api/evidence?source=bogus", headers=h).status_code == 422
    row = next(e for e in app_client.get("/api/evidence", headers=h).json() if e["id"] == eid)
    assert row["source"]["label"] == "Demo" and row["locked"] is True


# ── SSRF guard, modes, validation ───────────────────────────────────────────────────────

@pytest.mark.parametrize("url", ["http://10.0.0.5", "http://169.254.169.254/latest/meta-data",
                                 "https://127.0.0.1:8443", "http://172.18.0.4:5007",
                                 "http://192.168.1.10", "http://[::1]/", "http://100.64.0.1"])
def test_ssrf_guard_refuses_private_targets(url):
    from api.integrations.base import ConnectorError
    from api.integrations.http import check_target
    with pytest.raises(ConnectorError) as e:
        check_target(url, allow_private=False)
    assert e.value.kind == "CONFIG"
    check_target(url, allow_private=True)                       # on-prem default
    check_target(url, mode="BUNDLED", allow_private=False)      # sibling containers by design


def test_ssrf_guard_resolves_names_and_allows_public(monkeypatch):
    from api.integrations.base import ConnectorError
    from api.integrations.http import check_target
    check_target("https://api.github.com", allow_private=False, resolver=lambda h: ["140.82.112.6"])
    with pytest.raises(ConnectorError):
        check_target("https://evil.example", allow_private=False,
                     resolver=lambda h: ["140.82.112.6", "10.1.2.3"])
    with pytest.raises(ConnectorError):
        check_target("file:///etc/passwd", allow_private=False)


def test_create_refuses_a_private_url_when_private_targets_are_off(app_client, demo, monkeypatch):
    from api.core.config import settings
    monkeypatch.setattr(settings, "integrations_allow_private_targets", False)
    _tid, h = org(app_client)
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "_e2e_demo", "name": "Metadata", "base_url": "http://169.254.169.254",
        "credentials": {"api_key": DEMO_KEY}})
    assert r.status_code == 400 and "private" in r.json()["detail"]


def test_bundled_and_external_instances_coexist(app_client, demo):
    _tid, h = org(app_client)
    a = connect(app_client, h, name="Bundled demo", mode="BUNDLED")
    b = connect(app_client, h, name="External demo", mode="EXTERNAL")
    sync(app_client, h, a["id"])
    sync(app_client, h, b["id"])
    rows = app_client.get("/api/connectors", headers=h).json()
    assert {(r["name"], r["mode"]) for r in rows} == {("Bundled demo", "BUNDLED"),
                                                      ("External demo", "EXTERNAL")}
    assert _evidence_id(a["id"]) != _evidence_id(b["id"])
    r = app_client.post("/api/connectors", headers=h, json={
        "connector_type": "_e2e_demo", "name": "External demo", "credentials": {"api_key": "x" * 20}})
    assert r.status_code == 409


def test_create_validates_fields(app_client, demo):
    _tid, h = org(app_client)
    base = {"connector_type": "_e2e_demo", "name": "V"}
    assert app_client.post("/api/connectors", headers=h, json=base).status_code == 400
    assert app_client.post("/api/connectors", headers=h, json={
        **base, "credentials": {"api_key": DEMO_KEY}, "config": {"nope": 1}}).status_code == 400
    assert app_client.post("/api/connectors", headers=h, json={
        **base, "credentials": {"api_key": DEMO_KEY, "extra": "x"}}).status_code == 400
    assert app_client.post("/api/connectors", headers=h, json={
        **base, "credentials": {"api_key": DEMO_KEY}, "mode": "SIDEWAYS"}).status_code == 400
    assert app_client.post("/api/connectors", headers=h, json={
        **base, "credentials": {"api_key": DEMO_KEY}, "sync_interval_minutes": 5}).status_code == 400
    assert app_client.post("/api/connectors", headers=h, json={
        **base, "credentials": {"api_key": DEMO_KEY}, "ca_pem": "not a pem"}).status_code == 400
    assert app_client.post("/api/connectors", headers=h, json={
        **base, "connector_type": "nope", "credentials": {"api_key": DEMO_KEY}}).status_code == 400


def test_types_lists_github_and_hides_e2e_unless_registered(app_client):
    _tid, h = org(app_client)
    keys = {t["key"] for t in app_client.get("/api/connectors/types", headers=h).json()}
    assert "github" in keys and "_e2e_demo" not in keys
    gh = next(t for t in app_client.get("/api/connectors/types", headers=h).json()
              if t["key"] == "github")
    assert {e["key"] for e in gh["evidence_keys"]} == {
        "github.org_security_settings", "github.members_without_2fa", "github.org_members",
        "github.org_admins", "github.default_branch_protection"}
    assert all(f["secret"] for f in gh["credential_fields"])


def test_types_filter_unavailable_bundled_types(app_client, monkeypatch):
    from api.integrations import registry
    fake = registry.ConnectorType(key="zz_bundled", display_name="Bundled thing",
                                  category="BUNDLED_TOOL", description="x",
                                  modes=("BUNDLED",), requires_setting="ZZ_NOT_SET_ANYWHERE")
    registry.register(fake, object)
    try:
        _tid, h = org(app_client)
        keys = {t["key"] for t in app_client.get("/api/connectors/types", headers=h).json()}
        assert "zz_bundled" not in keys
        every = app_client.get("/api/connectors/types?include_unavailable=true", headers=h).json()
        assert next(t for t in every if t["key"] == "zz_bundled")["available"] is False
        monkeypatch.setenv("ZZ_NOT_SET_ANYWHERE", "http://fleet:8080")
        keys = {t["key"] for t in app_client.get("/api/connectors/types", headers=h).json()}
        assert "zz_bundled" in keys
    finally:
        registry.unregister("zz_bundled")


def test_registry_loads_e2e_modules_only_when_asked():
    from api.integrations import registry
    registry.unregister("_e2e_demo")
    registry.load(include_e2e=False)
    assert registry.get_type("_e2e_demo") is None and registry.get_type("github")
    registry.load(include_e2e=True)
    assert registry.get_type("_e2e_demo") is not None
    registry.unregister("_e2e_demo")


# ── RBAC ────────────────────────────────────────────────────────────────────────────────

def test_rbac_admin_writes_editor_and_viewer_read(app_client, demo):
    tid, owner = org(app_client)
    c = connect(app_client, owner)
    sync(app_client, owner, c["id"])
    admin, _ = _member_with_role(app_client, tid, "Admin")
    editor, _ = _member_with_role(app_client, tid, "Editor")
    viewer, _ = _member_with_role(app_client, tid, "Viewer")
    reads = ["/api/connectors", f"/api/connectors/{c['id']}", "/api/connectors/types",
             f"/api/connectors/{c['id']}/syncs", f"/api/connectors/{c['id']}/syncs.csv",
             f"/api/connectors/{c['id']}/errors", f"/api/connectors/{c['id']}/objects",
             f"/api/connectors/{c['id']}/hosts", f"/api/connectors/{c['id']}/evidence"]
    for h in (owner, admin, editor, viewer):
        for url in reads:
            assert app_client.get(url, headers=h).status_code == 200, url
    for h in (editor, viewer):
        assert app_client.post("/api/connectors", headers=h, json={
            "connector_type": "_e2e_demo", "name": "X",
            "credentials": {"api_key": DEMO_KEY}}).status_code == 403
        assert app_client.patch(f"/api/connectors/{c['id']}", headers=h,
                                json={"name": "X"}).status_code == 403
        assert app_client.post(f"/api/connectors/{c['id']}/test", headers=h).status_code == 403
        assert app_client.post(f"/api/connectors/{c['id']}/sync", headers=h).status_code == 403
        assert app_client.delete(f"/api/connectors/{c['id']}", headers=h).status_code == 403
    assert app_client.patch(f"/api/connectors/{c['id']}", headers=admin,
                            json={"auto_sync": False}).status_code == 200
    sync(app_client, admin, c["id"])
    me = app_client.get("/api/auth/me", headers=editor).json()
    assert "connectors.view" in me["permissions"] and "connectors.edit" not in me["permissions"]


def test_rbac_custom_role_and_token(app_client, demo):
    tid, owner = org(app_client)
    c = connect(app_client, owner)
    r = app_client.post("/api/roles", headers=owner, json={
        "name": "Integrations only", "permissions": ["connectors.view", "connectors.edit"]})
    assert r.status_code == 201, r.text
    custom, _ = _member_with_role(app_client, tid, "Integrations only")
    assert app_client.get("/api/connectors", headers=custom).status_code == 200
    sync(app_client, custom, c["id"])
    # the evidence tab also needs evidence.view
    assert app_client.get(f"/api/connectors/{c['id']}/evidence", headers=custom).status_code == 403
    assert app_client.post("/api/connectors", headers=custom, json={
        "connector_type": "_e2e_demo", "name": "Y",
        "credentials": {"api_key": DEMO_KEY}}).status_code == 403
    assert app_client.post("/api/roles", headers=owner, json={
        "name": "Dashboard only", "permissions": ["dashboard.view"]}).status_code == 201
    nobody, _ = _member_with_role(app_client, tid, "Dashboard only")
    assert app_client.get("/api/connectors", headers=nobody).status_code == 403
    tok = app_client.post("/api/api-tokens", headers=owner, json={
        "name": "reader", "permissions": ["connectors.view"]})
    assert tok.status_code == 201, tok.text
    th = {"Authorization": f"Bearer {tok.json()['token']}"}
    assert app_client.get(f"/api/connectors/{c['id']}/syncs", headers=th).status_code == 200
    assert app_client.post(f"/api/connectors/{c['id']}/sync", headers=th).status_code == 403


def test_permissions_catalogue_and_system_roles():
    from api.core.permissions import EDITOR_EXCLUDED, MODULES, SYSTEM_ROLES
    assert MODULES["connectors"] == ("view", "add", "edit", "delete")
    assert {a for m, a in SYSTEM_ROLES["Admin"]["permissions"]() if m == "connectors"} == \
        {"view", "add", "edit", "delete"}
    assert {a for m, a in SYSTEM_ROLES["Editor"]["permissions"]() if m == "connectors"} == {"view"}
    assert {a for m, a in SYSTEM_ROLES["Viewer"]["permissions"]() if m == "connectors"} == {"view"}
    assert ("connectors", "add") in EDITOR_EXCLUDED


# ── tenant isolation ────────────────────────────────────────────────────────────────────

def test_another_tenant_gets_404_everywhere_and_rls_holds(app_client, demo):
    tid_a, a = org(app_client)
    tid_b, b = org(app_client)
    c = connect(app_client, a)
    out = sync(app_client, a, c["id"])
    eid = _evidence_id(c["id"])
    snap = _scalar("SELECT id FROM connector_evidence_snapshots WHERE evidence_id=:e", e=eid)
    cid = c["id"]
    for method, url in [
            ("get", f"/api/connectors/{cid}"), ("patch", f"/api/connectors/{cid}"),
            ("post", f"/api/connectors/{cid}/test"), ("post", f"/api/connectors/{cid}/sync"),
            ("delete", f"/api/connectors/{cid}"), ("get", f"/api/connectors/{cid}/syncs"),
            ("get", f"/api/connectors/{cid}/syncs.csv"),
            ("get", f"/api/connectors/{cid}/syncs/{out['sync_id']}"),
            ("get", f"/api/connectors/{cid}/errors"), ("get", f"/api/connectors/{cid}/objects"),
            ("get", f"/api/connectors/{cid}/hosts"), ("get", f"/api/connectors/{cid}/evidence"),
            ("get", f"/api/connectors/evidence/{eid}/snapshots"),
            ("get", f"/api/connectors/evidence/{eid}/snapshots/{snap}/file"),
            ("get", f"/api/evidence/{eid}")]:
        kw = {"json": {"name": "stolen"}} if method == "patch" else {}
        r = getattr(app_client, method)(url, headers=b, **kw)
        assert r.status_code == 404, (method, url, r.status_code)
    assert app_client.get("/api/connectors", headers=b).json() == []
    assert eid not in {e["id"] for e in app_client.get("/api/evidence?source=connector",
                                                       headers=b).json()}
    # raw SQL as app_rw: without a WHERE, each scope sees only its own rows
    from api.core.database import engine
    tables = ("connectors", "connector_syncs", "connector_sync_errors", "connector_objects",
              "evidence_sources", "connector_evidence_snapshots", "integration_hosts",
              "host_check_results")
    with engine.connect() as conn:
        for tbl in tables:
            conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, false)"), {"t": tid_b})
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl} WHERE tenant_id=:a"),
                                {"a": tid_a}).scalar() == 0, tbl
            conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, false)"), {"t": tid_a})
            seen = {r[0] for r in conn.execute(sqltext(f"SELECT DISTINCT tenant_id FROM {tbl}"))}
            assert seen <= {tid_a}, tbl
            conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', '', false)"))
            assert conn.execute(sqltext(f"SELECT count(*) FROM {tbl}")).scalar() == 0, tbl
        conn.rollback()
    # a cross-tenant insert is refused by the policy's WITH CHECK
    with pytest.raises(Exception):
        with engine.begin() as conn:
            conn.execute(sqltext("SELECT set_config('audit_rail.tenant_id', :t, true)"), {"t": tid_b})
            conn.execute(sqltext("INSERT INTO connectors (tenant_id, connector_type, name) "
                                 "VALUES (:a, 'github', :n)"), {"a": tid_a, "n": uuid.uuid4().hex})
