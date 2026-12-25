"""AuditRail 1.4.0 end to end, for two organisations at once.

connect → collect → store evidence → map → test → drift → finding → corrective action, across
the 1.4.0 pieces: BYO connectors (#36/#70), the vulnerability register (#69), Fleet (#56),
automated control tests and drift alerts (#37), readiness, the dashboard and notifications.
Organisation A's estate drifts; organisation B's stays healthy. Neither ever sees the other.
"""

from tests import fixtures_37_sources as src
from tests.fixtures_37_sources import scripted  # noqa: F401 — pytest fixture
from tests.test_37_control_tests import _bells, _control_id, _day, _org, _q, _run, _scalar, _tests
from tests.test_readiness_soa import _clause, _fws, _map


def _estate(tid, *, healthy: bool):
    """GitHub + Fleet + Wazuh + Zabbix + Nessus for one organisation; returns connector ids."""
    gh = src.connect(tid, "github", src.github(two_fa_required=True))
    fl = src.connect(tid, "fleet", src.fleet([
        src.fleet_host("1", "web-01", os_name="Windows Server 2022", platform="windows",
                       checks={"cis.windows.bitlocker": ("CIS", "PASS"), "av.defender": ("AV", "PASS")},
                       failed_logins=2),
        src.fleet_host("2", "db-01", checks={"cis.x": ("CIS", "PASS")}),
    ]))
    wz = src.connect(tid, "wazuh", src.wazuh({"web-01": "ONLINE", "db-01": "ONLINE"}, critical_24h=0))
    zb = src.connect(tid, "zabbix", src.zabbix({"web-01": ("ONLINE", 0), "db-01": ("ONLINE", 0)}))
    ns = src.connect(tid, "nessus", src.scanner(
        "NESSUS_API", "nessus", [("Old TLS", "MEDIUM", "web-01")] if healthy else
        [("OpenSSL RCE", "CRITICAL", "web-01")], scan_date=f"{_day(-40 if not healthy else -1)}T00:00:00Z"))
    for cid in (gh, fl, wz, zb, ns):
        assert src.sync(tid, cid)["status"] in ("SUCCEEDED", "PARTIAL"), cid
    return {"github": gh, "fleet": fl, "wazuh": wz, "zabbix": zb, "nessus": ns}


def test_the_140_journey_for_two_organisations(app_client, scripted, monkeypatch):
    from api.jobs import control_tests as job
    a, b = _org(app_client), _org(app_client)
    ea = _estate(a["tid"], healthy=False)
    _estate(b["tid"], healthy=True)

    # ── collect + store evidence: GitHub's settings land in the vault, read-only ─────────
    ev_a = _scalar("SELECT evidence_id FROM evidence_sources WHERE connector_id=:c AND "
                   "evidence_key='github.org_security_settings'", c=ea["github"])
    ev = app_client.get(f"/api/evidence/{ev_a}", headers=a["h"]).json()
    assert ev["locked"] is True and ev["source"]["type"] == "CONNECTOR"
    assert app_client.get(f"/api/evidence/{ev_a}", headers=b["h"]).status_code == 404

    # ── map: the evidence answers AM 3.a, which answers ISO A.8.5 ───────────────────────
    am_a = _control_id(a["tid"], "AM 3.a")
    r = app_client.post(f"/api/evidence/{ev_a}/controls", headers=a["h"], json={"control_id": am_a})
    assert r.status_code == 201, r.text
    iso_a = _fws(app_client, a["h"])["ISO27001-2022"]
    _map(app_client, a["h"], am_a, _clause(app_client, a["h"], iso_a["id"], "A.8.5")["id"])

    def clause_a():
        return next(c for c in app_client.get(f"/api/frameworks/{iso_a['id']}/readiness",
                                              headers=a["h"]).json()["clauses"] if c["ref"] == "A.8.5")
    assert clause_a()["state"] == "covered"

    # ── test: the scheduler seeds both catalogues and runs everything due ────────────────
    out = job.run_due_tests()
    assert out["tenants"] >= 2 and out["ran"] >= 36
    ta, tb = _tests(app_client, a["h"]), _tests(app_client, b["h"])
    want_pass = {"github.org_requires_2fa", "github.no_members_without_2fa",
                 "github.default_branches_protected", "fleet.disk_encryption", "fleet.av_present",
                 "fleet.no_unsupported_os", "fleet.agents_reporting", "fleet.failed_login_threshold",
                 "wazuh.agent_coverage_min", "wazuh.no_unresolved_critical_alerts_24h",
                 "zabbix.monitoring_coverage_min", "zabbix.no_disaster_problems", "vm.scan_recency",
                 "fleet.no_critical_host_cves", "fleet.cis_pass_rate_min"}
    assert {k for k, v in tb.items() if v["last_result"] == "PASS"} >= want_pass
    assert tb["vm.no_critical_high_past_sla"]["last_result"] == "PASS"
    assert tb["openvas.no_critical_high_past_sla"]["last_result"] == "SKIP"
    assert ta["vm.no_critical_high_past_sla"]["last_result"] == "FAIL"
    assert ta["nessus.no_critical_high_past_sla"]["last_result"] == "FAIL"
    assert ta["github.org_requires_2fa"]["last_result"] == "PASS"

    # ── drift: A's GitHub admin switches off the 2FA requirement ─────────────────────────
    src.sync(a["tid"], ea["github"], src.github(two_fa_required=False))
    t2fa = ta["github.org_requires_2fa"]
    drift = _run(app_client, a["h"], t2fa["id"])
    assert drift["run"]["is_drift"] is True and drift["alerted"] is True
    bells = _bells(a["tid"], t2fa["id"])
    assert len(bells) == 1 and bells[0]["user_id"] == a["uid"]
    feed = app_client.get("/api/notifications", headers=a["h"])
    if feed.status_code == 200:
        items = feed.json()["items"] if isinstance(feed.json(), dict) else feed.json()
        assert any(n.get("type") == "control_test_drift" for n in items)
    assert app_client.get("/api/control-tests/drift", headers=a["h"]).json()[0]["test_id"] == t2fa["id"]
    assert app_client.get("/api/control-tests/drift", headers=b["h"]).json() == []

    # readiness: one of AM 3.a's two tests failing keeps the evidence rule…
    assert clause_a()["state"] == "covered"
    src.sync(a["tid"], ea["github"], src.github(two_fa_required=False, members={"eve": True}))
    _run(app_client, a["h"], ta["github.no_members_without_2fa"]["id"])
    # …both failing makes the clause stale even with fresh evidence, and says why
    cl = clause_a()
    assert (cl["state"], cl["stale_reason"]) == ("stale", "failing_test") and len(cl["failing_tests"]) == 2

    # ── finding: opened automatically, owned, due, and on the org-wide register ──────────
    fid = drift["finding_id"]
    f = app_client.get(f"/api/findings/{fid}", headers=a["h"]).json()
    assert f["source"] == "control_test" and f["status"] == "open" and f["reference"].startswith("CT-")
    assert app_client.get(f"/api/findings/{fid}", headers=b["h"]).status_code == 404

    # ── dashboard: the 1.4.0 counts, per organisation ───────────────────────────────────
    da = app_client.get("/api/dashboard", headers=a["h"]).json()["assurance"]
    db_ = app_client.get("/api/dashboard", headers=b["h"]).json()["assurance"]
    assert da["failing_control_tests"] >= 4 and da["drifted_control_tests_7d"] >= 1
    assert da["vulns_past_sla"]["critical"] == 1
    assert db_["failing_control_tests"] == 0 and db_["vulns_past_sla"]["total"] == 0

    # ── corrective action: fix, the test proves it, the CAPA closes the finding ─────────
    src.sync(a["tid"], ea["github"], src.github(two_fa_required=True))
    src.sync(a["tid"], ea["github"], src.github(two_fa_required=True, members={"eve": False}))
    fixed = _run(app_client, a["h"], t2fa["id"])
    assert fixed["run"]["result"] == "PASS" and fixed["finding_resolved"] is True
    _run(app_client, a["h"], ta["github.no_members_without_2fa"]["id"])
    assert clause_a()["state"] == "covered"
    assert app_client.get(f"/api/findings/{fid}", headers=a["h"]).json()["status"] == "open"
    r = app_client.patch(f"/api/findings/{fid}", headers=a["h"], json={
        "root_cause": "An org owner disabled the 2FA requirement during an SSO migration.",
        "corrective_action": "Re-enabled the requirement; org-owner changes now need two approvers.",
        "effectiveness_check": "github.org_requires_2fa passing again (automated control test).",
        "status": "closed"})
    assert r.status_code == 200, r.text
    assert app_client.get(f"/api/findings/{fid}", headers=a["h"]).json()["status"] == "closed"

    # ── a PDF of all of it, and the isolation that held throughout ──────────────────────
    assert app_client.get("/api/control-tests/report.pdf", headers=a["h"]).status_code == 200
    assert _scalar("SELECT count(*) FROM control_test_runs r JOIN control_tests t ON t.id = r.test_id "
                   "WHERE r.tenant_id <> t.tenant_id") == 0
    assert _scalar("SELECT count(*) FROM connector_objects WHERE tenant_id=:b AND connector_id = ANY(:ids)",
                   b=b["tid"], ids=list(ea.values())) == 0
    assert _scalar("SELECT count(*) FROM notifications WHERE tenant_id=:b AND type='control_test_drift'",
                   b=b["tid"]) == 0
    acts = {r["action"] for r in _q("SELECT DISTINCT action FROM activity_log WHERE tenant_id=:t",
                                    t=a["tid"])}
    assert {"control_test.scheduled_run", "control_test.run", "control_test.report_exported"} <= acts
