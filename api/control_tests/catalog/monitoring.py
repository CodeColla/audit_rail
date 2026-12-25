"""Security-monitoring tests over the #70 Wazuh and Zabbix connections.

Coverage is measured against every SERVER any connected tool knows about (Fleet, Wazuh, Zabbix
…), merged by short host name or shared IP, so "Wazuh covers 95% of servers" means servers the
organisation actually has, not only the agents Wazuh already lists.
"""

from __future__ import annotations

from api.control_tests.base import (CannotEvaluate, EvalContext, NotApplicable, Outcome, Param,
                                    TestDef, pct, plural, ref)
from api.control_tests.data import coverage, current_objects


def _names(items: list[str], limit: int = 10) -> str:
    return ", ".join(items[:limit]) + ("…" if len(items) > limit else "")


def _coverage(ctx: EvalContext, tool: str) -> Outcome:
    covered, uncovered = coverage(ctx.conn, ctx.tenant_id, ctx.connector_ids)
    total = len(covered) + len(uncovered)
    if not total:
        raise NotApplicable("No server is known to any connected tool yet.")
    rate = pct(len(covered), total)
    want = ctx.params["min_pct"]
    details = {"servers": total, "covered": len(covered), "uncovered": len(uncovered),
               "coverage_pct": rate, "min_pct": want}
    msg = (f"{tool} {len(covered)} of {plural(total, 'server')} ({rate}%); the minimum is "
           f"{want}%.")
    if uncovered:
        msg += f" Not covered: {_names([g['label'] for g in uncovered])}."
    refs = [ref("host", g["members"][0]["id"], g["label"],
                connector_id=g["members"][0]["connector_id"]) for g in uncovered]
    return Outcome("PASS" if rate >= want else "FAIL", msg, details,
                   [] if rate >= want else refs)


def wazuh_agent_coverage_min(ctx: EvalContext) -> Outcome:
    return _coverage(ctx, "An active Wazuh agent runs on")


def zabbix_monitoring_coverage_min(ctx: EvalContext) -> Outcome:
    return _coverage(ctx, "Zabbix monitors and reaches")


def wazuh_no_critical_alerts_24h(ctx: EvalContext) -> Outcome:
    rows = current_objects(ctx, "wazuh.alert_summary", external_id="alerts")
    if not rows:
        raise CannotEvaluate("The last Wazuh sync collected no alert summary — check the "
                             "indexer connection of the Wazuh integration.")
    limit = ctx.params["max_alerts"]
    per = [(r, int((((r["payload"] or {}).get("24h") or {}).get("by_severity") or {})
                   .get("critical") or 0)) for r in rows]
    total = sum(n for _r, n in per)
    details = {"critical_24h": total, "max_alerts": limit}
    if total > limit:
        return Outcome("FAIL", f"{plural(total, 'critical Wazuh alert')} (level 12+) in the last 24 "
                       f"hours; at most {limit} allowed.", details,
                       [ref("connector_object", r["id"], f"{r['display_name'] or 'Alerts'}: {n} critical",
                            connector_id=r["connector_id"]) for r, n in per if n])
    return Outcome("PASS", f"{plural(total, 'critical Wazuh alert')} in the last 24 hours "
                   f"(at most {limit} allowed).", details)


def zabbix_no_disaster_problems(ctx: EvalContext) -> Outcome:
    summaries = current_objects(ctx, "zabbix.problems_summary", external_id="active")
    if not summaries:
        raise CannotEvaluate("The last Zabbix sync collected no problem summary.")
    total = sum(int(((s["payload"] or {}).get("by_severity") or {}).get("disaster") or 0)
                for s in summaries)
    hosts = [o for kind in ("zabbix.host", "zabbix.network_device") for o in current_objects(ctx, kind)
             if int(((o["payload"] or {}).get("problems_by_severity") or {}).get("disaster") or 0)]
    details = {"disaster_problems": total, "hosts_affected": len(hosts)}
    if total:
        return Outcome("FAIL", f"{plural(total, 'disaster-severity problem')} open in Zabbix"
                       + (f" on {_names([h['display_name'] or h['external_id'] for h in hosts])}"
                          if hosts else "") + ".", details,
                       [ref("connector_object", h["id"], h["display_name"],
                            connector_id=h["connector_id"]) for h in hosts])
    return Outcome("PASS", "No disaster-severity problem is open in Zabbix.", details)


TESTS = (
    TestDef("wazuh.agent_coverage_min", "Wazuh agent on every server",
            "An active Wazuh agent runs on at least the minimum share of the organisation's "
            "servers (every server any connected tool reports).", "wazuh",
            wazuh_agent_coverage_min, ("LM 1.a", "LM 3.a"),
            (Param("min_pct", "Minimum coverage", 95, 1, 100, "%"),)),
    TestDef("wazuh.no_unresolved_critical_alerts_24h", "No critical Wazuh alerts in 24 h",
            "Wazuh raised no critical (rule level 12 or higher) alert in the last 24 hours.",
            "wazuh", wazuh_no_critical_alerts_24h, ("LM 3.a",),
            (Param("max_alerts", "Critical alerts allowed in 24 h", 0, 0, 10000),),
            default_interval_minutes=360),
    TestDef("zabbix.monitoring_coverage_min", "Zabbix monitors every server",
            "Zabbix monitors and can reach at least the minimum share of the organisation's "
            "servers.", "zabbix", zabbix_monitoring_coverage_min, ("NI 5.a", "LM 3.a"),
            (Param("min_pct", "Minimum coverage", 95, 1, 100, "%"),)),
    TestDef("zabbix.no_disaster_problems", "No disaster problems in Zabbix",
            "No disaster-severity problem is open in Zabbix.", "zabbix",
            zabbix_no_disaster_problems, ("NI 5.a", "LM 3.a"), default_interval_minutes=360),
)
