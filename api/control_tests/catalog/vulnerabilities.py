"""Vulnerability-management tests, over the #69 register (fed by report imports, the bundled
VAPT scanner, Fleet host CVEs and the #70 Nessus / OpenVAS connections).

`nessus.*` / `openvas.*` are the same SLA rule narrowed to what that scanner reported
(`vulnerabilities.rule_source`), so a team that runs both can see which tool's findings are late.
"""

from __future__ import annotations

from sqlalchemy import func, select

from api.control_tests.base import EvalContext, Outcome, Param, TestDef, plural, ref
from api.core.database import t
from api.domain.vulnerabilities import OPEN_STATUSES

SEVERE = ("CRITICAL", "HIGH")


def _past_sla(ctx: EvalContext, rule_source: str | None, label: str) -> Outcome:
    v = t("vulnerabilities")
    stmt = (select(v.c.id, v.c.title, v.c.severity, v.c.host, v.c.ip_address, v.c.port,
                   v.c.sla_due_at, v.c.rule_source)
            .where(v.c.tenant_id == ctx.tenant_id, v.c.status.in_(OPEN_STATUSES),
                   v.c.severity.in_(SEVERE), v.c.sla_due_at.isnot(None),
                   func.substr(v.c.sla_due_at, 1, 10) < ctx.today))
    open_stmt = select(func.count()).select_from(v).where(
        v.c.tenant_id == ctx.tenant_id, v.c.status.in_(OPEN_STATUSES), v.c.severity.in_(SEVERE))
    if rule_source:
        stmt = stmt.where(v.c.rule_source == rule_source)
        open_stmt = open_stmt.where(v.c.rule_source == rule_source)
    rows = [dict(r) for r in ctx.conn.execute(stmt.order_by(v.c.sla_due_at, v.c.severity))
            .mappings()]
    open_severe = ctx.conn.execute(open_stmt).scalar()
    details = {"open_critical_high": open_severe, "past_sla": len(rows),
               "critical_past_sla": sum(1 for r in rows if r["severity"] == "CRITICAL"),
               "high_past_sla": sum(1 for r in rows if r["severity"] == "HIGH")}
    if rule_source:
        details["rule_source"] = rule_source
    if rows:
        return Outcome("FAIL", f"{plural(len(rows), 'critical or high ' + label + 'vulnerability', 'critical or high ' + label + 'vulnerabilities')} "
                       f"open past their SLA ({details['critical_past_sla']} critical, "
                       f"{details['high_past_sla']} high).", details,
                       [ref("vulnerability", r["id"], f"{r['severity'].title()}: {r['title']}"
                            + (f" · {r['host'] or r['ip_address']}" if (r['host'] or r['ip_address']) else ""),
                            sla_due_at=r["sla_due_at"]) for r in rows])
    return Outcome("PASS", f"No critical or high {label}vulnerability is past its SLA "
                   f"({open_severe} open within SLA).", details)


def no_critical_high_past_sla(ctx: EvalContext) -> Outcome:
    return _past_sla(ctx, None, "")


def nessus_past_sla(ctx: EvalContext) -> Outcome:
    return _past_sla(ctx, "nessus", "Nessus ")


def openvas_past_sla(ctx: EvalContext) -> Outcome:
    return _past_sla(ctx, "openvas", "OpenVAS ")


def scan_recency(ctx: EvalContext) -> Outcome:
    vs = t("vuln_scans")
    days = ctx.params["max_days"]
    last = ctx.conn.execute(
        select(vs.c.id, vs.c.name, vs.c.source, vs.c.scan_date)
        .where(vs.c.tenant_id == ctx.tenant_id, vs.c.status == "COMPLETED")
        .order_by(vs.c.scan_date.desc()).limit(1)).mappings().first()
    cutoff = ctx.days_ago(days)[:10]
    details = {"max_days": days, "last_scan_at": last["scan_date"] if last else None,
               "last_scan_source": last["source"] if last else None}
    if last and last["scan_date"][:10] >= cutoff:
        return Outcome("PASS", f"The last vulnerability scan was on {last['scan_date'][:10]} "
                       f"({last['name']}), within {days} days.", details)
    if last:
        return Outcome("FAIL", f"No vulnerability scan in the last {days} days: the last one was "
                       f"on {last['scan_date'][:10]} ({last['name']}).", details)
    return Outcome("FAIL", f"No completed vulnerability scan yet (one is required every {days} days).",
                   details)


_SLA_TEXT = ("No open critical or high vulnerability is past its remediation SLA "
             "(Critical 15, High 30 days unless the organisation changed them).")

TESTS = (
    TestDef("vm.no_critical_high_past_sla", "No critical/high vulnerabilities past SLA",
            _SLA_TEXT, "vulnerabilities", no_critical_high_past_sla,
            ("VP 1.a", "VP 2.a", "NI 8.a", "AS 5.a")),
    TestDef("vm.scan_recency", "Vulnerability scan in the last 90 days",
            "A vulnerability scan (bundled scanner, scanner connection or imported report) "
            "completed recently enough.", "vulnerabilities", scan_recency,
            ("VP 1.a", "VP 2.a"),
            (Param("max_days", "Maximum days since the last scan", 90, 1, 365, "days"),)),
    TestDef("nessus.no_critical_high_past_sla", "Nessus: no critical/high past SLA",
            _SLA_TEXT + " Only findings reported by Nessus.", "nessus", nessus_past_sla,
            ("VP 1.a",)),
    TestDef("openvas.no_critical_high_past_sla", "OpenVAS: no critical/high past SLA",
            _SLA_TEXT + " Only findings reported by OpenVAS / Greenbone.", "openvas",
            openvas_past_sla, ("VP 1.a",)),
)
