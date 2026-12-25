"""#69 scheduled work: bundled scans and the vulnerability SLA watch.

  poll_running_scans  every VAPT_POLL_SECONDS: submit QUEUED bundled scans, advance RUNNING ones
                      (on completion: parse → ingest → report PDF → evidence)
  run_due_schedules   every VAPT_SCHEDULE_POLL_MINUTES: queue scans for due schedules
  sla_watch           daily: re-open lapsed risk acceptances, then alert owners 7 days before an
                      SLA due date and once on breach (in-app bell + `vulnerability.sla_breached`
                      webhook; no email — SMTP stays off through 1.4.0, PLAN §7.4)

Every job walks the tenants itself, one `tenant_scope` at a time, like run_maintenance. HTTP to
the runner happens between transactions (api.domain.vapt). One activity_log entry per tenant
run or per scan, never one per vulnerability.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, insert, select

from api.core import activity, webhooks
from api.core.config import settings
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import add_days, now_iso
from api.domain import vapt
from api.domain import vulnerabilities as vm
from api.integrations import vapt_runner

#: More alerts than this for one person in one run become one summary bell, not a flood.
BELL_SUMMARY_AFTER = 3


def _tenants() -> list[str]:
    with engine.connect() as conn:
        return list(conn.execute(select(t("tenants").c.id)).scalars())


def poll_running_scans() -> dict:
    out = {"submitted": 0, "polled": 0}
    if not vapt_runner.configured():
        return out
    for tid in _tenants():
        try:
            with tenant_scope(tid), engine.begin() as conn:
                queued, running = vapt.pending_scans(conn, tid)
        except Exception as e:                                         # noqa: BLE001
            logger.error(f"vapt: listing scans failed for tenant {tid}: {e}")
            continue
        for sid in queued:
            vapt.submit(tid, sid)
            out["submitted"] += 1
        for sid in running:
            vapt.poll(tid, sid)
            out["polled"] += 1
    return out


def run_due_schedules() -> int:
    if not vapt_runner.configured():
        return 0
    queued = 0
    for tid in _tenants():
        try:
            with tenant_scope(tid), engine.begin() as conn:
                ids = vapt.run_due_schedules_for(conn, tid)
        except Exception as e:                                         # noqa: BLE001
            logger.error(f"vapt: schedules failed for tenant {tid}: {e}")
            continue
        for sid in ids:
            vapt.submit(tid, sid)
        if ids:
            activity.log(tenant_id=tid, actor_user_id=None, action="vulnerability.schedules_run",
                         entity_type="vuln_scan", detail={"scans_queued": len(ids)})
        queued += len(ids)
    return queued


# ── SLA watch ───────────────────────────────────────────────────────────────────────────

def _recipient(conn, tenant_id: str, owner_person_id: str | None) -> str | None:
    """The owner's own login in this organisation, else the Super Admin (notifications.user_id is
    NOT NULL, and an alert nobody sees is worthless)."""
    if owner_person_id:
        uid = conn.execute(select(t("people").c.user_id).where(
            t("people").c.id == owner_person_id, t("people").c.tenant_id == tenant_id)).scalar()
        if uid:
            return uid
    return conn.execute(select(t("tenants").c.super_admin_user_id).where(
        t("tenants").c.id == tenant_id)).scalar()


def _bell(conn, tenant_id: str, user_id: str, title: str, body: str, vuln_id: str | None) -> None:
    conn.execute(insert(t("notifications")).values(
        id=str(uuid.uuid4()), tenant_id=tenant_id, user_id=user_id, type="vulnerability_sla",
        title=title[:300], body=body, entity_type="vulnerability", entity_id=vuln_id,
        created_at=now_iso()))


def _where(r: dict) -> str:
    w = r["host"] or r["ip_address"] or ""
    return f"{w}:{r['port']}" if w and r["port"] else w


def sla_watch_for(conn, tenant_id: str, today: str | None = None) -> dict:
    """One tenant's daily pass, in the caller's transaction and scope. Idempotent per day:
    `vulnerability_sla_marks` records each (vulnerability, due date, kind) already alerted."""
    today = today or vm.today_utc()
    reopened = vm.reopen_expired_acceptances(conn, tenant_id, today)
    v, marks = t("vulnerabilities"), t("vulnerability_sla_marks")
    soon_limit = add_days(today, settings.vuln_sla_warn_days)
    rows = conn.execute(select(
        v.c.id, v.c.title, v.c.severity, v.c.host, v.c.ip_address, v.c.port, v.c.sla_due_at,
        v.c.owner_person_id).where(
        v.c.tenant_id == tenant_id, v.c.status.in_(vm.OPEN_STATUSES), v.c.sla_due_at.isnot(None),
        func.substr(v.c.sla_due_at, 1, 10) <= soon_limit)).mappings().all()
    done = {(m["vulnerability_id"], m["sla_due_at"], m["kind"]) for m in conn.execute(
        select(marks.c.vulnerability_id, marks.c.sla_due_at, marks.c.kind).where(
            marks.c.tenant_id == tenant_id,
            marks.c.vulnerability_id.in_([r["id"] for r in rows] or [""]))).mappings()}
    alerts: dict[str, list[tuple[str, dict]]] = {}
    breached = soon = 0
    for r in rows:
        kind = "BREACHED" if r["sla_due_at"][:10] < today else "DUE_SOON"
        if (r["id"], r["sla_due_at"], kind) in done:
            continue
        # A row first watched after its date passed gets BREACHED only, not a stale "due soon".
        conn.execute(insert(marks).values(tenant_id=tenant_id, vulnerability_id=r["id"],
                                          sla_due_at=r["sla_due_at"], kind=kind))
        uid = _recipient(conn, tenant_id, r["owner_person_id"])
        if uid:
            alerts.setdefault(uid, []).append((kind, dict(r)))
        if kind == "BREACHED":
            breached += 1
            webhooks.emit(conn, tenant_id=tenant_id, event_type="vulnerability.sla_breached", data={
                "vulnerability_id": r["id"], "title": r["title"], "severity": r["severity"],
                "host": r["host"] or r["ip_address"], "port": r["port"],
                "sla_due_at": r["sla_due_at"], "owner_person_id": r["owner_person_id"]})
        else:
            soon += 1
    for r in reopened:
        uid = _recipient(conn, tenant_id, r["owner_person_id"])
        if uid:
            alerts.setdefault(uid, []).append(("REOPENED", r))
    for uid, items in alerts.items():
        if len(items) > BELL_SUMMARY_AFTER:
            late = sum(1 for k, _ in items if k == "BREACHED")
            due = sum(1 for k, _ in items if k == "DUE_SOON")
            back = sum(1 for k, _ in items if k == "REOPENED")
            parts = [f"{late} past their SLA" if late else "", f"{due} due within "
                     f"{settings.vuln_sla_warn_days} days" if due else "",
                     f"{back} back open after a risk acceptance lapsed" if back else ""]
            _bell(conn, tenant_id, uid, f"{len(items)} vulnerabilities need attention",
                  "; ".join(p for p in parts if p) + ". Open Vulnerabilities to triage them.", None)
            continue
        for kind, r in items:
            where = _where(r) if "host" in r else ""
            if kind == "BREACHED":
                title = f"SLA breached: {r['severity'].title()} — {r['title']}"
                body = f"Remediation was due on {r['sla_due_at'][:10]}" + (f" ({where})." if where else ".")
            elif kind == "DUE_SOON":
                title = f"SLA due {r['sla_due_at'][:10]}: {r['severity'].title()} — {r['title']}"
                body = "Fix it, accept the risk, or mark it a false positive before the due date."
            else:
                title = f"Risk acceptance lapsed: {r['title']}"
                body = (f"The acceptance ran until {(r.get('accepted_until') or '')[:10]}; "
                        "the vulnerability is open again.")
            _bell(conn, tenant_id, uid, title, body, r["id"])
    return {"due_soon": soon, "breached": breached, "acceptances_lapsed": len(reopened)}


def sla_watch(today: str | None = None) -> None:
    for tid in _tenants():
        try:
            with tenant_scope(tid), engine.begin() as conn:
                result = sla_watch_for(conn, tid, today)
        except Exception as e:                                         # noqa: BLE001
            logger.error(f"vulnerability SLA watch failed for tenant {tid}: {e}")
            continue
        if any(result.values()):
            activity.log(tenant_id=tid, actor_user_id=None, action="vulnerability.sla_watch",
                         entity_type="vulnerability", detail=result)


JOBS = [
    (poll_running_scans, {"trigger": "interval", "seconds": settings.vapt_poll_seconds,
                          "max_instances": 1, "coalesce": True}),
    (run_due_schedules, {"trigger": "interval", "minutes": settings.vapt_schedule_poll_minutes,
                         "max_instances": 1, "coalesce": True}),
    (sla_watch, {"trigger": "cron", "hour": 3, "minute": 15, "max_instances": 1, "coalesce": True}),
]
