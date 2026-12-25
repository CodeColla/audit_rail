"""Daily job for the annual compliance calendar (1.4.0 #67).

Per tenant, in that tenant's own scope and transaction:

1. Keep this year materialised and, from 1 December, next year too, so the new year's
   calendar is already filled in before anyone opens it.
2. Email each occurrence's owner once when it comes within DUE_SOON_DAYS of its due date, and
   once when it becomes overdue. The `due_soon_notified_at` / `overdue_notified_at` marks are
   the dedupe; rescheduling an occurrence clears them so the new date is reminded too. A mark
   is set even while mail is off, matching the outbox rule that turning mail on later must not
   replay reminders for dates that have already passed.

Idempotent: running it twice in a day creates and sends nothing the second time.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import select, update

from api.core import activity
from api.core.config import settings
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import add_days, now_iso, today_iso
from api.domain import compliance_calendar as cal
from api.domain import email_outbox


def _link(year: int) -> str:
    return f"{settings.public_base_url.rstrip('/')}/tasks?tab=annual&year={year}"


def _mail(kind: str, title: str, activity_type: str, due_on: str) -> tuple[str, str]:
    if kind == "overdue":
        subject = f"Overdue: {title}"
        lead = f"A compliance calendar activity you own was due on {due_on} and is now overdue:"
    else:
        subject = f"Due {due_on}: {title}"
        lead = f"A compliance calendar activity you own is due on {due_on}:"
    body = (f"{lead}\n\n  {title} ({activity_type})\n\n"
            f"Open the calendar here: {_link(int(due_on[:4]))}\n")
    return subject, body


def _notify(conn, tenant_id: str, kind: str, today: str) -> int:
    """Queue one reminder per occurrence not yet reminded for `kind`. Returns how many
    occurrences were marked."""
    occ, acts, ppl = t("calendar_occurrences"), t("calendar_activities"), t("people")
    mark = occ.c.due_soon_notified_at if kind == "due_soon" else occ.c.overdue_notified_at
    conds = [occ.c.tenant_id == tenant_id, occ.c.status.in_(cal.OPEN_STATUSES), mark.is_(None),
             acts.c.status == "ACTIVE", acts.c.owner_person_id.isnot(None)]
    if kind == "due_soon":
        conds += [occ.c.due_date >= today, occ.c.due_date <= add_days(today, cal.DUE_SOON_DAYS)]
    else:
        conds.append(occ.c.due_date < today)
    due = conn.execute(
        select(occ.c.id, occ.c.due_date, acts.c.id.label("activity_id"), acts.c.title,
               acts.c.activity_type, ppl.c.email)
        .select_from(occ.join(acts, acts.c.id == occ.c.activity_id)
                     .join(ppl, ppl.c.id == acts.c.owner_person_id))
        .where(*conds)).mappings().all()
    for r in due:
        due_on = r["due_date"][:10]
        subject, body = _mail(kind, r["title"], r["activity_type"], due_on)
        email_outbox.enqueue(
            conn, tenant_id=tenant_id, recipient=r["email"], subject=subject, body=body,
            template=f"calendar_{kind}", dedupe_key=f"calendar_{kind}:{r['id']}:{due_on}",
            entity_type="calendar_activity", entity_id=r["activity_id"])
        conn.execute(update(occ).where(occ.c.id == r["id"]).values({mark.name: now_iso()}))
    return len(due)


def run_for_tenant(conn, tenant_id: str, today: str | None = None) -> dict:
    """One tenant's daily pass, inside the caller's transaction and tenant scope."""
    today = today or today_iso()
    day = dt.date.fromisoformat(today)
    created = cal.ensure_year(conn, tenant_id, day.year)
    if day.month == 12:
        created += cal.ensure_year(conn, tenant_id, day.year + 1)
    return {"occurrences_created": created,
            "due_soon_notified": _notify(conn, tenant_id, "due_soon", today),
            "overdue_notified": _notify(conn, tenant_id, "overdue", today)}


def run_daily(today: str | None = None) -> None:
    """Scheduler entry point: every tenant, each in its own scope (see api/jobs/__init__.py)."""
    with engine.connect() as conn:
        tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    for tid in tenant_ids:
        try:
            with tenant_scope(tid), engine.begin() as conn:
                result = run_for_tenant(conn, tid, today)
        except Exception as e:                                    # noqa: BLE001
            # One tenant's failure must not stop every other tenant's calendar.
            logger.error(f"compliance calendar job failed for tenant {tid}: {e}")
            continue
        if any(result.values()):
            activity.log(tenant_id=tid, actor_user_id=None, action="calendar.daily_run",
                         entity_type="calendar", detail=result)
    # After every tenant's transaction has committed. It walks the tenants itself.
    email_outbox.dispatch_pending()


JOBS = [(run_daily, {"trigger": "cron", "hour": 2, "minute": 30,
                     "max_instances": 1, "coalesce": True})]
