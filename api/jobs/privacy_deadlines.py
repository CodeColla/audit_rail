"""#34 — rights-request deadline reminders: the policy's reminder day (7 by default), T-1, the due
day, and once when overdue.

Daily, per tenant, inside that tenant's own `tenant_scope` and transaction (see api/jobs/__init__.py),
filtering on tenant_id as every query here must.

Each (request, effective due date, threshold) reminds once: `rights_request_deadline_marks` records
it. An extension moves the effective due date, which starts a fresh cycle. A request that reaches
several thresholds in one pass (logged late, or the scheduler was down) gets a mark for each but a
single notification, for the tightest: three bells about one request at once is noise.

Delivery: an in-app notification to the assignee's login (the Super Admin when the assignee has
none, or nobody is assigned), an outbox email that `email_outbox.enqueue` skips while SMTP is off,
and the `rights_request.overdue` webhook when it becomes overdue. Notification text, email and
webhook carry the reference and request type only, never the requester's identity.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import insert, select

from api.core import activity, webhooks
from api.core.database import engine, t, tenant_scope
from api.core.logging import logger
from api.core.util import now_iso
from api.domain import email_outbox
from api.domain import privacy as pv


def _wording(row: dict, left: int, due: str) -> tuple[str, str]:
    ref = row["reference"]
    if left < 0:
        title = f"Rights request overdue by {-left} day{'s' if left != -1 else ''}: {ref}"
    elif left == 0:
        title = f"Rights request due today: {ref}"
    else:
        title = f"Rights request due in {left} day{'s' if left != 1 else ''}: {ref}"
    body = (f"{row['request_type']} ({row['regime']}) is due on {due}. Complete it, reject it with a "
            "reason, or extend the deadline if the policy allows, in Data inventory → Rights requests.")
    return title, body


def check_rights_request_deadlines(conn, tenant_id: str, today: dt.date | str | None = None) -> int:
    """Remind on every newly reached threshold. Returns how many notifications were raised."""
    if isinstance(today, str):
        today = dt.date.fromisoformat(today[:10])
    today = today or pv.utc_today()
    rr, marks = t("rights_requests"), t("rights_request_deadline_marks")
    rows = conn.execute(select(
        rr.c.id, rr.c.reference, rr.c.regime, rr.c.request_type, rr.c.status, rr.c.due_at,
        rr.c.extended_due_at, rr.c.completed_at, rr.c.assignee_person_id).where(
        rr.c.tenant_id == tenant_id, rr.c.status.in_(pv.OPEN_STATUSES))).mappings().all()
    if not rows:
        return 0
    policies = pv.ensure_policies(conn, tenant_id)
    seen = {(m["request_id"], m["due_on"], m["threshold_days"]) for m in conn.execute(
        select(marks.c.request_id, marks.c.due_on, marks.c.threshold_days).where(
            marks.c.tenant_id == tenant_id,
            marks.c.request_id.in_([r["id"] for r in rows]))).mappings()}

    raised = 0
    for r in rows:
        row = dict(r)
        due = pv.effective_due(row)
        left = pv.derive(row, today)["days_left"]
        reminder = pv.effective_policy(row["regime"], policies)["reminder_days_before"]
        new = [th for th in pv.crossed(left, reminder) if (row["id"], due, th) not in seen]
        if not new:
            continue
        now = now_iso()
        for th in new:
            conn.execute(insert(marks).values(tenant_id=tenant_id, request_id=row["id"], due_on=due,
                                              threshold_days=th, notified_at=now))
        tightest = min(new)
        title, body = _wording(row, left, due)
        user_id = pv.notify(conn, tenant_id=tenant_id, person_id=row["assignee_person_id"],
                            type_="rights_request_due", title=title, body=body,
                            entity_type="rights_request", entity_id=row["id"])
        if user_id:
            raised += 1
        _uid, email = pv.recipient(conn, tenant_id, row["assignee_person_id"])
        email_outbox.enqueue(
            conn, tenant_id=tenant_id, recipient=email, subject=title, body=body,
            template="rights_request_due", dedupe_key=f"dsr:{row['id']}:{due}:{tightest}",
            entity_type="rights_request", entity_id=row["id"])
        if tightest == -1:
            webhooks.emit(conn, tenant_id=tenant_id, event_type="rights_request.overdue", data={
                "rights_request_id": row["id"], "reference": row["reference"],
                "regime": row["regime"], "request_type": row["request_type"],
                "due_on": due, "days_overdue": -left})
    return raised


def run(today: str | None = None) -> None:
    """Scheduler entry point: every tenant, each in its own scope (see api/jobs/__init__.py)."""
    with engine.connect() as conn:
        tenant_ids = list(conn.execute(select(t("tenants").c.id)).scalars())
    for tid in tenant_ids:
        try:
            with tenant_scope(tid), engine.begin() as conn:
                raised = check_rights_request_deadlines(conn, tid, today)
        except Exception as e:                                    # noqa: BLE001
            # One tenant's failure must not stop every other tenant's reminders.
            logger.error(f"privacy deadline job failed for tenant {tid}: {e}")
            continue
        if raised:
            activity.log(tenant_id=tid, actor_user_id=None, action="privacy.deadline_reminders",
                         entity_type="rights_request", detail={"notified": raised})
    # After every tenant's transaction has committed. It walks the tenants itself.
    email_outbox.dispatch_pending()


JOBS = [(run, {"trigger": "cron", "hour": 6, "minute": 5, "max_instances": 1, "coalesce": True})]
